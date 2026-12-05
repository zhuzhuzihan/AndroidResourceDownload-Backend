package middleware

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	gojwt "github.com/golang-jwt/jwt/v5"

	"resdownload.com/backend/internal/pkg/jwt"
	"resdownload.com/backend/internal/pkg/response"
)

// UserState is the authoritative per-request view of an account.
type UserState struct {
	Found  bool
	Active bool
	Role   string
}

// UserStateProvider resolves the current account state. The auth middleware
// caches results briefly so a token check does not hit the database on every
// request while still reacting to a disabled account or a revoked ADMIN role.
type UserStateProvider interface {
	UserState(userID string) (UserState, error)
}

// stateTTL bounds how long a cached account state may be reused.
const stateTTL = 5 * time.Second

// maxCachedStates caps the cache so caller-controlled subject values cannot
// grow it without bound.
const maxCachedStates = 4096

type stateEntry struct {
	state   UserState
	expires time.Time
}

type stateCache struct {
	mu      sync.Mutex
	entries map[string]stateEntry
}

func newStateCache() *stateCache {
	return &stateCache{entries: make(map[string]stateEntry)}
}

func (c *stateCache) get(userID string, now time.Time) (UserState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[userID]
	if !ok || now.After(e.expires) {
		return UserState{}, false
	}
	return e.state, true
}

func (c *stateCache) put(userID string, state UserState, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCachedStates {
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxCachedStates {
			c.entries = make(map[string]stateEntry)
		}
	}
	c.entries[userID] = stateEntry{state: state, expires: now.Add(stateTTL)}
}

// Auth enforces a valid Bearer access token and resolves the caller's current
// account state. The role stored on the context comes from the account record,
// not from the signed claim, so a demotion or a disabled account takes effect
// within stateTTL instead of when the access token expires.
func Auth(issuer *jwt.Issuer, users UserStateProvider) gin.HandlerFunc {
	cache := newStateCache()
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if header == "" || !strings.HasPrefix(header, "Bearer ") {
			response.Fail(c, response.ErrUnauthorized)
			return
		}
		raw := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if raw == "" {
			response.Fail(c, response.ErrUnauthorized)
			return
		}
		claims, err := issuer.Verify(raw)
		if err != nil {
			// Only a genuinely expired token maps to token_expired; malformed
			// or forged tokens are plain unauthorized so clients do not try to
			// refresh with garbage.
			if errors.Is(err, gojwt.ErrTokenExpired) {
				response.Fail(c, response.ErrTokenExpired)
				return
			}
			response.Fail(c, response.ErrUnauthorized)
			return
		}
		if claims.Type != "access" {
			response.Fail(c, response.ErrUnauthorized)
			return
		}
		if users == nil {
			// Fail closed: without an account source we cannot honour
			// disabled accounts or role changes.
			response.Fail(c, response.ErrInternal)
			return
		}
		now := time.Now()
		state, ok := cache.get(claims.UserID, now)
		if !ok {
			state, err = users.UserState(claims.UserID)
			if err != nil {
				response.Fail(c, response.ErrInternal)
				return
			}
			cache.put(claims.UserID, state, now)
		}
		if !state.Found {
			response.Fail(c, response.ErrUnauthorized)
			return
		}
		if !state.Active {
			response.Fail(c, response.ErrForbidden)
			return
		}
		setUserContext(c, claims.UserID, state.Role, claims.JTI)
		c.Next()
	}
}
