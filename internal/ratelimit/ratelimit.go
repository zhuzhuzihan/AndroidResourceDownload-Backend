// Package ratelimit provides a small key-routed limiter abstraction.
// The default in-memory implementation is enough for a single process; a
// shared backend can be plugged in later via the Limiter interface.
package ratelimit

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Limiter is the abstraction over rate-limiting backends.
type Limiter interface {
	// Allow consumes one token for the given key under every rule. Returns
	// false if the caller should be throttled.
	Allow(key string) bool
	// AllowOne applies a single named rule to a key. An unknown rule name
	// denies the request: a renamed or removed rule must never silently turn
	// a limit off.
	AllowOne(ruleName, key string) bool
	// HasRule reports whether ruleName is registered.
	HasRule(ruleName string) bool
	// RetryAfter returns how long a throttled caller should wait (0 when the
	// rule is unknown).
	RetryAfter(ruleName string) time.Duration
}

// Rule describes a single rate-limiting policy.
type Rule struct {
	Name   string
	PerKey rate.Limit    // tokens per second
	Burst  int           // bucket capacity
	TTL    time.Duration // idle window after which a key is reset and evicted
}

// InMemoryLimiter holds a per-key *rate.Limiter and evicts idle entries.
type InMemoryLimiter struct {
	rules     []Rule
	mu        sync.Mutex
	keys      map[string]map[string]*entry // ruleName -> key -> entry
	lastSweep time.Time
}

type entry struct {
	limiter *rate.Limiter
	last    time.Time
}

// sweepInterval bounds how often idle keys are evicted.
const sweepInterval = time.Minute

// NewInMemory returns a Limiter that enforces every rule against every key.
// Each rule maintains an independent bucket per key, so a single key can be
// throttled on one rule (e.g. "email_code_per_email") without affecting
// other rules.
func NewInMemory(rules ...Rule) *InMemoryLimiter {
	return &InMemoryLimiter{
		rules: rules,
		keys:  make(map[string]map[string]*entry),
	}
}

// HasRule reports whether ruleName is registered.
func (l *InMemoryLimiter) HasRule(ruleName string) bool {
	for _, rule := range l.rules {
		if rule.Name == ruleName {
			return true
		}
	}
	return false
}

// RetryAfter returns the refill interval of the rule, or 0 when unknown.
func (l *InMemoryLimiter) RetryAfter(ruleName string) time.Duration {
	rule, ok := l.rule(ruleName)
	if !ok || rule.PerKey <= 0 {
		return 0
	}
	d := time.Duration(float64(time.Second) / float64(rule.PerKey))
	if d <= 0 {
		return time.Second
	}
	return d
}

func (l *InMemoryLimiter) rule(name string) (Rule, bool) {
	for _, rule := range l.rules {
		if rule.Name == name {
			return rule, true
		}
	}
	return Rule{}, false
}

func (l *InMemoryLimiter) bucketFor(ruleName string) map[string]*entry {
	bucket, ok := l.keys[ruleName]
	if !ok {
		bucket = make(map[string]*entry)
		l.keys[ruleName] = bucket
	}
	return bucket
}

// entryFor returns the limiter entry for key, resetting the bucket when the
// key has been idle longer than the rule TTL.
func (l *InMemoryLimiter) entryFor(rule Rule, key string, now time.Time) *entry {
	bucket := l.bucketFor(rule.Name)
	e, ok := bucket[key]
	if !ok {
		e = &entry{limiter: rate.NewLimiter(rule.PerKey, rule.Burst), last: now}
		bucket[key] = e
		return e
	}
	if rule.TTL > 0 && now.Sub(e.last) > rule.TTL {
		e.limiter = rate.NewLimiter(rule.PerKey, rule.Burst)
	}
	e.last = now
	return e
}

// maybeSweep drops entries idle past their rule TTL. Without it the key map
// grows without bound, and keys are caller-controlled (client IPs, addresses).
func (l *InMemoryLimiter) maybeSweep(now time.Time) {
	if now.Sub(l.lastSweep) < sweepInterval {
		return
	}
	l.lastSweep = now
	for _, rule := range l.rules {
		if rule.TTL <= 0 {
			continue
		}
		bucket, ok := l.keys[rule.Name]
		if !ok {
			continue
		}
		for key, e := range bucket {
			if now.Sub(e.last) > rule.TTL {
				delete(bucket, key)
			}
		}
	}
}

// Allow walks every rule. A key is rejected if ANY rule denies it.
func (l *InMemoryLimiter) Allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybeSweep(now)

	for _, rule := range l.rules {
		e := l.entryFor(rule, key, now)
		if !e.limiter.Allow() {
			return false
		}
	}
	return true
}

// AllowOne applies a single named rule to a key. Unknown rule names deny the
// request so a typo cannot silently disable a limit.
func (l *InMemoryLimiter) AllowOne(ruleName, key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybeSweep(now)

	rule, ok := l.rule(ruleName)
	if !ok {
		return false
	}
	e := l.entryFor(rule, key, now)
	return e.limiter.Allow()
}

// DefaultRules returns the rule set recommended in 后端.md §17.4.
func DefaultRules() []Rule {
	return []Rule{
		// email code: 1 per 60s per email, 10 per hour per IP
		{Name: "email_code_per_email", PerKey: rate.Every(60 * time.Second), Burst: 1, TTL: 10 * time.Minute},
		{Name: "email_code_per_ip", PerKey: rate.Every(6 * time.Minute), Burst: 10, TTL: time.Hour},
		// email OTP verification attempts per address; survives code re-issue
		{Name: "email_login_per_email", PerKey: rate.Every(2 * time.Minute), Burst: 5, TTL: 10 * time.Minute},
		// login attempts per IP per minute
		{Name: "login_per_ip", PerKey: rate.Every(3 * time.Second), Burst: 20, TTL: time.Minute},
		// webdav credential issuance per user per minute
		{Name: "webdav_per_user", PerKey: rate.Every(6 * time.Second), Burst: 10, TTL: time.Minute},
		// update resolve per user per minute
		{Name: "update_per_user", PerKey: rate.Every(12 * time.Second), Burst: 5, TTL: time.Minute},
		// admin API per user (stricter than user-facing endpoints)
		{Name: "admin_per_user", PerKey: rate.Every(2 * time.Second), Burst: 30, TTL: time.Minute},
	}
}
