// Package app wires HTTP routes and the long-running server.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"resdownload.com/backend/internal/config"
	"resdownload.com/backend/internal/handler"
	"resdownload.com/backend/internal/middleware"
	"resdownload.com/backend/internal/model"
	"resdownload.com/backend/internal/pkg/jwt"
	"resdownload.com/backend/internal/pkg/response"
	"resdownload.com/backend/internal/ratelimit"
	"resdownload.com/backend/internal/repository"
	"resdownload.com/backend/internal/service"
)

// Deps is the bag of collaborators every handler needs. Built in main and
// passed to RegisterRoutes.
type Deps struct {
	Config           *config.Config
	Logger           *slog.Logger
	JWTIssuer        *jwt.Issuer
	Limiter          *ratelimit.InMemoryLimiter
	Users            *repository.UserRepo
	// RateLimitEnabled mirrors ratelimit.enabled; when false the per-route
	// limits are not installed.
	RateLimitEnabled bool

	Auth             *service.AuthService
	Credentials      *service.CredentialService
	Updates          *service.UpdateService
	Tokens           *service.TokenService
	GithubOAuth      *service.GithubOAuthService
	Qq               *service.QqAuthService
	Admin            *service.AdminService
}

// requiredRules are the rule names the routes below depend on. Registering a
// route against a missing rule would silently disable its limit, so the wiring
// fails fast instead.
var requiredRules = []string{
	"login_per_ip",
	"webdav_per_user",
	"update_per_user",
	"admin_per_user",
	"email_code_per_email",
	"email_code_per_ip",
	"email_login_per_email",
}

// userStateAdapter exposes the user repository to the auth middleware.
type userStateAdapter struct{ users *repository.UserRepo }

func (a userStateAdapter) UserState(userID string) (middleware.UserState, error) {
	if a.users == nil {
		return middleware.UserState{}, errors.New("app: user repository is not wired")
	}
	u, err := a.users.GetByID(userID)
	if err != nil {
		return middleware.UserState{}, err
	}
	if u == nil {
		return middleware.UserState{}, nil
	}
	return middleware.UserState{
		Found:  true,
		Active: u.Status == model.UserStatusActive,
		Role:   string(u.Role),
	}, nil
}

// RegisterRoutes attaches every endpoint to r.
func RegisterRoutes(r *gin.Engine, d *Deps) {
	if d.Limiter == nil {
		panic("app: Deps.Limiter is required")
	}
	for _, rule := range requiredRules {
		if !d.Limiter.HasRule(rule) {
			panic("app: rate limit rule not registered: " + rule)
		}
	}

	// Unknown routes and methods must still answer with the documented
	// {code,message,data} envelope: clients decide success by code == 0.
	r.HandleMethodNotAllowed = true
	r.NoRoute(func(c *gin.Context) { response.Fail(c, response.ErrNotFound) })
	r.NoMethod(func(c *gin.Context) {
		response.Fail(c, response.New(http.StatusMethodNotAllowed, response.CodeInvalidRequest, "method_not_allowed"))
	})

	r.GET("/health", handler.Health)

	api := r.Group("/api/v1")

	// rateLimit installs the named rule unless ratelimit.enabled is false.
	rateLimit := func(rule string, keyFn func(c *gin.Context) string) gin.HandlerFunc {
		if !d.RateLimitEnabled {
			return func(c *gin.Context) { c.Next() }
		}
		return middleware.RateLimitByKey(d.Limiter, rule, keyFn)
	}

	// Public auth endpoints.
	authH := handler.NewAuthHandler(d.Auth, d.Limiter, d.Config, d.Logger, d.Qq, d.GithubOAuth)
	api.POST("/auth/email/code", rateLimit("login_per_ip", clientIP), authH.SendEmailCode)
	api.POST("/auth/email/login", rateLimit("login_per_ip", clientIP), authH.EmailLogin)
	api.POST("/auth/qq/login", rateLimit("login_per_ip", clientIP), authH.QqLogin)
	api.GET("/auth/github/start", rateLimit("login_per_ip", clientIP), authH.GithubStart)
	api.GET("/auth/github/callback", rateLimit("login_per_ip", clientIP), authH.GithubCallback)
	api.POST("/auth/github/complete", rateLimit("login_per_ip", clientIP), authH.GithubComplete)
	api.POST("/auth/refresh", rateLimit("login_per_ip", clientIP), authH.Refresh)

	// Authenticated endpoints.
	authMW := middleware.Auth(d.JWTIssuer, userStateAdapter{users: d.Users})

	api.POST("/auth/logout", authMW, authH.Logout)
	api.GET("/auth/me", authMW, authH.Me)

	credH := handler.NewWebDAVHandler(d.Credentials, d.Logger, d.Config == nil || d.Config.WebDAV.AllowPlaintext)
	api.POST("/webdav/credential", authMW, rateLimit("webdav_per_user", userIDKey), credH.Issue)

	updH := handler.NewUpdateHandler(d.Updates, d.Logger)
	api.GET("/update/info", authMW, updH.Info)
	api.POST("/update/resolve", authMW, rateLimit("update_per_user", userIDKey), updH.Resolve)

	// Admin console endpoints: authenticated + ADMIN role + strict limits.
	adminH := handler.NewAdminHandler(d.Admin, d.Logger)
	admin := api.Group("/admin",
		authMW,
		middleware.RequireRole(model.RoleAdmin),
		rateLimit("admin_per_user", userIDKey),
	)
	admin.GET("/versions", adminH.ListVersions)
	admin.POST("/versions", adminH.PublishVersion)
	admin.DELETE("/versions/:code", adminH.DeleteVersion)
	admin.GET("/stats/issuance", adminH.IssuanceStats)
	admin.GET("/alerts/sessions", adminH.SessionAlerts)
	admin.GET("/logs/credentials", adminH.CredentialLogs)
	admin.GET("/logs/updates", adminH.UpdateLogs)
	admin.GET("/logs/audit", adminH.AuditLogs)
}

// Server wraps http.Server so main can call ListenAndServe / Shutdown
// through a single object.
type Server struct {
	Addr         string
	Handler      http.Handler
	Log          *slog.Logger
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	srv          *http.Server
}

// ListenAndServe starts the HTTP listener.
func (s *Server) ListenAndServe() error {
	readTimeout := s.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 15 * time.Second
	}
	writeTimeout := s.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = 30 * time.Second
	}
	s.srv = &http.Server{
		Addr:              s.Addr,
		Handler:           s.Handler,
		ReadTimeout:       readTimeout,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	if err := s.srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}

// clientIP returns the request's remote IP for rate-limiting.
func clientIP(c *gin.Context) string { return c.ClientIP() }

// userIDKey returns the authenticated user id (or "" if anonymous) for
// per-user rate limits.
func userIDKey(c *gin.Context) string { return middleware.UserIDFromContext(c) }
