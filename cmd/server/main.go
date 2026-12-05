// Command server is the WebDAVBox backend entry point.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"resdownload.com/backend/internal/app"
	"resdownload.com/backend/internal/config"
	"resdownload.com/backend/internal/middleware"
	"resdownload.com/backend/internal/pkg/crypto"
	"resdownload.com/backend/internal/pkg/jwt"
	"resdownload.com/backend/internal/pkg/logger"
	"resdownload.com/backend/internal/pkg/validator"
	"resdownload.com/backend/internal/ratelimit"
	"resdownload.com/backend/internal/repository"
	"resdownload.com/backend/internal/service"
)

func main() {
	log := logger.Init(os.Getenv("APP_ENV"))

	cfg, err := config.Load(os.Getenv("CONFIG_FILE"))
	if err != nil {
		log.Error("config load failed", slog.String("err", err.Error()))
		os.Exit(1)
	}

	if err := validator.Init(); err != nil {
		log.Error("validator init failed", slog.String("err", err.Error()))
		os.Exit(1)
	}

	db, err := repository.Open(cfg)
	if err != nil {
		log.Error("db open failed", slog.String("err", err.Error()))
		os.Exit(1)
	}
	if err := repository.Migrate(db); err != nil {
		log.Error("db migrate failed", slog.String("err", err.Error()))
		os.Exit(1)
	}
	repos := repository.New(db)

	issuer, err := jwt.NewIssuer(cfg.JWT.Secret, cfg.JWT.Issuer)
	if err != nil {
		log.Error("jwt issuer failed", slog.String("err", err.Error()))
		os.Exit(1)
	}

	suite := crypto.NewSuite(cfg.Credential.Secret, cfg.Update.Secret)
	roles := service.NewRoleService(cfg.UserEmailDomains, cfg.AdminEmailDomains)
	tokens := service.NewTokenService(issuer, cfg.JWT.AccessTTLSeconds, cfg.JWT.RefreshTTLDays, repos.RefreshTokens)
	emails := service.NewEmailService(&cfg.Email, repos.EmailCodes, log)
	github := service.NewGitHubClient(&cfg.Github)
	credSvc := service.NewCredentialService(service.NewWebDAVConfigAdapter(&cfg.WebDAV), repos.CredentialLogs)
	updateSvc := service.NewUpdateService(suite, repos.AppVersions, repos.UpdateURLLogs, cfg.Update.TTLSeconds)
	limiter := ratelimit.NewInMemory(ratelimit.DefaultRules()...)
	var limiterOpt []ratelimit.Limiter
	if cfg.RateLimit.Enabled {
		limiterOpt = append(limiterOpt, limiter)
	}
	authSvc := service.NewAuthService(repos.Users, repos.Identities, repos.AdminGithub, tokens, roles, emails, github, repos.AuditLogs, log, limiterOpt...)
	githubOAuth := service.NewGithubOAuthService(authSvc, github, repos.OAuthTransactions, &cfg.Github)
	qqAuth := service.NewQqAuthService(authSvc, service.NewQqClient(&cfg.Qq))
	adminSvc := service.NewAdminService(db, repos.AppVersions, repos.UpdateURLLogs, repos.CredentialLogs, repos.AuditLogs)

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	// Gin's default trusts every proxy for X-Forwarded-For, which would let
	// any caller forge the client IP used by rate limits and audit rows.
	if err := r.SetTrustedProxies(cfg.Server.TrustedProxies); err != nil {
		log.Error("set trusted proxies failed", slog.String("err", err.Error()))
		os.Exit(1)
	}
	r.Use(middleware.BodyLimit(64 << 10))
	r.Use(middleware.TraceID())
	r.Use(middleware.Recovery(log))
	r.Use(middleware.RequestLogger(log))
	r.Use(middleware.CORS())

	app.RegisterRoutes(r, &app.Deps{
		Config:           cfg,
		Logger:           log,
		JWTIssuer:        issuer,
		Limiter:          limiter,
		Users:            repos.Users,
		RateLimitEnabled: cfg.RateLimit.Enabled,
		Auth:             authSvc,
		Credentials:      credSvc,
		Updates:          updateSvc,
		Tokens:           tokens,
		GithubOAuth:      githubOAuth,
		Qq:               qqAuth,
		Admin:            adminSvc,
	})

	srv := &app.Server{
		Addr:         ":" + strconv.Itoa(cfg.Server.Port),
		Handler:      r,
		Log:          log,
		ReadTimeout:  time.Duration(cfg.Server.ReadTimeoutSeconds) * time.Second,
		WriteTimeout: time.Duration(cfg.Server.WriteTimeoutSeconds) * time.Second,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	go func() {
		log.Info("server starting",
			slog.String("addr", srv.Addr),
			slog.String("driver", cfg.Database.Driver),
			slog.String("env", cfg.App.Env),
		)
		if err := srv.ListenAndServe(); err != nil {
			log.Info("server stopped", slog.String("err", err.Error()))
			cancel()
		}
	}()

	<-ctx.Done()
	log.Info("shutdown signal received")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("graceful shutdown failed", slog.String("err", err.Error()))
	}
	log.Info("bye")
}
