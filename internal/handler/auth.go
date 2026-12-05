package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"resdownload.com/backend/internal/config"
	"resdownload.com/backend/internal/dto"
	"resdownload.com/backend/internal/middleware"
	"resdownload.com/backend/internal/pkg/response"
	"resdownload.com/backend/internal/ratelimit"
	"resdownload.com/backend/internal/service"
)

// AuthHandler exposes the /auth/* endpoints.
type AuthHandler struct {
	auth        *service.AuthService
	qq          *service.QqAuthService
	githubOAuth *service.GithubOAuthService
	limiter     ratelimit.Limiter
	cfg         *config.Config
	log         *slog.Logger
}

// NewAuthHandler constructs an AuthHandler. The limiter argument is
// accepted so future per-route limits can be added without changing the
// constructor signature.
func NewAuthHandler(auth *service.AuthService, limiter ratelimit.Limiter, cfg *config.Config, log *slog.Logger, qq *service.QqAuthService, githubOAuth ...*service.GithubOAuthService) *AuthHandler {
	h := &AuthHandler{auth: auth, limiter: limiter, cfg: cfg, log: log, qq: qq}
	if len(githubOAuth) > 0 {
		h.githubOAuth = githubOAuth[0]
	}
	return h
}

// SendEmailCode handles POST /api/v1/auth/email/code.
func (h *AuthHandler) SendEmailCode(c *gin.Context) {
	var req dto.EmailCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeBadRequest(c, response.CodeInvalidRequest, "invalid_request")
		return
	}
	ttl, err := h.auth.SendEmailCode(requestContext(c), req.Email)
	if err != nil {
		logRequestError(h.log, c, "send_email_code", err)
		if errors.Is(err, service.ErrEmailDelivery) {
			// The code was never handed to the mail transport; say so instead
			// of returning a success envelope the user cannot act on.
			response.Fail(c, response.ErrEmailSendFailed)
			return
		}
		h.failWithRateLimitHint(c, err)
		return
	}
	response.OK(c, dto.EmailCodeResult{ExpiresIn: int(ttl.Seconds())})
}

// failWithRateLimitHint writes the error envelope and, for per-address OTP
// limits enforced inside the service, the matching Retry-After header.
func (h *AuthHandler) failWithRateLimitHint(c *gin.Context, err error) {
	if errors.Is(err, response.ErrRateLimited) && h.limiter != nil {
		if d := h.limiter.RetryAfter("email_code_per_email"); d > 0 {
			secs := int(d / time.Second)
			if secs < 1 {
				secs = 1
			}
			c.Header("Retry-After", strconv.Itoa(secs))
		}
	}
	response.Fail(c, err)
}

// EmailLogin handles POST /api/v1/auth/email/login.
func (h *AuthHandler) EmailLogin(c *gin.Context) {
	var req dto.EmailLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeBadRequest(c, response.CodeInvalidRequest, "invalid_request")
		return
	}
	result, err := h.auth.EmailLogin(requestContext(c), req.Email, req.Code, req.DeviceID)
	if err != nil {
		logRequestError(h.log, c, "email_login", err)
		h.failWithRateLimitHint(c, err)
		return
	}
	response.OK(c, result)
}

// QqLogin handles POST /api/v1/auth/qq/login.
func (h *AuthHandler) QqLogin(c *gin.Context) {
	if h.qq == nil {
		response.Fail(c, response.ErrQqAuthFailed)
		return
	}
	var req dto.QqLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeBadRequest(c, response.CodeInvalidRequest, "invalid_request")
		return
	}
	result, err := h.qq.Login(requestContext(c), req.AccessToken, req.OpenID, req.DeviceID)
	if err != nil {
		logRequestError(h.log, c, "qq_login", err)
		response.Fail(c, err)
		return
	}
	response.OK(c, result)
}

func (h *AuthHandler) GithubStart(c *gin.Context) {
	if h.githubOAuth == nil {
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	if c.Query("code_challenge_method") != "S256" {
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	location, err := h.githubOAuth.Start(c.Query("code_challenge"), c.Query("app_state"), time.Now())
	if err != nil {
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	c.Redirect(http.StatusFound, location)
}

func (h *AuthHandler) GithubCallback(c *gin.Context) {
	if h.githubOAuth == nil {
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	if githubError := c.Query("error"); githubError != "" {
		if redirect, appState, ok := h.githubOAuth.Cancelled(c.Query("state"), time.Now()); ok {
			location := redirect + "?error=access_denied&app_state=" + url.QueryEscape(appState)
			c.Header("Cache-Control", "no-store")
			c.Header("Referrer-Policy", "no-referrer")
			c.Redirect(http.StatusFound, location)
			return
		}
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	redirect, appState, code, err := h.githubOAuth.Callback(c.Request.Context(), c.Query("code"), c.Query("state"), time.Now())
	if err != nil {
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	location := redirect + "?code=" + url.QueryEscape(code) + "&app_state=" + url.QueryEscape(appState)
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Redirect(http.StatusFound, location)
}

func (h *AuthHandler) GithubComplete(c *gin.Context) {
	if h.githubOAuth == nil {
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	var req dto.GitHubCompleteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeBadRequest(c, response.CodeInvalidRequest, "invalid_request")
		return
	}
	result, err := h.githubOAuth.Complete(requestContext(c), req.Code, req.CodeVerifier, req.DeviceID, time.Now())
	if err != nil {
		response.Fail(c, response.ErrGithubAuthFailed)
		return
	}
	response.OK(c, result)
}

// Refresh handles POST /api/v1/auth/refresh.
func (h *AuthHandler) Refresh(c *gin.Context) {
	var req dto.RefreshTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeBadRequest(c, response.CodeInvalidRequest, "invalid_request")
		return
	}
	result, err := h.auth.Refresh(requestContext(c), req.RefreshToken)
	if err != nil {
		logRequestError(h.log, c, "refresh", err)
		response.Fail(c, err)
		return
	}
	response.OK(c, result)
}

// Logout handles POST /api/v1/auth/logout.
func (h *AuthHandler) Logout(c *gin.Context) {
	uid := middleware.UserIDFromContext(c)
	var req dto.RefreshTokenRequest
	_ = c.ShouldBindJSON(&req) // body is optional
	if err := h.auth.Logout(requestContext(c), uid, req.RefreshToken); err != nil {
		logRequestError(h.log, c, "logout", err)
		response.Fail(c, err)
		return
	}
	response.OK(c, gin.H{"status": "ok"})
}

// Me handles GET /api/v1/auth/me.
func (h *AuthHandler) Me(c *gin.Context) {
	uid := middleware.UserIDFromContext(c)
	user, err := h.auth.Me(uid)
	if err != nil {
		logRequestError(h.log, c, "me", err)
		response.Fail(c, err)
		return
	}
	response.OK(c, user)
}
