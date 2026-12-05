// Package handler hosts the Gin HTTP handlers.
package handler

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"resdownload.com/backend/internal/pkg/response"
	"resdownload.com/backend/internal/service"
)

// Health returns a static "ok" payload. Useful for docker-compose health
// checks and uptime monitors.
func Health(c *gin.Context) {
	response.OK(c, gin.H{"status": "ok"})
}

// clientIP returns the request remote IP (used by several handlers).
func clientIP(c *gin.Context) string { return c.ClientIP() }

// userAgent returns the User-Agent header or "".
func userAgent(c *gin.Context) string { return c.GetHeader("User-Agent") }

// requestContext attaches the client IP and User-Agent so service-layer audit
// rows record them (auth_service.auditEvent reads them from the context).
func requestContext(c *gin.Context) context.Context {
	return service.ContextWithRequestMeta(c.Request.Context(), clientIP(c), userAgent(c))
}

// writeBadRequest replies with a 400 using the supplied message. code must be
// a non-zero business code: clients decide success by `code == 0`, so a zero
// code on an error envelope would read as a successful response.
func writeBadRequest(c *gin.Context, code int, message string) {
	if code == 0 {
		code = response.CodeInvalidRequest
	}
	response.Fail(c, response.New(http.StatusBadRequest, code, message))
}

// logRequestError emits a structured warn log for unexpected handler failures.
func logRequestError(log *slog.Logger, c *gin.Context, action string, err error) {
	log.Warn("handler error",
		slog.String("action", action),
		slog.String("path", c.Request.URL.Path),
		slog.String("err", err.Error()),
		slog.String("trace_id", c.GetString("trace_id")),
	)
}
