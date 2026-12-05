package handler

import (
	"errors"
	"io"
	"log/slog"

	"github.com/gin-gonic/gin"

	"resdownload.com/backend/internal/dto"
	"resdownload.com/backend/internal/middleware"
	"resdownload.com/backend/internal/model"
	"resdownload.com/backend/internal/pkg/crypto"
	"resdownload.com/backend/internal/pkg/response"
	"resdownload.com/backend/internal/service"
)

// WebDAVHandler exposes the /webdav/* endpoints.
type WebDAVHandler struct {
	svc            *service.CredentialService
	log            *slog.Logger
	// allowPlaintext gates the legacy plaintext branch (webdav.allow-plaintext).
	allowPlaintext bool
}

// NewWebDAVHandler constructs a WebDAVHandler.
func NewWebDAVHandler(svc *service.CredentialService, log *slog.Logger, allowPlaintext bool) *WebDAVHandler {
	return &WebDAVHandler{svc: svc, log: log, allowPlaintext: allowPlaintext}
}

// Issue handles POST /api/v1/webdav/credential.
func (h *WebDAVHandler) Issue(c *gin.Context) {
	uid := middleware.UserIDFromContext(c)
	role := model.Role(middleware.RoleFromContext(c))
	if role == "" {
		response.Fail(c, response.ErrUnauthorized)
		return
	}
	// The body is optional, but a malformed one must not silently fall through
	// to the plaintext branch: a client that asked for the encrypted envelope
	// would otherwise receive the shared WebDAV password in cleartext.
	var req dto.CredentialRequest
	if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
		response.Fail(c, response.ErrCredentialInvalid)
		return
	}

	if req.ClientPublicKey != "" {
		if req.KeyType != "" && req.KeyType != crypto.KeyTypeV1 {
			response.Fail(c, response.ErrCredentialInvalid)
			return
		}
		cred, err := h.svc.IssueEncrypted(role, req.ClientPublicKey)
		if err != nil {
			logRequestError(h.log, c, "webdav_credential_encrypted", err)
			response.Fail(c, response.ErrCredentialInvalid)
			return
		}
		h.svc.Log(c.Request.Context(), uid, string(role), cred.Permission, crypto.KeyTypeV1, clientIP(c), userAgent(c))
		response.OK(c, cred)
		return
	}

	if !h.allowPlaintext {
		response.Fail(c, response.ErrCredentialInvalid)
		return
	}

	cred, err := h.svc.IssuePlaintext(role)
	if err != nil {
		logRequestError(h.log, c, "webdav_credential", err)
		response.Fail(c, response.ErrCredentialNotFound)
		return
	}
	h.svc.Log(c.Request.Context(), uid, string(role), cred.Permission, "", clientIP(c), userAgent(c))
	response.OK(c, cred)
}
