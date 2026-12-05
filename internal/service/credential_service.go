package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"resdownload.com/backend/internal/dto"
	"resdownload.com/backend/internal/model"
	"resdownload.com/backend/internal/pkg/crypto"
	"resdownload.com/backend/internal/repository"
)

// CredentialService builds WebDAV credential payloads and seals them for
// clients.
type CredentialService struct {
	cfg  WebDAVConfigProvider
	logs *repository.CredentialLogRepo
}

// WebDAVConfigProvider is the slice of config the service needs.
type WebDAVConfigProvider interface {
	BaseURL() string
	ForUser(role model.Role) (username, password, rootPath string, ttl time.Duration)
}

// NewCredentialService builds a CredentialService.
func NewCredentialService(cfg WebDAVConfigProvider, logs *repository.CredentialLogRepo) *CredentialService {
	return &CredentialService{cfg: cfg, logs: logs}
}

// BuildPayload composes the plaintext credential payload for the role. The
// payload is only ever returned inside an ECDH envelope (or, for legacy
// clients, over HTTPS); the server-side suite is not used here because that
// envelope had no consumer and could be replayed into /update/resolve.
func (s *CredentialService) BuildPayload(role model.Role) (*dto.CredentialPayload, error) {
	username, password, root, ttl := s.cfg.ForUser(role)
	if username == "" || password == "" {
		return nil, errors.New("credential_service: webdav account not configured for role")
	}
	now := time.Now()
	expiresAt := now.Add(ttl).Unix()
	jti := uuid.NewString()
	permission := "READ_ONLY"
	if role == model.RoleAdmin {
		permission = "READ_WRITE"
	}
	return &dto.CredentialPayload{
		BaseURL:    s.cfg.BaseURL(),
		Username:   username,
		Password:   password,
		RootPath:   root,
		Permission: permission,
		ExpiresAt:  expiresAt,
		JTI:        jti,
	}, nil
}

// IssuePlaintext is the legacy plaintext /webdav/credential body (HTTPS,
// JSON), kept for clients that do not send clientPublicKey.
func (s *CredentialService) IssuePlaintext(role model.Role) (*dto.CredentialResponse, error) {
	payload, err := s.BuildPayload(role)
	if err != nil {
		return nil, err
	}
	return &dto.CredentialResponse{
		BaseURL:    payload.BaseURL,
		Username:   payload.Username,
		Password:   payload.Password,
		RootPath:   payload.RootPath,
		Permission: payload.Permission,
		ExpiresAt:  payload.ExpiresAt,
	}, nil
}

// IssueEncrypted seals the credential payload for the holder of the
// base64url-encoded client X25519 public key (ECDH v1 envelope). The response
// carries no plaintext credential fields.
func (s *CredentialService) IssueEncrypted(role model.Role, clientPubB64 string) (*dto.CredentialResponse, error) {
	clientPub, err := base64.RawURLEncoding.DecodeString(clientPubB64)
	if err != nil {
		return nil, fmt.Errorf("credential_service: decode client key: %w", err)
	}
	payload, err := s.BuildPayload(role)
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("credential_service: marshal: %w", err)
	}
	serverPriv, _, err := crypto.GenerateECDHKeypair()
	if err != nil {
		return nil, fmt.Errorf("credential_service: keypair: %w", err)
	}
	serverPub, nonce, ct, err := crypto.SealForClient(serverPriv, clientPub, plaintext, crypto.ECDHScopeCredential)
	if err != nil {
		return nil, err
	}
	return &dto.CredentialResponse{
		Permission: payload.Permission,
		ExpiresAt:  payload.ExpiresAt,
		EncryptedCredential: &dto.EncryptedEnvelope{
			ServerPublicKey: base64.RawURLEncoding.EncodeToString(serverPub),
			Nonce:           base64.RawURLEncoding.EncodeToString(nonce),
			Ciphertext:      base64.RawURLEncoding.EncodeToString(ct),
			KeyType:         crypto.KeyTypeV1,
		},
	}, nil
}

// Log records a credential issuance event. Passwords are never stored.
// keyType is "" for legacy plaintext issuance.
func (s *CredentialService) Log(ctx context.Context, userID, role, permission, keyType, ip, userAgent string) {
	log := &model.WebDAVCredentialLog{
		ID:         uuid.NewString(),
		UserID:     nullableString(userID),
		Role:       role,
		Permission: permission,
		KeyType:    nullableString(keyType),
		IP:         nullableString(ip),
		UserAgent:  nullableString(userAgent),
	}
	if err := s.logs.Create(log); err != nil {
		slog.Default().Error("credential_service: log create failed", slog.String("err", err.Error()))
	}
}

func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
