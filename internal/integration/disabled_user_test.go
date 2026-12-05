package integration

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"resdownload.com/backend/internal/model"
)

func strPtr(s string) *string { return &s }

// TestDisabledUserIsRejectedEverywhere covers the account-status checks that
// used to exist only on the GitHub and QQ paths.
func TestDisabledUserIsRejectedEverywhere(t *testing.T) {
	env := newTestEnv(t)

	// 1. An account that is already disabled cannot complete an email login.
	disabled := &model.User{
		ID:        uuid.NewString(),
		Email:     strPtr("disabled@qq.com"),
		Role:      model.RoleUser,
		Status:    model.UserStatusDisabled,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	require.NoError(t, env.repos.Users.Create(disabled))

	status, _ := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "disabled@qq.com"}, "")
	require.Equal(t, http.StatusOK, status)
	otp := readLatestOTPCode(t, env, "disabled@qq.com")

	status, body := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/login", map[string]any{
		"email": "disabled@qq.com", "code": otp,
	}, "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.EqualValues(t, 10003, body["code"])

	// 2. A live session stops working as soon as the account is disabled.
	status, _ = env.doJSON(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "")
	require.Equal(t, http.StatusOK, status)
	otp = readLatestOTPCode(t, env, "u@qq.com")
	status, body = env.doJSON(t, http.MethodPost, "/api/v1/auth/email/login", map[string]any{
		"email": "u@qq.com", "code": otp,
	}, "")
	require.Equal(t, http.StatusOK, status)
	data := body["data"].(map[string]any)
	access := data["accessToken"].(string)
	refresh := data["refreshToken"].(string)

	user, err := env.repos.Users.GetByEmail("u@qq.com")
	require.NoError(t, err)
	require.NotNil(t, user)
	user.Status = model.UserStatusDisabled
	require.NoError(t, env.repos.Users.Update(user))

	// 403 (not 401) proves the token itself verified and the account was
	// found, but is no longer active.
	status, body = env.doJSON(t, http.MethodGet, "/api/v1/auth/me", nil, access)
	assert.Equal(t, http.StatusForbidden, status)
	assert.EqualValues(t, 10003, body["code"])

	status, body = env.doJSON(t, http.MethodPost, "/api/v1/webdav/credential", map[string]any{}, access)
	assert.Equal(t, http.StatusForbidden, status)
	assert.EqualValues(t, 10003, body["code"])

	// Refresh must not mint a new session for a disabled account.
	status, body = env.doJSON(t, http.MethodPost, "/api/v1/auth/refresh",
		map[string]string{"refreshToken": refresh}, "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.EqualValues(t, 10003, body["code"])
}

// TestRoleChangeTakesEffectOnLiveToken proves the admin gate reads the account
// record instead of trusting the role baked into the access token.
func TestRoleChangeTakesEffectOnLiveToken(t *testing.T) {
	env := newTestEnv(t)
	admin := loginAdminUser(t, env)

	adminUser, err := env.repos.Users.GetByEmail("admin@admin.example.com")
	require.NoError(t, err)
	require.NotNil(t, adminUser)
	require.Equal(t, model.RoleAdmin, adminUser.Role)

	adminUser.Role = model.RoleUser
	require.NoError(t, env.repos.Users.Update(adminUser))

	status, body := env.doJSON(t, http.MethodGet, "/api/v1/admin/versions", nil, admin)
	assert.Equal(t, http.StatusForbidden, status)
	assert.EqualValues(t, 10003, body["code"])

	// The same token must also stop receiving READ_WRITE WebDAV credentials.
	status, body = env.doJSON(t, http.MethodPost, "/api/v1/webdav/credential", map[string]any{}, admin)
	require.Equal(t, http.StatusOK, status)
	cred := body["data"].(map[string]any)
	assert.Equal(t, "READ_ONLY", cred["permission"])
}
