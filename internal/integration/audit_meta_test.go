package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"resdownload.com/backend/internal/model"
	"resdownload.com/backend/internal/repository"
)

// doJSONFrom is doJSON with an explicit client address and extra headers, so
// tests can prove which IP the backend records.
func (e *testEnv) doJSONFrom(t *testing.T, method, path string, body any, token, remoteAddr string, headers map[string]string) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req)

	var decoded map[string]any
	raw := w.Body.Bytes()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Logf("response decode error: %v, raw=%s", err, string(raw))
		}
	}
	return w.Code, decoded
}

// TestLoginAuditRowCarriesClientIP is the regression test for the audit
// metadata that used to be dropped: handlers never attached the request
// context, so every login row had a NULL ip and the session alert could never
// fire on login activity.
func TestLoginAuditRowCarriesClientIP(t *testing.T) {
	env := newTestEnv(t)

	status, _ := env.doJSONFrom(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "", "203.0.113.10:1234", nil)
	require.Equal(t, http.StatusOK, status)
	otp := readLatestOTPCode(t, env, "u@qq.com")

	status, body := env.doJSONFrom(t, http.MethodPost, "/api/v1/auth/email/login",
		map[string]any{"email": "u@qq.com", "code": otp}, "", "203.0.113.10:1234",
		map[string]string{"X-Forwarded-For": "1.2.3.4", "User-Agent": "audit-test/1.0"})
	require.Equal(t, http.StatusOK, status)
	uid := body["data"].(map[string]any)["user"].(map[string]any)["id"].(string)

	items, total, err := env.repos.AuditLogs.List(
		repository.AuditLogFilter{UserID: &uid, Action: "login_success"}, 10, 0)
	require.NoError(t, err)
	require.EqualValues(t, 1, total)
	require.Len(t, items, 1)

	row := items[0]
	require.NotNil(t, row.IP, "audit row has no client ip")
	// The forged X-Forwarded-For must be ignored: no proxy is trusted here.
	assert.Equal(t, "203.0.113.10", *row.IP)
	require.NotNil(t, row.UserAgent)
	assert.Equal(t, "audit-test/1.0", *row.UserAgent)
	require.NotNil(t, row.Detail, "audit row dropped the per-event extras")
	assert.Contains(t, *row.Detail, "method=email")
}

// TestSessionAlertsIncludeRealLogins proves a real login contributes an IP to
// the alert signal (previously only credential issuance did).
func TestSessionAlertsIncludeRealLogins(t *testing.T) {
	env := newTestEnv(t)
	admin := loginAdminUser(t, env)

	status, body := env.doJSONFrom(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "", "198.51.100.1:1234", nil)
	require.Equal(t, http.StatusOK, status)
	otp := readLatestOTPCode(t, env, "u@qq.com")
	status, body = env.doJSONFrom(t, http.MethodPost, "/api/v1/auth/email/login",
		map[string]any{"email": "u@qq.com", "code": otp}, "", "198.51.100.1:1234", nil)
	require.Equal(t, http.StatusOK, status)
	uid := body["data"].(map[string]any)["user"].(map[string]any)["id"].(string)

	// Two more login rows for the same account from other addresses.
	for _, ip := range []string{"198.51.100.2", "198.51.100.3"} {
		ip := ip
		require.NoError(t, env.repos.AuditLogs.Create(&model.AuditLog{
			ID:        uuid.NewString(),
			UserID:    &uid,
			Action:    "login_success",
			IP:        &ip,
			CreatedAt: time.Now(),
		}))
	}

	status, body = env.doJSON(t, http.MethodGet,
		"/api/v1/admin/alerts/sessions?windowH=24&minIps=3", nil, admin)
	require.Equal(t, http.StatusOK, status)
	alerts := body["data"].(map[string]any)["alerts"].([]any)
	require.Len(t, alerts, 1, "the real login IP must be part of the alert signal")
	assert.Equal(t, uid, alerts[0].(map[string]any)["userId"])
	assert.EqualValues(t, 3, alerts[0].(map[string]any)["ipCount"])
}
