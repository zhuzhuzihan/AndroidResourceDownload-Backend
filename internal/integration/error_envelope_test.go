package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"resdownload.com/backend/internal/pkg/crypto"
	"resdownload.com/backend/internal/repository"
)

// TestErrorEnvelopesNeverUseZeroCode locks in the contract clients rely on:
// they decide success by code == 0, so no error response may carry it.
func TestErrorEnvelopesNeverUseZeroCode(t *testing.T) {
	env := newTestEnv(t)
	admin := loginAdminUser(t, env)
	env.seedAppVersion(t, 9, "0.9.0", false)
	env.seedAppVersion(t, 10, "1.0.0", false)

	cases := []struct {
		name   string
		method string
		path   string
		body   any
		token  string
		status int
		code   float64
	}{
		{
			name: "malformed body", method: http.MethodPost, path: "/api/v1/auth/email/code",
			body: "not-an-object", status: http.StatusBadRequest, code: 40000,
		},
		{
			name: "missing required field", method: http.MethodPost, path: "/api/v1/auth/email/code",
			body: map[string]string{}, status: http.StatusBadRequest, code: 40000,
		},
		{
			name: "duplicate version", method: http.MethodPost, path: "/api/v1/admin/versions",
			body:  map[string]any{"versionCode": 10, "versionName": "1.0.0", "targetUrl": "https://cdn.example.com/1.0.0.apk"},
			token: admin, status: http.StatusConflict, code: 30003,
		},
		{
			name: "older version", method: http.MethodPost, path: "/api/v1/admin/versions",
			body:  map[string]any{"versionCode": 8, "versionName": "0.8.0", "targetUrl": "https://cdn.example.com/0.8.0.apk"},
			token: admin, status: http.StatusBadRequest, code: 30004,
		},
		{
			name: "insecure target url", method: http.MethodPost, path: "/api/v1/admin/versions",
			body:  map[string]any{"versionCode": 11, "versionName": "1.1.0", "targetUrl": "http://cdn.example.com/1.1.0.apk"},
			token: admin, status: http.StatusBadRequest, code: 30007,
		},
		{
			name: "delete non-latest", method: http.MethodDelete, path: "/api/v1/admin/versions/9",
			token: admin, status: http.StatusConflict, code: 30005,
		},
		{
			name: "delete missing", method: http.MethodDelete, path: "/api/v1/admin/versions/99",
			token: admin, status: http.StatusNotFound, code: 30006,
		},
		{
			name: "invalid version code", method: http.MethodDelete, path: "/api/v1/admin/versions/abc",
			token: admin, status: http.StatusBadRequest, code: 40002,
		},
		{
			name: "invalid days", method: http.MethodGet, path: "/api/v1/admin/stats/issuance?days=0",
			token: admin, status: http.StatusBadRequest, code: 40002,
		},
		{
			name: "invalid window", method: http.MethodGet, path: "/api/v1/admin/alerts/sessions?windowH=9999",
			token: admin, status: http.StatusBadRequest, code: 40002,
		},
		{
			name: "unknown route", method: http.MethodGet, path: "/api/v1/nope",
			status: http.StatusNotFound, code: 40400,
		},
		{
			name: "wrong method", method: http.MethodGet, path: "/api/v1/auth/email/code",
			status: http.StatusMethodNotAllowed, code: 40000,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := env.doJSON(t, tc.method, tc.path, tc.body, tc.token)
			assert.Equal(t, tc.status, status)
			require.NotNil(t, body["code"], "response has no code field: %v", body)
			assert.EqualValues(t, tc.code, body["code"])
			assert.NotEqualValues(t, 0, body["code"], "error envelope must not use code 0")
		})
	}
}

// TestUpdateResolveInvalidClientKey covers the documented 30002 mapping: a
// malformed or weak client key is a client error, not a 500, and the attempt
// must be visible in the issuance stats.
func TestUpdateResolveInvalidClientKey(t *testing.T) {
	env := newTestEnv(t)
	env.seedAppVersion(t, 42, "1.2.0", false)
	access := loginEmailUser(t, env, "u@qq.com")

	_, body := env.doJSON(t, http.MethodGet, "/api/v1/update/info", nil, access)
	require.EqualValues(t, 0, body["code"])
	enc := body["data"].(map[string]any)["encryptedUrl"].(string)

	for _, key := range []string{"!!!not-base64!!!", "c2hvcnQ"} {
		status, resp := env.doJSON(t, http.MethodPost, "/api/v1/update/resolve", map[string]any{
			"encryptedUrl": enc, "clientPublicKey": key,
		}, access)
		assert.Equal(t, http.StatusBadRequest, status, "key=%q", key)
		assert.EqualValues(t, 30002, resp["code"], "key=%q", key)
	}

	// Failed attempts are recorded, and the issuance is never stored in
	// cleartext (it is a single-use bearer token).
	resolved := false
	items, total, err := env.repos.UpdateURLLogs.List(repository.UpdateLogFilter{Resolved: &resolved}, 10, 0)
	require.NoError(t, err)
	require.EqualValues(t, 2, total)
	for _, item := range items {
		assert.False(t, item.Resolved)
		assert.True(t, strings.HasPrefix(item.EncryptedURL, "sha256:"), "got %q", item.EncryptedURL)
		assert.NotContains(t, item.EncryptedURL, enc)
	}

	// The issuance is still redeemable with a well-formed key.
	_, cPub, err := crypto.GenerateECDHKeypair()
	require.NoError(t, err)
	status, resp := env.doJSON(t, http.MethodPost, "/api/v1/update/resolve", map[string]any{
		"encryptedUrl": enc, "clientPublicKey": b64url(cPub),
	}, access)
	assert.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 0, resp["code"])
}

// TestOversizedBodyIsRejected proves the global body cap is enforced before
// JSON binding can buffer an unbounded payload.
func TestOversizedBodyIsRejected(t *testing.T) {
	env := newTestEnv(t)
	huge := strings.Repeat("a", 128<<10)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/code",
		strings.NewReader(`{"email":"`+huge+`@qq.com"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &decoded))
	assert.EqualValues(t, 40000, decoded["code"])
}
