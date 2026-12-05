package config

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadDefaults(t *testing.T) {
	// Make sure no env overrides leak in.
	t.Setenv("APP_ENV", "")
	t.Setenv("SERVER_PORT", "")
	t.Setenv("DATABASE_DRIVER", "")
	t.Setenv("JWT_SECRET", "")
	_ = os.Unsetenv("APP_ENV")

	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, "dev", cfg.App.Env)
	assert.Equal(t, 8080, cfg.Server.Port)
	assert.Equal(t, "sqlite", cfg.Database.Driver)
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("SERVER_PORT", "9090")
	t.Setenv("DATABASE_DRIVER", "postgres")
	t.Setenv("DATABASE_URL", "postgres://localhost/x")
	t.Setenv("JWT_SECRET", "a-very-long-secret-string-here")

	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, 9090, cfg.Server.Port)
	assert.Equal(t, "postgres", cfg.Database.Driver)
	assert.Equal(t, "postgres://localhost/x", cfg.Database.URL)
}

func TestInvalidDriver(t *testing.T) {
	t.Setenv("DATABASE_DRIVER", "oracle")
	_, err := Load("")
	assert.Error(t, err)
}

func prodEnv(t *testing.T) {
	t.Helper()
	t.Setenv("APP_ENV", "prod")
	t.Setenv("GITHUB_CLIENT_ID", "id")
	t.Setenv("GITHUB_CLIENT_SECRET", "secret")
	t.Setenv("GITHUB_REDIRECT_URI", "https://api.example.com/api/v1/auth/github/callback")
	t.Setenv("QQ_APP_ID", "100123456")
	// Prod also requires real WebDAV accounts (the shipped defaults are
	// placeholders and would otherwise be handed to every user).
	t.Setenv("WEBDAV_BASE_URL", "https://dav.internal.example.net")
	t.Setenv("WEBDAV_READONLY_USERNAME", "ro-account")
	t.Setenv("WEBDAV_READONLY_PASSWORD", "ro-9f2c1b7e4a6d8350c2b1")
	t.Setenv("WEBDAV_ADMIN_USERNAME", "rw-account")
	t.Setenv("WEBDAV_ADMIN_PASSWORD", "rw-3d9e5c1b08f4627ad3e")
	// Console mode writes login codes to the log, so prod needs SMTP.
	t.Setenv("EMAIL_MODE", "smtp")
	t.Setenv("SMTP_HOST", "smtp.internal.example.net")
	t.Setenv("SMTP_FROM", "no-reply@internal.example.net")
}

// strongSecrets sets the three signing secrets to prod-acceptable values.
func strongSecrets(t *testing.T) {
	t.Helper()
	t.Setenv("JWT_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("CREDENTIAL_SECRET", "fedcba9876543210fedcba9876543210")
	t.Setenv("UPDATE_URL_SECRET", "00112233445566778899aabbccddeeff")
}

func TestProdRejectsDefaultSecrets(t *testing.T) {
	prodEnv(t)
	// Secrets left at their change-me defaults.
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must be a strong random value")
}

func TestProdRejectsShortSecrets(t *testing.T) {
	prodEnv(t)
	t.Setenv("JWT_SECRET", "short")
	t.Setenv("CREDENTIAL_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("UPDATE_URL_SECRET", "0123456789abcdef0123456789abcdef")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "jwt.secret")
}

func TestProdAcceptsStrongSecrets(t *testing.T) {
	prodEnv(t)
	strongSecrets(t)
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, "prod", cfg.App.Env)
}

func TestProdRejectsGithubMock(t *testing.T) {
	prodEnv(t)
	strongSecrets(t)
	t.Setenv("GITHUB_MOCK", "true")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "github.mock")
}

func TestProdValidationIgnoresEnvCase(t *testing.T) {
	prodEnv(t)
	strongSecrets(t)
	t.Setenv("APP_ENV", "PROD")
	t.Setenv("GITHUB_MOCK", "true")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "github.mock")
}

func TestProdRejectsPlaceholderWebDAV(t *testing.T) {
	prodEnv(t)
	strongSecrets(t)
	// Default placeholder accounts must not survive prod validation.
	t.Setenv("WEBDAV_READONLY_USERNAME", "readonly_user")
	t.Setenv("WEBDAV_READONLY_PASSWORD", "readonly_password")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "webdav.readonly")
}

func TestProdRejectsInsecureWebDAVBaseURL(t *testing.T) {
	prodEnv(t)
	strongSecrets(t)
	t.Setenv("WEBDAV_BASE_URL", "http://dav.internal.example.net")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "webdav.base-url")
}

func TestProdRejectsForeignQqEndpoint(t *testing.T) {
	prodEnv(t)
	strongSecrets(t)
	t.Setenv("QQ_ME_URL", "https://attacker.example.com/oauth2.0/me")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "qq.me-url")
}

func TestProdRejectsConsoleEmail(t *testing.T) {
	prodEnv(t)
	strongSecrets(t)
	t.Setenv("EMAIL_MODE", "console")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "email.mode")
}

func TestRejectsUnknownEmailMode(t *testing.T) {
	t.Setenv("APP_ENV", "dev")
	t.Setenv("EMAIL_MODE", "carrier-pigeon")
	_, err := Load("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "email.mode")
}

func TestSmtpEnvAliases(t *testing.T) {
	t.Setenv("APP_ENV", "dev")
	// The documented SMTP_* names must bind (the default key→env mapping
	// would only read EMAIL_SMTP_*).
	t.Setenv("EMAIL_MODE", "smtp")
	t.Setenv("SMTP_HOST", "smtp.example.net")
	t.Setenv("SMTP_PORT", "587")
	t.Setenv("SMTP_FROM", "no-reply@example.net")
	t.Setenv("SMTP_TLS", "starttls")
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, "smtp.example.net", cfg.Email.SMTP.Host)
	assert.Equal(t, 587, cfg.Email.SMTP.Port)
	assert.Equal(t, "no-reply@example.net", cfg.Email.SMTP.From)
	assert.Equal(t, "starttls", cfg.Email.SMTP.TLS)
}

func TestTrustedProxiesDefaultToLoopback(t *testing.T) {
	t.Setenv("APP_ENV", "dev")
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, []string{"127.0.0.1/32", "::1/128"}, cfg.Server.TrustedProxies)
}

func TestTrustedProxiesFromEnv(t *testing.T) {
	t.Setenv("APP_ENV", "dev")
	t.Setenv("SERVER_TRUSTED_PROXIES", "172.16.0.0/12,10.0.0.0/8")
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, []string{"172.16.0.0/12", "10.0.0.0/8"}, cfg.Server.TrustedProxies)
}

func TestGithubConfigMirrorsAppEnv(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, "test", cfg.Github.AppEnv)
}

func TestUpdateSecretEnvAliases(t *testing.T) {
	prodEnv(t)
	t.Setenv("JWT_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("CREDENTIAL_SECRET", "fedcba9876543210fedcba9876543210")
	// Legacy fallback name still works.
	t.Setenv("UPDATE_SECRET", "00112233445566778899aabbccddeeff")
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, "00112233445566778899aabbccddeeff", cfg.Update.Secret)
}
