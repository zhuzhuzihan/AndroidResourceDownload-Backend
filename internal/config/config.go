// Package config loads service configuration from a YAML file with
// environment variable overrides, powered by Viper.
package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/viper"
)

const androidOAuthCallbackURI = "com.resdownload.android://oauth/callback"

// Config is the fully parsed runtime configuration.
type Config struct {
	App        AppConfig        `mapstructure:"app"`
	Server     ServerConfig     `mapstructure:"server"`
	Database   DatabaseConfig   `mapstructure:"database"`
	JWT        JWTConfig        `mapstructure:"jwt"`
	Github     GithubConfig     `mapstructure:"github"`
	Qq         QqConfig         `mapstructure:"qq"`
	Email      EmailConfig      `mapstructure:"email"`
	WebDAV     WebDAVConfig     `mapstructure:"webdav"`
	Credential CredentialConfig `mapstructure:"credential"`
	Update     UpdateConfig     `mapstructure:"update"`
	// Email login is gated by AdminEmailDomains (ADMIN) and UserEmailDomains
	// (USER) only; see RoleService.
	AdminEmailDomains []string        `mapstructure:"admin-email-domains"`
	UserEmailDomains  []string        `mapstructure:"user-email-domains"`
	RateLimit         RateLimitConfig `mapstructure:"ratelimit"`
}

type AppConfig struct {
	Env  string `mapstructure:"env"`
	Name string `mapstructure:"name"`
}

type ServerConfig struct {
	Port                int `mapstructure:"port"`
	ReadTimeoutSeconds  int `mapstructure:"read-timeout-seconds"`
	WriteTimeoutSeconds int `mapstructure:"write-timeout-seconds"`
	// TrustedProxies lists the CIDRs of reverse proxies whose
	// X-Forwarded-For / X-Real-IP headers may be trusted. Gin's default is
	// "trust everything", which lets any caller forge the client IP used for
	// rate limiting and audit rows, so it must be configured explicitly.
	TrustedProxies []string `mapstructure:"trusted-proxies"`
}

type DatabaseConfig struct {
	Driver             string `mapstructure:"driver"`
	URL                string `mapstructure:"url"`
	MaxOpenConns       int    `mapstructure:"max-open-conns"`
	MaxIdleConns       int    `mapstructure:"max-idle-conns"`
	ConnMaxLifetimeMin int    `mapstructure:"conn-max-lifetime-minutes"`
}

type JWTConfig struct {
	Secret           string `mapstructure:"secret"`
	AccessTTLSeconds int    `mapstructure:"access-ttl-seconds"`
	RefreshTTLDays   int    `mapstructure:"refresh-ttl-days"`
	Issuer           string `mapstructure:"issuer"`
}

type GithubConfig struct {
	ClientID                 string `mapstructure:"client-id"`
	ClientSecret             string `mapstructure:"client-secret"`
	RedirectURI              string `mapstructure:"redirect-uri"`
	AppRedirectURI           string `mapstructure:"app-redirect-uri"`
	StateTTLSeconds          int    `mapstructure:"state-ttl-seconds"`
	CompletionCodeTTLSeconds int    `mapstructure:"completion-code-ttl-seconds"`
	Mock                     bool   `mapstructure:"mock"`
	// AppEnv mirrors app.env so the GitHub client can refuse mock mode in
	// prod without carrying the whole Config. Populated by Load.
	AppEnv string `mapstructure:"-"`
}

type QqConfig struct {
	AppID       string `mapstructure:"app-id"`
	MeURL       string `mapstructure:"me-url"`
	UserInfoURL string `mapstructure:"user-info-url"`
}

type EmailConfig struct {
	Mode           string `mapstructure:"mode"`
	OtpTTLSeconds  int    `mapstructure:"otp-ttl-seconds"`
	OtpMaxAttempts int    `mapstructure:"otp-max-attempts"`
	// SendTimeoutSeconds bounds one SMTP delivery attempt.
	SendTimeoutSeconds int `mapstructure:"send-timeout-seconds"`
	// MaxConcurrentSends caps in-flight SMTP sessions.
	MaxConcurrentSends int        `mapstructure:"max-concurrent-sends"`
	SMTP               SMTPConfig `mapstructure:"smtp"`
}

type SMTPConfig struct {
	Host     string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`
	From     string `mapstructure:"from"`
	// TLS is implicit | starttls | none; empty infers it from the port
	// (465 implicit, 587 starttls, anything else plaintext).
	TLS string `mapstructure:"tls"`
}

type WebDAVConfig struct {
	BaseURL                   string                 `mapstructure:"base-url"`
	Readonly                  WebDAVCredentialConfig `mapstructure:"readonly"`
	Admin                     WebDAVCredentialConfig `mapstructure:"admin"`
	UserCredentialTTLSeconds  int                    `mapstructure:"user-credential-ttl-seconds"`
	AdminCredentialTTLSeconds int                    `mapstructure:"admin-credential-ttl-seconds"`
	// AllowPlaintext keeps the legacy plaintext credential branch (clients that
	// do not send clientPublicKey) available. Set it to false once every
	// client uses the ECDH envelope.
	AllowPlaintext bool `mapstructure:"allow-plaintext"`
}

type WebDAVCredentialConfig struct {
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`
	RootPath string `mapstructure:"root-path"`
}

type CredentialConfig struct {
	Secret string `mapstructure:"secret"`
}

type UpdateConfig struct {
	Secret     string `mapstructure:"secret"`
	TTLSeconds int    `mapstructure:"ttl-seconds"`
}

type RateLimitConfig struct {
	Enabled bool `mapstructure:"enabled"`
}

// Load reads config.yaml (if present) and applies env overrides. The path
// argument may be empty, in which case only defaults + env are used.
func Load(path string) (*Config, error) {
	v := viper.New()
	setDefaults(v)

	if path != "" {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("config: read %s: %w", path, err)
		}
	}

	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	bindEnvs(v)

	cfg := &Config{}
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("config: unmarshal: %w", err)
	}
	cfg.Github.AppEnv = cfg.App.Env
	if err := validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("app.env", "dev")
	v.SetDefault("app.name", "webdavbox-backend")
	v.SetDefault("server.port", 8080)
	v.SetDefault("server.read-timeout-seconds", 15)
	v.SetDefault("server.write-timeout-seconds", 30)
	v.SetDefault("server.trusted-proxies", []string{"127.0.0.1/32", "::1/128"})
	v.SetDefault("database.driver", "sqlite")
	v.SetDefault("database.url", "data/dev.db")
	v.SetDefault("database.max-open-conns", 20)
	v.SetDefault("database.max-idle-conns", 5)
	v.SetDefault("database.conn-max-lifetime-minutes", 30)
	v.SetDefault("jwt.secret", "change-me-to-a-32-byte-random-string")
	v.SetDefault("jwt.access-ttl-seconds", 3600)
	v.SetDefault("jwt.refresh-ttl-days", 30)
	v.SetDefault("jwt.issuer", "webdavbox-backend")
	v.SetDefault("github.client-id", "")
	v.SetDefault("github.client-secret", "")
	v.SetDefault("github.redirect-uri", "https://api.example.com/api/v1/auth/github/callback")
	v.SetDefault("github.app-redirect-uri", androidOAuthCallbackURI)
	v.SetDefault("github.state-ttl-seconds", 600)
	v.SetDefault("github.completion-code-ttl-seconds", 90)
	v.SetDefault("github.mock", false)
	v.SetDefault("qq.app-id", "")
	v.SetDefault("qq.me-url", "https://graph.qq.com/oauth2.0/me")
	v.SetDefault("qq.user-info-url", "https://graph.qq.com/user/get_user_info")
	v.SetDefault("email.mode", "console")
	v.SetDefault("email.otp-ttl-seconds", 300)
	v.SetDefault("email.otp-max-attempts", 5)
	v.SetDefault("email.send-timeout-seconds", 15)
	v.SetDefault("email.max-concurrent-sends", 8)
	v.SetDefault("email.smtp.port", 465)
	v.SetDefault("email.smtp.from", "no-reply@example.com")
	v.SetDefault("email.smtp.tls", "")
	v.SetDefault("webdav.base-url", "https://dav.example.com")
	v.SetDefault("webdav.readonly.username", "readonly_user")
	v.SetDefault("webdav.readonly.password", "readonly_password")
	v.SetDefault("webdav.readonly.root-path", "/")
	v.SetDefault("webdav.admin.username", "admin_user")
	v.SetDefault("webdav.admin.password", "admin_password")
	v.SetDefault("webdav.admin.root-path", "/")
	v.SetDefault("webdav.user-credential-ttl-seconds", 3600)
	v.SetDefault("webdav.admin-credential-ttl-seconds", 900)
	v.SetDefault("webdav.allow-plaintext", true)
	v.SetDefault("credential.secret", "change-me-to-another-32-byte-random-string")
	v.SetDefault("update.secret", "change-me-too-32-bytes")
	v.SetDefault("update.ttl-seconds", 300)
	v.SetDefault("ratelimit.enabled", true)
	v.SetDefault("admin-email-domains", []string{})
	v.SetDefault("user-email-domains", []string{"qq.com"})
}

func bindEnvs(v *viper.Viper) {
	keys := []string{
		"app.env", "app.name",
		"server.port", "server.read-timeout-seconds", "server.write-timeout-seconds",
		"server.trusted-proxies",
		"database.driver", "database.url",
		"database.max-open-conns", "database.max-idle-conns", "database.conn-max-lifetime-minutes",
		"jwt.secret", "jwt.access-ttl-seconds", "jwt.refresh-ttl-days", "jwt.issuer",
		"github.client-id", "github.client-secret", "github.redirect-uri", "github.app-redirect-uri",
		"github.state-ttl-seconds", "github.completion-code-ttl-seconds", "github.mock",
		"qq.app-id", "qq.me-url", "qq.user-info-url",
		"email.mode", "email.otp-ttl-seconds", "email.otp-max-attempts",
		"email.send-timeout-seconds", "email.max-concurrent-sends",
		"email.smtp.host", "email.smtp.port", "email.smtp.username", "email.smtp.password", "email.smtp.from",
		"email.smtp.tls",
		"webdav.base-url",
		"webdav.readonly.username", "webdav.readonly.password", "webdav.readonly.root-path",
		"webdav.admin.username", "webdav.admin.password", "webdav.admin.root-path",
		"webdav.user-credential-ttl-seconds", "webdav.admin-credential-ttl-seconds",
		"webdav.allow-plaintext",
		"credential.secret",
		"update.secret", "update.ttl-seconds",
		"ratelimit.enabled",
	}
	for _, k := range keys {
		_ = v.BindEnv(k)
	}

	// Comma-separated email-domain lists. allowed-email-domains was removed:
	// it was parsed but never read, so operators who set only that key got
	// 403 email_domain_not_allowed for every login.
	_ = v.BindEnv("admin-email-domains")
	_ = v.BindEnv("user-email-domains")

	// Documented aliases (.env.example) that do not match the default
	// key→env mapping (update.secret would otherwise read UPDATE_SECRET, and
	// email.smtp.* would otherwise read EMAIL_SMTP_*).
	_ = v.BindEnv("update.secret", "UPDATE_URL_SECRET", "UPDATE_SECRET")
	_ = v.BindEnv("update.ttl-seconds", "UPDATE_URL_TTL_SECONDS", "UPDATE_TTL_SECONDS")
	_ = v.BindEnv("email.smtp.host", "SMTP_HOST", "EMAIL_SMTP_HOST")
	_ = v.BindEnv("email.smtp.port", "SMTP_PORT", "EMAIL_SMTP_PORT")
	_ = v.BindEnv("email.smtp.username", "SMTP_USERNAME", "EMAIL_SMTP_USERNAME")
	_ = v.BindEnv("email.smtp.password", "SMTP_PASSWORD", "EMAIL_SMTP_PASSWORD")
	_ = v.BindEnv("email.smtp.from", "SMTP_FROM", "EMAIL_SMTP_FROM")
	_ = v.BindEnv("email.smtp.tls", "SMTP_TLS", "EMAIL_SMTP_TLS")
}

func validate(cfg *Config) error {
	if cfg.JWT.AccessTTLSeconds <= 0 {
		return fmt.Errorf("config: jwt.access-ttl-seconds must be > 0")
	}
	if cfg.JWT.RefreshTTLDays <= 0 {
		return fmt.Errorf("config: jwt.refresh-ttl-days must be > 0")
	}
	if cfg.Database.Driver != "sqlite" && cfg.Database.Driver != "postgres" {
		return fmt.Errorf("config: database.driver must be sqlite or postgres")
	}
	if cfg.Github.StateTTLSeconds <= 0 || cfg.Github.CompletionCodeTTLSeconds <= 0 {
		return fmt.Errorf("config: github OAuth TTLs must be > 0")
	}
	if err := validateEmail(&cfg.Email); err != nil {
		return err
	}
	if !IsProd(cfg.App.Env) {
		return nil
	}

	// Everything below only applies to prod. Mock mode used to short-circuit
	// these checks, which turned one env var into both a validation bypass and
	// a fixed-identity login.
	if cfg.Github.Mock {
		return fmt.Errorf("config: github.mock must be false in prod")
	}
	if cfg.Github.ClientID == "" || cfg.Github.ClientSecret == "" {
		return fmt.Errorf("config: GitHub client credentials are required in prod")
	}
	if cfg.Qq.AppID == "" {
		return fmt.Errorf("config: qq.app-id is required in prod")
	}
	for _, s := range []struct {
		name  string
		value string
	}{
		{"jwt.secret", cfg.JWT.Secret},
		{"credential.secret", cfg.Credential.Secret},
		{"update.secret", cfg.Update.Secret},
	} {
		if len(s.value) < 32 || strings.Contains(s.value, "change-me") {
			return fmt.Errorf("config: %s must be a strong random value (>= 32 chars, not the placeholder) in prod", s.name)
		}
	}
	callback, err := url.Parse(cfg.Github.RedirectURI)
	if err != nil || callback.Scheme != "https" || callback.Host == "" {
		return fmt.Errorf("config: github.redirect-uri must be an absolute HTTPS URL in prod")
	}
	if cfg.Github.AppRedirectURI != androidOAuthCallbackURI {
		return fmt.Errorf("config: github.app-redirect-uri does not match the Android callback")
	}
	if !officialQqEndpoint(cfg.Qq.MeURL) || !officialQqEndpoint(cfg.Qq.UserInfoURL) {
		return fmt.Errorf("config: qq.me-url and qq.user-info-url must be https://graph.qq.com endpoints in prod")
	}
	if strings.ToLower(strings.TrimSpace(cfg.Email.Mode)) != "smtp" {
		return fmt.Errorf("config: email.mode must be smtp in prod (console writes login codes to the log)")
	}
	return validateWebDAV(cfg.WebDAV)
}

// IsProd reports whether the environment name selects production hardening.
// Matching is case-insensitive so APP_ENV=production-style values cannot
// silently skip validation.
func IsProd(env string) bool {
	return strings.EqualFold(strings.TrimSpace(env), "prod")
}

// validateEmail enforces a usable mail transport. Console mode writes the
// login code to the log, so prod additionally requires SMTP (see validate).
func validateEmail(cfg *EmailConfig) error {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	switch mode {
	case "console", "smtp":
	default:
		return fmt.Errorf("config: email.mode must be console or smtp")
	}
	if cfg.OtpTTLSeconds <= 0 || cfg.OtpMaxAttempts <= 0 {
		return fmt.Errorf("config: email.otp-ttl-seconds and email.otp-max-attempts must be > 0")
	}
	if cfg.SendTimeoutSeconds <= 0 || cfg.MaxConcurrentSends <= 0 {
		return fmt.Errorf("config: email.send-timeout-seconds and email.max-concurrent-sends must be > 0")
	}
	if mode == "smtp" {
		if strings.TrimSpace(cfg.SMTP.Host) == "" {
			return fmt.Errorf("config: email.smtp.host is required when email.mode=smtp")
		}
		if strings.TrimSpace(cfg.SMTP.From) == "" {
			return fmt.Errorf("config: email.smtp.from is required when email.mode=smtp")
		}
		switch cfg.SMTP.Port {
		case 25, 465, 587:
		default:
			return fmt.Errorf("config: email.smtp.port must be 25, 465 or 587")
		}
		switch strings.ToLower(strings.TrimSpace(cfg.SMTP.TLS)) {
		case "", "implicit", "starttls", "none":
		default:
			return fmt.Errorf("config: email.smtp.tls must be implicit, starttls or none")
		}
		if cfg.SMTP.Username != "" && cfg.SMTP.Password == "" {
			return fmt.Errorf("config: email.smtp.password is required when email.smtp.username is set")
		}
	}
	return nil
}

// officialQqEndpoint reports whether raw points at Tencent's identity API.
// qq.me-url is the source of truth for OpenID verification, so a prod
// deployment must not be able to point it at an arbitrary host.
func officialQqEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" {
		return false
	}
	return strings.EqualFold(u.Hostname(), "graph.qq.com")
}

// validateWebDAV rejects the shipped placeholder accounts in prod: they are
// non-empty, so the credential service would happily hand them to every user.
func validateWebDAV(c WebDAVConfig) error {
	base, err := url.Parse(strings.TrimSpace(c.BaseURL))
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return fmt.Errorf("config: webdav.base-url must be an absolute HTTPS URL in prod")
	}
	for _, cred := range []struct {
		name string
		cfg  WebDAVCredentialConfig
	}{
		{"webdav.readonly", c.Readonly},
		{"webdav.admin", c.Admin},
	} {
		if user := strings.TrimSpace(cred.cfg.Username); user == "" || placeholderValue(user) {
			return fmt.Errorf("config: %s.username must be set to a real account in prod", cred.name)
		}
		if len(cred.cfg.Password) < 16 || placeholderValue(cred.cfg.Password) {
			return fmt.Errorf("config: %s.password must be a strong non-default value (>= 16 chars) in prod", cred.name)
		}
	}
	return nil
}

// placeholderValue matches the defaults shipped in config.go / .env.example so
// prod cannot boot on them.
func placeholderValue(v string) bool {
	lower := strings.ToLower(v)
	for _, marker := range []string{"change-me", "password", "readonly_user", "admin_user", "example.com"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
