// Package mailer delivers transactional mail (login codes) over SMTP.
//
// It exists because net/smtp alone cannot talk to an implicit-TLS server
// (port 465), which is the port the shipped configuration defaults to; every
// send used to fail silently. Delivery failures are returned to the caller so
// a "200 but no mail" outcome is impossible.
package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Mailer delivers one message.
type Mailer interface {
	Send(ctx context.Context, to, subject, body string) error
}

// TLSMode selects how the SMTP session is secured.
type TLSMode string

const (
	// TLSImplicit wraps the connection in TLS before the SMTP greeting (465).
	TLSImplicit TLSMode = "implicit"
	// TLSStartTLS upgrades a plaintext connection (587).
	TLSStartTLS TLSMode = "starttls"
	// TLSNone sends over a plaintext connection (25, local relays only).
	TLSNone TLSMode = "none"
)

// SMTPConfig configures the SMTP mailer.
//
// TLS is implicit | starttls | none; empty infers it from the port (465
// implicit, 587 starttls, anything else plaintext). TLSConfig overrides the
// default TLS settings (custom CA bundle, or a test server's certificate);
// ServerName and MinVersion are filled in when left empty.
type SMTPConfig struct {
	Host          string
	Port          int
	Username      string
	Password      string
	From          string
	TLS           string
	TLSConfig     *tls.Config
	Timeout       time.Duration
	MaxConcurrent int
}

// SMTP is a Mailer backed by an SMTP server.
type SMTP struct {
	cfg  SMTPConfig
	mode TLSMode
	sem  chan struct{}
}

// NewSMTP builds an SMTP mailer.
func NewSMTP(cfg SMTPConfig) *SMTP {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 8
	}
	return &SMTP{
		cfg:  cfg,
		mode: ResolveTLSMode(cfg.TLS, cfg.Port),
		sem:  make(chan struct{}, cfg.MaxConcurrent),
	}
}

// ResolveTLSMode maps the configured mode (or the port) to a TLSMode.
func ResolveTLSMode(mode string, port int) TLSMode {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case string(TLSImplicit):
		return TLSImplicit
	case string(TLSStartTLS):
		return TLSStartTLS
	case string(TLSNone):
		return TLSNone
	}
	switch port {
	case 465:
		return TLSImplicit
	case 587:
		return TLSStartTLS
	default:
		return TLSNone
	}
}

func (m *SMTP) addr() string {
	return net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
}

// Send delivers one message and returns an error on any failure.
func (m *SMTP) Send(ctx context.Context, to, subject, body string) error {
	if err := validateAddress("from", m.cfg.From); err != nil {
		return err
	}
	if err := validateAddress("to", to); err != nil {
		return err
	}
	if strings.ContainsAny(subject, "\r\n") {
		return errors.New("mailer: subject must not contain line breaks")
	}

	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	sendCtx, cancel := context.WithTimeout(ctx, m.cfg.Timeout)
	defer cancel()

	conn, err := m.dial(sendCtx)
	if err != nil {
		return fmt.Errorf("mailer: dial %s: %w", m.addr(), err)
	}
	client, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("mailer: smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()

	if m.mode == TLSStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("mailer: server does not support STARTTLS")
		}
		if err := client.StartTLS(m.tlsConfig()); err != nil {
			return fmt.Errorf("mailer: starttls: %w", err)
		}
	}
	if m.cfg.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("mailer: server does not support AUTH")
		}
		auth := smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("mailer: auth: %w", err)
		}
	}
	if err := client.Mail(m.cfg.From); err != nil {
		return fmt.Errorf("mailer: mail from: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("mailer: rcpt to: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("mailer: data: %w", err)
	}
	if _, err := io.WriteString(w, buildMessage(m.cfg.From, to, subject, body)); err != nil {
		_ = w.Close()
		return fmt.Errorf("mailer: write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mailer: finish body: %w", err)
	}
	return client.Quit()
}

// dial opens the transport, wrapping it in TLS for implicit-TLS servers.
func (m *SMTP) dial(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: m.cfg.Timeout}
	raw, err := dialer.DialContext(ctx, "tcp", m.addr())
	if err != nil {
		return nil, err
	}
	if m.mode != TLSImplicit {
		return raw, nil
	}
	tlsConn := tls.Client(raw, m.tlsConfig())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tlsConn, nil
}

// tlsConfig returns the TLS settings for this session.
func (m *SMTP) tlsConfig() *tls.Config {
	if m.cfg.TLSConfig != nil {
		cfg := m.cfg.TLSConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = m.cfg.Host
		}
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		return cfg
	}
	return &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}
}

// buildMessage renders an RFC 5322 message with a UTF-8 plain-text body.
func buildMessage(from, to, subject, body string) string {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\r\n") {
		b.WriteString("\r\n")
	}
	return b.String()
}

// validateAddress rejects empty addresses and header-injection attempts.
func validateAddress(name, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return fmt.Errorf("mailer: %s address is empty", name)
	}
	if strings.ContainsAny(addr, "\r\n") {
		return fmt.Errorf("mailer: %s address must not contain line breaks", name)
	}
	return nil
}

// Console writes the message to the log instead of sending it. Development
// and tests only: prod rejects console mode during config validation.
type Console struct {
	Log *slog.Logger
}

// NewConsole builds a console mailer.
func NewConsole(log *slog.Logger) *Console { return &Console{Log: log} }

// Send logs the message.
func (c *Console) Send(_ context.Context, to, subject, body string) error {
	if c.Log == nil {
		return errors.New("mailer: console mailer has no logger")
	}
	c.Log.Info("mailer: console delivery",
		slog.String("to", to),
		slog.String("subject", subject),
		slog.String("body", body),
	)
	return nil
}
