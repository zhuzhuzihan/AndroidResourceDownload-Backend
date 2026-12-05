package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"resdownload.com/backend/internal/config"
	"resdownload.com/backend/internal/model"
	"resdownload.com/backend/internal/pkg/mailer"
	"resdownload.com/backend/internal/pkg/response"
	"resdownload.com/backend/internal/repository"
)

// EmailService generates, stores, verifies and delivers OTP codes.
type EmailService struct {
	cfg    *config.EmailConfig
	codes  *repository.EmailCodeRepo
	log    *slog.Logger
	mailer mailer.Mailer
}

// ErrEmailDelivery marks a failure to hand the code to the mail transport.
// Handlers map it to email_send_failed, so "200 OK but no mail was sent" can
// no longer happen.
var ErrEmailDelivery = errors.New("email_service: delivery failed")

// NewEmailService builds the service with the transport implied by config.
func NewEmailService(cfg *config.EmailConfig, codes *repository.EmailCodeRepo, log *slog.Logger) *EmailService {
	return NewEmailServiceWithMailer(cfg, codes, log, mailerFromConfig(cfg, log))
}

// NewEmailServiceWithMailer lets tests inject a capturing transport.
func NewEmailServiceWithMailer(cfg *config.EmailConfig, codes *repository.EmailCodeRepo, log *slog.Logger, m mailer.Mailer) *EmailService {
	return &EmailService{cfg: cfg, codes: codes, log: log, mailer: m}
}

func mailerFromConfig(cfg *config.EmailConfig, log *slog.Logger) mailer.Mailer {
	if strings.EqualFold(strings.TrimSpace(cfg.Mode), "smtp") {
		return mailer.NewSMTP(mailer.SMTPConfig{
			Host:          cfg.SMTP.Host,
			Port:          cfg.SMTP.Port,
			Username:      cfg.SMTP.Username,
			Password:      cfg.SMTP.Password,
			From:          cfg.SMTP.From,
			TLS:           cfg.SMTP.TLS,
			Timeout:       time.Duration(cfg.SendTimeoutSeconds) * time.Second,
			MaxConcurrent: cfg.MaxConcurrentSends,
		})
	}
	return mailer.NewConsole(log)
}

// Generate retires any outstanding code for the address, stores a new one and
// delivers it. It returns the plaintext code (tests only) and the TTL.
func (s *EmailService) Generate(ctx context.Context, email string) (string, time.Duration, error) {
	normalized := strings.ToLower(strings.TrimSpace(email))
	code, err := randomDigits(6)
	if err != nil {
		return "", 0, fmt.Errorf("email_service: code: %w", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(code), bcrypt.DefaultCost)
	if err != nil {
		return "", 0, fmt.Errorf("email_service: hash: %w", err)
	}
	now := time.Now()
	ttl := time.Duration(s.cfg.OtpTTLSeconds) * time.Second

	// Only the newest code may be redeemed.
	if err := s.codes.ConsumeAllForEmail(normalized, now); err != nil {
		return "", 0, err
	}
	record := &model.EmailVerificationCode{
		ID:        uuid.NewString(),
		Email:     normalized,
		CodeHash:  string(hash),
		Purpose:   "LOGIN",
		ExpiresAt: now.Add(ttl),
		CreatedAt: now,
	}
	if err := s.codes.Create(record); err != nil {
		return "", 0, err
	}
	if err := s.deliver(ctx, normalized, code, ttl); err != nil {
		// An undelivered code must not stay redeemable.
		if _, cerr := s.codes.ConsumeOnce(record.ID, time.Now()); cerr != nil && s.log != nil {
			s.log.Warn("email_service: retire undelivered code failed", slog.String("err", cerr.Error()))
		}
		return "", 0, fmt.Errorf("%w: %v", ErrEmailDelivery, err)
	}
	return code, ttl, nil
}

// Verify checks the supplied plaintext against the latest unconsumed code for
// the address. Consumption is atomic, so one code yields at most one session.
func (s *EmailService) Verify(email, code string) (*model.EmailVerificationCode, error) {
	now := time.Now()
	normalized := strings.ToLower(strings.TrimSpace(email))
	record, err := s.codes.LatestUnconsumed(normalized, now)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, response.ErrEmailCodeExpired
	}
	if record.Attempts >= s.cfg.OtpMaxAttempts {
		return nil, response.ErrInvalidEmailCode
	}
	if err := bcrypt.CompareHashAndPassword([]byte(record.CodeHash), []byte(code)); err != nil {
		if incErr := s.codes.IncrementAttempts(record.ID); incErr != nil {
			// Fail closed: if the counter cannot be persisted the per-code
			// attempt cap could be bypassed.
			return nil, incErr
		}
		return nil, response.ErrInvalidEmailCode
	}
	consumed, err := s.codes.ConsumeOnce(record.ID, now)
	if err != nil {
		return nil, err
	}
	if !consumed {
		// Another request redeemed or expired the same code first.
		return nil, response.ErrInvalidEmailCode
	}
	return record, nil
}

// deliver hands the code to the configured transport.
func (s *EmailService) deliver(ctx context.Context, to, code string, ttl time.Duration) error {
	if s.mailer == nil {
		return errors.New("email_service: no mail transport configured")
	}
	subject := "WebDAVBox login code"
	body := fmt.Sprintf(
		"Your WebDAVBox login code is %s.\r\nIt expires in %d seconds.\r\nIf you did not request this code, ignore this message.\r\n",
		code, int(ttl.Seconds()),
	)
	return s.mailer.Send(ctx, to, subject, body)
}

// randomDigits returns n uniformly distributed decimal digits from crypto/rand.
func randomDigits(n int) (string, error) {
	const digits = "0123456789"
	out := make([]byte, n)
	max := big.NewInt(int64(len(digits)))
	for i := range out {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = digits[v.Int64()]
	}
	return string(out), nil
}
