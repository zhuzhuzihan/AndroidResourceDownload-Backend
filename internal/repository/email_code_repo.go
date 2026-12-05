package repository

import (
	"errors"
	"time"

	"gorm.io/gorm"

	"resdownload.com/backend/internal/model"
)

// EmailCodeRepo persists email_verification_codes.
type EmailCodeRepo struct{ db *gorm.DB }

func (r *EmailCodeRepo) Create(c *model.EmailVerificationCode) error {
	return r.db.Create(c).Error
}

// LatestUnconsumed returns the most recent unconsumed code for the email
// that has not yet expired.
func (r *EmailCodeRepo) LatestUnconsumed(email string, now time.Time) (*model.EmailVerificationCode, error) {
	var c model.EmailVerificationCode
	err := r.db.
		Where("email = ? AND consumed_at IS NULL AND expires_at > ?", email, now).
		Order("created_at DESC").
		First(&c).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ConsumeOnce marks a code consumed only while it is still unconsumed and
// unexpired. The boolean reports whether this caller won the race, which is
// what makes one OTP single-use even under concurrent logins.
func (r *EmailCodeRepo) ConsumeOnce(id string, now time.Time) (bool, error) {
	res := r.db.Model(&model.EmailVerificationCode{}).
		Where("id = ? AND consumed_at IS NULL AND expires_at > ?", id, now).
		Update("consumed_at", now)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// ConsumeAllForEmail retires every outstanding code for an address so only
// the newest issued code can be redeemed.
func (r *EmailCodeRepo) ConsumeAllForEmail(email string, now time.Time) error {
	return r.db.Model(&model.EmailVerificationCode{}).
		Where("email = ? AND consumed_at IS NULL", email).
		Update("consumed_at", now).Error
}

// IncrementAttempts bumps attempts by 1.
func (r *EmailCodeRepo) IncrementAttempts(id string) error {
	return r.db.Model(&model.EmailVerificationCode{}).
		Where("id = ?", id).
		Update("attempts", gorm.Expr("attempts + 1")).Error
}
