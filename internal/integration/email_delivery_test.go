package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEmailDeliveryFailureIsReported proves a transport failure is no longer
// hidden behind a 200: the caller learns the code was not sent, and no
// redeemable code is left behind.
func TestEmailDeliveryFailureIsReported(t *testing.T) {
	env := newTestEnv(t)
	env.mailer.failWith = errors.New("smtp unavailable")

	status, body := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "")
	assert.Equal(t, http.StatusBadGateway, status)
	assert.EqualValues(t, 10009, body["code"])

	record, err := env.repos.EmailCodes.LatestUnconsumed("u@qq.com", time.Now())
	require.NoError(t, err)
	assert.Nil(t, record, "an undelivered code must not stay redeemable")
}

// TestEmailCodeRateLimitPerAddress covers the per-address OTP issuance limit
// that used to be defined but never wired to a route.
func TestEmailCodeRateLimitPerAddress(t *testing.T) {
	env := newTestEnv(t)
	status, _ := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "")
	require.Equal(t, http.StatusOK, status)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/code",
		strings.NewReader(`{"email":"u@qq.com"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
}

// TestEmailCodeSingleUseUnderConcurrency proves consumption is atomic: one
// code yields at most one session even when several logins race.
func TestEmailCodeSingleUseUnderConcurrency(t *testing.T) {
	env := newTestEnv(t)
	status, _ := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "")
	require.Equal(t, http.StatusOK, status)
	otp := readLatestOTPCode(t, env, "u@qq.com")

	const attempts = 5
	statuses := make([]int, attempts)
	payload := `{"email":"u@qq.com","code":"` + otp + `"}`
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/login", strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			env.router.ServeHTTP(w, req)
			statuses[i] = w.Code
		}(i)
	}
	wg.Wait()

	success := 0
	for _, s := range statuses {
		if s == http.StatusOK {
			success++
		}
	}
	assert.Equal(t, 1, success, "one code must yield at most one session: %v", statuses)
}

// TestEmailCodeAttemptsAreCapped proves the per-code attempt limit is enforced
// before the correct code can be tried.
func TestEmailCodeAttemptsAreCapped(t *testing.T) {
	env := newTestEnvWith(t, map[string]string{"EMAIL_OTP_MAX_ATTEMPTS": "2"})
	status, _ := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "")
	require.Equal(t, http.StatusOK, status)
	otp := readLatestOTPCode(t, env, "u@qq.com")

	for i := 0; i < 2; i++ {
		status, body := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/login",
			map[string]any{"email": "u@qq.com", "code": "000000"}, "")
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.EqualValues(t, 10005, body["code"])
	}

	status, body := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/login",
		map[string]any{"email": "u@qq.com", "code": otp}, "")
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.EqualValues(t, 10005, body["code"])
}

// TestEmailLoginRateLimitPerAddress covers the verification-attempt limit that
// survives code re-issue.
func TestEmailLoginRateLimitPerAddress(t *testing.T) {
	env := newTestEnv(t)
	status, _ := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/code",
		map[string]string{"email": "u@qq.com"}, "")
	require.Equal(t, http.StatusOK, status)

	for i := 0; i < 5; i++ {
		status, _ := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/login",
			map[string]any{"email": "u@qq.com", "code": "000000"}, "")
		require.Equal(t, http.StatusUnauthorized, status)
	}

	status, body := env.doJSON(t, http.MethodPost, "/api/v1/auth/email/login",
		map[string]any{"email": "u@qq.com", "code": "000000"}, "")
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.EqualValues(t, 40001, body["code"])
}

// TestResendInvalidatesPreviousCode proves only the newest code is redeemable.
func TestResendInvalidatesPreviousCode(t *testing.T) {
	env := newTestEnv(t)

	first, _, err := env.emails.Generate(context.Background(), "u@qq.com")
	require.NoError(t, err)
	second, _, err := env.emails.Generate(context.Background(), "u@qq.com")
	require.NoError(t, err)
	require.NotEqual(t, first, second)

	_, err = env.emails.Verify("u@qq.com", first)
	assert.Error(t, err, "a superseded code must not be redeemable")

	_, err = env.emails.Verify("u@qq.com", second)
	assert.NoError(t, err)
}
