package jwt

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func TestIssueAndVerify(t *testing.T) {
	i, err := NewIssuer(testSecret, "test")
	require.NoError(t, err)

	tok, err := i.Sign("u_1", "USER", "access", "jti-1", time.Minute)
	require.NoError(t, err)
	require.NotEmpty(t, tok)

	claims, err := i.Verify(tok)
	require.NoError(t, err)
	assert.Equal(t, "u_1", claims.UserID)
	assert.Equal(t, "USER", claims.Role)
	assert.Equal(t, "access", claims.Type)
	assert.Equal(t, "jti-1", claims.JTI)
	assert.Equal(t, "test", claims.Issuer)
}

func TestExpired(t *testing.T) {
	i, err := NewIssuer(testSecret, "test")
	require.NoError(t, err)

	// Well beyond the 30s verification leeway.
	tok, err := i.Sign("u_1", "USER", "access", "jti-2", -time.Hour)
	require.NoError(t, err)
	_, err = i.Verify(tok)
	assert.Error(t, err)
}

func TestWrongSecret(t *testing.T) {
	a, _ := NewIssuer("first-secret-of-32-bytes-or-more", "test")
	b, _ := NewIssuer("another-secret-of-32-bytes-or-more", "test")

	tok, err := a.Sign("u_1", "USER", "access", "jti-3", time.Minute)
	require.NoError(t, err)

	_, err = b.Verify(tok)
	assert.Error(t, err)
}

func TestShortSecretRejected(t *testing.T) {
	_, err := NewIssuer("short", "test")
	assert.Error(t, err)
}

func TestRejectsForeignIssuer(t *testing.T) {
	a, err := NewIssuer(testSecret, "issuer-a")
	require.NoError(t, err)
	b, err := NewIssuer(testSecret, "issuer-b")
	require.NoError(t, err)

	tok, err := a.Sign("u_1", "USER", "access", "jti-4", time.Minute)
	require.NoError(t, err)

	_, err = b.Verify(tok)
	assert.Error(t, err, "a token from another issuer must not verify")
}

func TestRejectsOtherSigningMethods(t *testing.T) {
	i, err := NewIssuer(testSecret, "test")
	require.NoError(t, err)

	claims := Claims{
		UserID: "u_1",
		Role:   "USER",
		Type:   "access",
		JTI:    "jti-5",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "test",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS512, claims).SignedString([]byte(testSecret))
	require.NoError(t, err)

	_, err = i.Verify(tok)
	assert.Error(t, err, "only HS256 may be accepted")
}
