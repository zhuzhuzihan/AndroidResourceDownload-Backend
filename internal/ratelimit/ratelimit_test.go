package ratelimit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestInMemoryLimitSingleRule(t *testing.T) {
	l := NewInMemory(Rule{Name: "x", PerKey: rate.Every(time.Second), Burst: 1})
	assert.True(t, l.AllowOne("x", "key1"))
	assert.False(t, l.AllowOne("x", "key1"))
	assert.True(t, l.AllowOne("x", "key2"))
}

func TestAllowAppliesAllRules(t *testing.T) {
	// Burst 0 + zero rate = no tokens ever available.
	strict := Rule{Name: "strict", PerKey: rate.Limit(0), Burst: 0}
	l := NewInMemory(strict)
	assert.False(t, l.Allow("any-key"))
}

func TestRuleIsolation(t *testing.T) {
	short := Rule{Name: "short", PerKey: rate.Every(time.Second), Burst: 1}
	open := Rule{Name: "open", PerKey: rate.Limit(100), Burst: 100}
	l := NewInMemory(short, open)

	// First call passes both.
	assert.True(t, l.Allow("k"))
	// Second call on the same key fails because "short" is exhausted.
	assert.False(t, l.Allow("k"))
}

func TestDefaultRulesStable(t *testing.T) {
	rules := DefaultRules()
	names := map[string]bool{}
	for _, r := range rules {
		names[r.Name] = true
	}
	for _, name := range []string{
		"email_code_per_email",
		"email_code_per_ip",
		"email_login_per_email",
		"login_per_ip",
		"webdav_per_user",
		"update_per_user",
		"admin_per_user",
	} {
		assert.True(t, names[name], "rule %q must stay registered", name)
	}
}

func TestUnknownRuleDenies(t *testing.T) {
	l := NewInMemory(Rule{Name: "x", PerKey: rate.Every(time.Second), Burst: 1})
	assert.True(t, l.HasRule("x"))
	assert.False(t, l.HasRule("missing"))
	// A renamed or removed rule must never silently turn a limit off.
	assert.False(t, l.AllowOne("missing", "key"))
}

func TestRetryAfter(t *testing.T) {
	l := NewInMemory(Rule{Name: "x", PerKey: rate.Every(3 * time.Second), Burst: 1})
	assert.Equal(t, 3*time.Second, l.RetryAfter("x"))
	assert.Equal(t, time.Duration(0), l.RetryAfter("missing"))
}

func TestIdleKeysAreEvicted(t *testing.T) {
	l := NewInMemory(Rule{Name: "x", PerKey: rate.Every(time.Hour), Burst: 1, TTL: time.Millisecond})
	require.True(t, l.AllowOne("x", "key1"))
	time.Sleep(5 * time.Millisecond)

	// Force the next call to run a sweep.
	l.mu.Lock()
	l.lastSweep = time.Time{}
	l.mu.Unlock()

	require.True(t, l.AllowOne("x", "key2"))

	l.mu.Lock()
	_, present := l.keys["x"]["key1"]
	l.mu.Unlock()
	assert.False(t, present, "idle key was not evicted")
}
