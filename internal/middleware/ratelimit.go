package middleware

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"resdownload.com/backend/internal/pkg/response"
	"resdownload.com/backend/internal/ratelimit"
)

// RateLimitByKey applies the given rule to the key returned by keyFn. If
// the rule denies the key, the request is short-circuited with 429 and a
// Retry-After hint. An unknown rule name denies the request (see
// ratelimit.Limiter), so a typo can never silently disable a limit.
func RateLimitByKey(l ratelimit.Limiter, ruleName string, keyFn func(c *gin.Context) string) gin.HandlerFunc {
	return func(c *gin.Context) {
		key := keyFn(c)
		if key == "" {
			c.Next()
			return
		}
		if !l.AllowOne(ruleName, key) {
			if d := l.RetryAfter(ruleName); d > 0 {
				secs := int(d / time.Second)
				if secs < 1 {
					secs = 1
				}
				c.Header("Retry-After", strconv.Itoa(secs))
			}
			response.Fail(c, response.ErrRateLimited)
			return
		}
		c.Next()
	}
}
