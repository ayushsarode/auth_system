package middleware

import (
	"net/http"
	"strings"
	"time"

	"github.com/ayushsarode/auth_system/internal/db"
	"github.com/ayushsarode/auth_system/internal/utils"
	"github.com/gin-gonic/gin"
)

// Protected middleware checks for a valid JWT token
func Protected() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Get token from header or cookie
		var token string

		// Check Authorization header first
		authHeader := c.GetHeader("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			token = strings.TrimPrefix(authHeader, "Bearer ")
		} else {
			// Try to get token from cookie
			token, _ = c.Cookie("access_token")
		}

		if token == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"error":   "Unauthorized - Missing token",
			})
			c.Abort()
			return
		}

		// Validate the token
		claims, err := utils.ValidateToken(token, utils.AccessToken)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"error":   "Unauthorized - Invalid token",
			})
			c.Abort()
			return
		}

		// Set user details in context for later use
		c.Set("user_id", claims.UserID)
		c.Set("email", claims.Email)

		c.Next()
	}
}

// RateLimiter middleware limits request rates
func RateLimiter(redis *db.RedisDB, limit int, window time.Duration, keyPrefix string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Use client IP as the key by default
		ip := c.ClientIP()

		// Create a key for rate limiting
		key := keyPrefix + ":" + ip

		// Check if rate limit is exceeded
		exceeded, err := redis.RateLimit(key, limit, window)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"error":   "Error processing request",
			})
			c.Abort()
			return
		}

		if exceeded {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"success": false,
				"error":   "Rate limit exceeded. Please try again later.",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// CSRFProtection implements CSRF protection for cookie-based authentication
func CSRFProtection(redis *db.RedisDB) gin.HandlerFunc {
	return func(c *gin.Context) {
		method := c.Request.Method

		// Skip CSRF protection for safe methods
		if method == "GET" || method == "HEAD" || method == "OPTIONS" {
			c.Next()
			return
		}

		// Check for CSRF token in header
		csrfToken := c.GetHeader("X-CSRF-Token")
		if csrfToken == "" {
			// Check for CSRF token in form data
			csrfToken = c.PostForm("csrf_token")
		}

		if csrfToken == "" {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"error":   "CSRF token missing",
			})
			c.Abort()
			return
		}

		// Validate CSRF token (stored in Redis with session)
		sessionID := c.GetHeader("X-Session-ID")
		if sessionID == "" {
			// Try to get from cookie
			sessionID, _ = c.Cookie("session_id")
		}

		if sessionID == "" {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"error":   "Invalid session",
			})
			c.Abort()
			return
		}

		// Validate CSRF token against stored value in Redis
		key := "csrf:" + sessionID
		storedToken, err := redis.Client.Get(c.Request.Context(), key).Result()
		if err != nil || storedToken != csrfToken {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"error":   "Invalid CSRF token",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// SecurityHeaders adds security headers to responses
func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		// HSTS header for HTTPS
		c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		
		// Prevent MIME type sniffing
		c.Header("X-Content-Type-Options", "nosniff")
		
		// XSS protection
		c.Header("X-XSS-Protection", "1; mode=block")
		
		// Prevent embedding in frames
		c.Header("X-Frame-Options", "DENY")
		
		// Content Security Policy
		c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'")
		
		// Referrer Policy
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		
		c.Next()
	}
}

// SecureCookies sets secure, HTTP-only cookies
func SecureCookies() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Example of setting secure cookies
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     "example",
			Value:    "test",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
			Path:     "/",
		})
		c.Next()
	}
}
