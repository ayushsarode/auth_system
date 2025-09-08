package middleware

import (
	"net/http"
	"strings"
	"time"

	"github.com/ayushsarode/auth_system/internal/db"
	"github.com/ayushsarode/auth_system/internal/utils"
	"github.com/gin-gonic/gin"
)


func Protected() gin.HandlerFunc {
	return func(c *gin.Context) {
		
		var token string

		
		authHeader := c.GetHeader("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			token = strings.TrimPrefix(authHeader, "Bearer ")
		} else {
			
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

		
		claims, err := utils.ValidateToken(token, utils.AccessToken)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"error":   "Unauthorized - Invalid token",
			})
			c.Abort()
			return
		}

		
		c.Set("user_id", claims.UserID)
		c.Set("email", claims.Email)

		c.Next()
	}
}


func RateLimiter(redis *db.RedisDB, limit int, window time.Duration, keyPrefix string) gin.HandlerFunc {
	return func(c *gin.Context) {
		
		ip := c.ClientIP()

		
		key := keyPrefix + ":" + ip

		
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


func CSRFProtection(redis *db.RedisDB) gin.HandlerFunc {
	return func(c *gin.Context) {
		method := c.Request.Method

		
		if method == "GET" || method == "HEAD" || method == "OPTIONS" {
			c.Next()
			return
		}

		
		csrfToken := c.GetHeader("X-CSRF-Token")
		if csrfToken == "" {
			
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

		
		sessionID := c.GetHeader("X-Session-ID")
		if sessionID == "" {
			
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


func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		
		c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		
		
		c.Header("X-Content-Type-Options", "nosniff")
		
		
		c.Header("X-XSS-Protection", "1; mode=block")
		
		
		c.Header("X-Frame-Options", "DENY")
		
		
		c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'")
		
		
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		
		c.Next()
	}
}


func SecureCookies() gin.HandlerFunc {
	return func(c *gin.Context) {
		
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
