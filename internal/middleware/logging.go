package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/ayushsarode/auth_system/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
)

// LoggingMiddleware logs all API requests with security context
func LoggingMiddleware() gin.HandlerFunc {
	logger := logrus.New()
	logger.SetFormatter(&logrus.JSONFormatter{
		TimestampFormat: time.RFC3339,
	})

	return gin.LoggerWithFormatter(func(param gin.LogFormatterParams) string {
		// Create structured log entry
		logData := map[string]interface{}{
			"timestamp":     param.TimeStamp.Format(time.RFC3339),
			"method":        param.Method,
			"path":          param.Path,
			"status_code":   param.StatusCode,
			"client_ip":     param.ClientIP,
			"user_agent":    param.Request.UserAgent(),
			"response_time": param.Latency.String(),
			"request_size":  param.Request.ContentLength,
		}

		// Add security context for auth endpoints
		if strings.HasPrefix(param.Path, "/auth/") {
			logData["endpoint_type"] = "authentication"
			logData["security_sensitive"] = true
		}

		// Log different levels based on status code
		if param.StatusCode >= 400 {
			logData["error"] = true
			if param.StatusCode >= 500 {
				logData["severity"] = "error"
			} else {
				logData["severity"] = "warning"
			}
		}

		// Convert to JSON and return
		jsonData, _ := json.Marshal(logData)
		return string(jsonData) + "\n"
	})
}

// SecurityLoggingMiddleware logs suspicious activities
func SecurityLoggingMiddleware() gin.HandlerFunc {
	return gin.HandlerFunc(func(c *gin.Context) {
		startTime := time.Now()

		// Check for suspicious patterns before processing
		checkSuspiciousActivity(c)

		// Continue with the request
		c.Next()

		// Log after processing
		duration := time.Since(startTime)
		logRequestComplete(c, duration)
	})
}

func checkSuspiciousActivity(c *gin.Context) {
	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")
	path := c.Request.URL.Path

	// Check for common attack patterns
	suspiciousPatterns := []string{
		"sql", "union", "select", "drop", "delete", "insert",
		"script", "javascript", "eval", "alert",
		"../", "..\\", "/etc/passwd", "/proc/",
		"cmd", "exec", "system", "shell",
	}

	queryString := strings.ToLower(c.Request.URL.RawQuery)
	pathLower := strings.ToLower(path)

	for _, pattern := range suspiciousPatterns {
		if strings.Contains(queryString, pattern) || strings.Contains(pathLower, pattern) {
			utils.LogSecurityEvent("SUSPICIOUS_REQUEST_PATTERN", "high", 0, "", clientIP, map[string]interface{}{
				"pattern":    pattern,
				"path":       path,
				"query":      c.Request.URL.RawQuery,
				"user_agent": userAgent,
				"method":     c.Request.Method,
			})
			break
		}
	}

	// Check for unusual user agents
	if userAgent == "" {
		utils.LogSecurityEvent("MISSING_USER_AGENT", "medium", 0, "", clientIP, map[string]interface{}{
			"path":   path,
			"method": c.Request.Method,
		})
	} else if strings.Contains(strings.ToLower(userAgent), "bot") ||
		strings.Contains(strings.ToLower(userAgent), "crawler") ||
		strings.Contains(strings.ToLower(userAgent), "spider") {
		utils.LogSecurityEvent("BOT_ACCESS_ATTEMPT", "low", 0, "", clientIP, map[string]interface{}{
			"user_agent": userAgent,
			"path":       path,
			"method":     c.Request.Method,
		})
	}

	// Check for excessive request size
	if c.Request.ContentLength > 1024*1024 { // 1MB
		utils.LogSecurityEvent("LARGE_REQUEST_SIZE", "medium", 0, "", clientIP, map[string]interface{}{
			"content_length": c.Request.ContentLength,
			"path":           path,
			"method":         c.Request.Method,
		})
	}
}

func logRequestComplete(c *gin.Context, duration time.Duration) {
	// Log slow requests
	if duration > 5*time.Second {
		utils.LogSecurityEvent("SLOW_REQUEST", "low", 0, "", c.ClientIP(), map[string]interface{}{
			"duration":   duration.String(),
			"path":       c.Request.URL.Path,
			"method":     c.Request.Method,
			"user_agent": c.GetHeader("User-Agent"),
		})
	}

	// Log authentication failures
	if c.Writer.Status() == 401 && strings.HasPrefix(c.Request.URL.Path, "/auth/") {
		utils.LogSecurityEvent("AUTHENTICATION_FAILURE", "medium", 0, "", c.ClientIP(), map[string]interface{}{
			"path":       c.Request.URL.Path,
			"method":     c.Request.Method,
			"user_agent": c.GetHeader("User-Agent"),
			"duration":   duration.String(),
		})
	}
}

// AuditMiddleware logs sensitive operations for compliance
func AuditMiddleware() gin.HandlerFunc {
	return gin.HandlerFunc(func(c *gin.Context) {
		// Capture request body for audit trail (only for sensitive endpoints)
		var requestBody []byte
		if shouldAudit(c.Request.URL.Path) {
			if c.Request.Body != nil {
				requestBody, _ = io.ReadAll(c.Request.Body)
				c.Request.Body = io.NopCloser(bytes.NewBuffer(requestBody))
			}
		}

		// Process request
		c.Next()

		// Log audit trail after processing
		if shouldAudit(c.Request.URL.Path) {
			logAuditEvent(c, requestBody)
		}
	})
}

func shouldAudit(path string) bool {
	auditPaths := []string{
		"/auth/register",
		"/auth/login",
		"/auth/password/reset",
		"/auth/password/forgot",
	}

	for _, auditPath := range auditPaths {
		if path == auditPath {
			return true
		}
	}
	return false
}

func logAuditEvent(c *gin.Context, requestBody []byte) {
	// Parse request body for audit (remove sensitive fields)
	var requestData map[string]interface{}
	if len(requestBody) > 0 {
		json.Unmarshal(requestBody, &requestData)

		// Remove sensitive fields
		delete(requestData, "password")
		delete(requestData, "new_password")
		delete(requestData, "token")
	}

	auditData := map[string]interface{}{
		"audit_type":   "API_CALL",
		"path":         c.Request.URL.Path,
		"method":       c.Request.Method,
		"status_code":  c.Writer.Status(),
		"client_ip":    c.ClientIP(),
		"user_agent":   c.GetHeader("User-Agent"),
		"request_data": requestData,
		"timestamp":    time.Now().Format(time.RFC3339),
	}

	// Log as structured audit event
	logger := logrus.New()
	logger.SetFormatter(&logrus.JSONFormatter{})
	logger.WithFields(logrus.Fields(auditData)).Info("API audit log")
}
