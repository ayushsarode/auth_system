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


func LoggingMiddleware() gin.HandlerFunc {
	logger := logrus.New()
	logger.SetFormatter(&logrus.JSONFormatter{
		TimestampFormat: time.RFC3339,
	})

	return gin.LoggerWithFormatter(func(param gin.LogFormatterParams) string {
		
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

		
		if strings.HasPrefix(param.Path, "/auth/") {
			logData["endpoint_type"] = "authentication"
			logData["security_sensitive"] = true
		}

		
		if param.StatusCode >= 400 {
			logData["error"] = true
			if param.StatusCode >= 500 {
				logData["severity"] = "error"
			} else {
				logData["severity"] = "warning"
			}
		}

		
		jsonData, _ := json.Marshal(logData)
		return string(jsonData) + "\n"
	})
}


func SecurityLoggingMiddleware() gin.HandlerFunc {
	return gin.HandlerFunc(func(c *gin.Context) {
		startTime := time.Now()

		
		checkSuspiciousActivity(c)

		
		c.Next()

		
		duration := time.Since(startTime)
		logRequestComplete(c, duration)
	})
}

func checkSuspiciousActivity(c *gin.Context) {
	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")
	path := c.Request.URL.Path

	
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

	
	if c.Request.ContentLength > 1024*1024 { 
		utils.LogSecurityEvent("LARGE_REQUEST_SIZE", "medium", 0, "", clientIP, map[string]interface{}{
			"content_length": c.Request.ContentLength,
			"path":           path,
			"method":         c.Request.Method,
		})
	}
}

func logRequestComplete(c *gin.Context, duration time.Duration) {
	
	if duration > 5*time.Second {
		utils.LogSecurityEvent("SLOW_REQUEST", "low", 0, "", c.ClientIP(), map[string]interface{}{
			"duration":   duration.String(),
			"path":       c.Request.URL.Path,
			"method":     c.Request.Method,
			"user_agent": c.GetHeader("User-Agent"),
		})
	}

	
	if c.Writer.Status() == 401 && strings.HasPrefix(c.Request.URL.Path, "/auth/") {
		utils.LogSecurityEvent("AUTHENTICATION_FAILURE", "medium", 0, "", c.ClientIP(), map[string]interface{}{
			"path":       c.Request.URL.Path,
			"method":     c.Request.Method,
			"user_agent": c.GetHeader("User-Agent"),
			"duration":   duration.String(),
		})
	}
}


func AuditMiddleware() gin.HandlerFunc {
	return gin.HandlerFunc(func(c *gin.Context) {
		
		var requestBody []byte
		if shouldAudit(c.Request.URL.Path) {
			if c.Request.Body != nil {
				requestBody, _ = io.ReadAll(c.Request.Body)
				c.Request.Body = io.NopCloser(bytes.NewBuffer(requestBody))
			}
		}

		
		c.Next()

		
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
	
	var requestData map[string]interface{}
	if len(requestBody) > 0 {
		json.Unmarshal(requestBody, &requestData)

		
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

	
	logger := logrus.New()
	logger.SetFormatter(&logrus.JSONFormatter{})
	logger.WithFields(logrus.Fields(auditData)).Info("API audit log")
}
