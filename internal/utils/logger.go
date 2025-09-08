package utils

import (
	"os"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// AuthEvent represents different types of authentication events
type AuthEvent string

const (
	EventLogin           AuthEvent = "LOGIN"
	EventLoginFailed     AuthEvent = "LOGIN_FAILED"
	EventLogout          AuthEvent = "LOGOUT"
	EventRegister        AuthEvent = "REGISTER"
	EventPasswordReset   AuthEvent = "PASSWORD_RESET"
	EventEmailVerified   AuthEvent = "EMAIL_VERIFIED"
	EventAccountLocked   AuthEvent = "ACCOUNT_LOCKED"
	EventTokenRefresh    AuthEvent = "TOKEN_REFRESH"
	EventAccountUnlocked AuthEvent = "ACCOUNT_UNLOCKED"
	EventPasswordChanged AuthEvent = "PASSWORD_CHANGED"
	EventEmailChanged    AuthEvent = "EMAIL_CHANGED"
	EventSessionExpired  AuthEvent = "SESSION_EXPIRED"
)

// AuthLogger provides structured logging for authentication events
type AuthLogger struct {
	logger *logrus.Logger
}

// NewAuthLogger creates a new auth logger instance
func NewAuthLogger() *AuthLogger {
	logger := logrus.New()

	// Configure JSON formatter for structured logging
	logger.SetFormatter(&logrus.JSONFormatter{
		TimestampFormat:   time.RFC3339,
		DisableHTMLEscape: true,
		FieldMap: logrus.FieldMap{
			logrus.FieldKeyTime:  "timestamp",
			logrus.FieldKeyLevel: "level",
			logrus.FieldKeyMsg:   "message",
		},
	})

	// Set output to stdout (in production, this could be a file or log aggregator)
	logger.SetOutput(os.Stdout)

	// Set log level
	logger.SetLevel(logrus.InfoLevel)

	return &AuthLogger{logger: logger}
}

// Global auth logger instance
var authLogger = NewAuthLogger()

// LogAuthEvent logs authentication events with structured data
func LogAuthEvent(event AuthEvent, userID uint, email, clientIP, userAgent string, details map[string]interface{}) {
	authLogger.LogEvent(event, userID, email, clientIP, userAgent, details)
}

// LogEvent logs authentication events without exposing sensitive information
func (al *AuthLogger) LogEvent(event AuthEvent, userID uint, email, clientIP, userAgent string, details map[string]interface{}) {
	entry := al.logger.WithFields(logrus.Fields{
		"event_type":   string(event),
		"user_id":      userID,
		"email_masked": maskEmail(email),
		"client_ip":    clientIP,
		"user_agent":   sanitizeUserAgent(userAgent),
		"event_id":     generateEventID(),
		"service":      "auth_system",
		"component":    "authentication",
	})

	// Add sanitized additional details
	if details != nil {
		sanitizedDetails := sanitizeLogDetails(details)
		for key, value := range sanitizedDetails {
			entry = entry.WithField(key, value)
		}
	}

	// Log with appropriate level based on event type
	switch event {
	case EventLoginFailed, EventAccountLocked:
		entry.Warn(getEventMessage(event))
	case EventPasswordReset, EventEmailVerified, EventAccountUnlocked:
		entry.Info(getEventMessage(event))
	case EventLogin, EventLogout, EventRegister, EventTokenRefresh:
		entry.Info(getEventMessage(event))
	default:
		entry.Info(getEventMessage(event))
	}
}

// LogError logs authentication-related errors
func (al *AuthLogger) LogError(err error, userID uint, email, clientIP string, context map[string]interface{}) {
	entry := al.logger.WithFields(logrus.Fields{
		"event_type":   "ERROR",
		"user_id":      userID,
		"email_masked": maskEmail(email),
		"client_ip":    clientIP,
		"error":        err.Error(),
		"event_id":     generateEventID(),
		"service":      "auth_system",
		"component":    "authentication",
	})

	if context != nil {
		sanitizedContext := sanitizeLogDetails(context)
		for key, value := range sanitizedContext {
			entry = entry.WithField(key, value)
		}
	}

	entry.Error("Authentication error occurred")
}

// LogSecurityEvent logs security-related events
func (al *AuthLogger) LogSecurityEvent(eventType string, severity string, userID uint, email, clientIP string, details map[string]interface{}) {
	entry := al.logger.WithFields(logrus.Fields{
		"event_type":   "SECURITY",
		"severity":     severity,
		"user_id":      userID,
		"email_masked": maskEmail(email),
		"client_ip":    clientIP,
		"event_id":     generateEventID(),
		"service":      "auth_system",
		"component":    "security",
	})

	if details != nil {
		sanitizedDetails := sanitizeLogDetails(details)
		for key, value := range sanitizedDetails {
			entry = entry.WithField(key, value)
		}
	}

	switch severity {
	case "critical", "high":
		entry.Error(eventType)
	case "medium":
		entry.Warn(eventType)
	default:
		entry.Info(eventType)
	}
}

// maskEmail partially masks email for security logging
func maskEmail(email string) string {
	if len(email) == 0 {
		return ""
	}

	atIndex := strings.Index(email, "@")
	if atIndex == -1 {
		return "***"
	}

	if atIndex <= 2 {
		return "***" + email[atIndex:]
	}

	return email[:2] + "***" + email[atIndex:]
}

// sanitizeUserAgent removes potentially sensitive data from user agent
func sanitizeUserAgent(userAgent string) string {
	if len(userAgent) > 200 {
		return userAgent[:200] + "..."
	}
	return userAgent
}

// sanitizeLogDetails removes sensitive information from log details
func sanitizeLogDetails(details map[string]interface{}) map[string]interface{} {
	sanitized := make(map[string]interface{})

	// List of sensitive keys that should not be logged
	sensitiveKeys := map[string]bool{
		"password":           true,
		"token":              true,
		"secret":             true,
		"key":                true,
		"auth":               true,
		"credential":         true,
		"private":            true,
		"session_id":         true, // Keep session IDs out of logs
		"verification_token": true,
		"reset_token":        true,
	}

	for key, value := range details {
		keyLower := strings.ToLower(key)

		// Check if key contains sensitive information
		isSensitive := false
		for sensitiveKey := range sensitiveKeys {
			if strings.Contains(keyLower, sensitiveKey) {
				isSensitive = true
				break
			}
		}

		if isSensitive {
			sanitized[key] = "[REDACTED]"
		} else {
			// Limit string length to prevent log flooding
			if str, ok := value.(string); ok && len(str) > 100 {
				sanitized[key] = str[:100] + "..."
			} else {
				sanitized[key] = value
			}
		}
	}

	return sanitized
}

// generateEventID generates a unique event ID for tracking
func generateEventID() string {
	return GenerateSecureToken()[:16] // Use existing token generator
}

// getEventMessage returns a human-readable message for each event type
func getEventMessage(event AuthEvent) string {
	messages := map[AuthEvent]string{
		EventLogin:           "User successfully logged in",
		EventLoginFailed:     "User login attempt failed",
		EventLogout:          "User logged out",
		EventRegister:        "New user registered",
		EventPasswordReset:   "Password reset processed",
		EventEmailVerified:   "Email address verified",
		EventAccountLocked:   "User account locked due to failed attempts",
		EventTokenRefresh:    "Access token refreshed",
		EventAccountUnlocked: "User account unlocked",
		EventPasswordChanged: "User password changed",
		EventEmailChanged:    "User email address changed",
		EventSessionExpired:  "User session expired",
	}

	if msg, exists := messages[event]; exists {
		return msg
	}
	return "Authentication event occurred"
}

// Helper functions for convenience
func LogAuthError(err error, userID uint, email, clientIP string, context map[string]interface{}) {
	authLogger.LogError(err, userID, email, clientIP, context)
}

func LogSecurityEvent(eventType string, severity string, userID uint, email, clientIP string, details map[string]interface{}) {
	authLogger.LogSecurityEvent(eventType, severity, userID, email, clientIP, details)
}
