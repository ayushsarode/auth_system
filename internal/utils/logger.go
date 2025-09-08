package utils

import (
	"os"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)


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


type AuthLogger struct {
	logger *logrus.Logger
}


func NewAuthLogger() *AuthLogger {
	logger := logrus.New()

	
	logger.SetFormatter(&logrus.JSONFormatter{
		TimestampFormat:   time.RFC3339,
		DisableHTMLEscape: true,
		FieldMap: logrus.FieldMap{
			logrus.FieldKeyTime:  "timestamp",
			logrus.FieldKeyLevel: "level",
			logrus.FieldKeyMsg:   "message",
		},
	})

	
	logger.SetOutput(os.Stdout)

	
	logger.SetLevel(logrus.InfoLevel)

	return &AuthLogger{logger: logger}
}


var authLogger = NewAuthLogger()


func LogAuthEvent(event AuthEvent, userID uint, email, clientIP, userAgent string, details map[string]interface{}) {
	authLogger.LogEvent(event, userID, email, clientIP, userAgent, details)
}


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

	
	if details != nil {
		sanitizedDetails := sanitizeLogDetails(details)
		for key, value := range sanitizedDetails {
			entry = entry.WithField(key, value)
		}
	}

	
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


func sanitizeUserAgent(userAgent string) string {
	if len(userAgent) > 200 {
		return userAgent[:200] + "..."
	}
	return userAgent
}


func sanitizeLogDetails(details map[string]interface{}) map[string]interface{} {
	sanitized := make(map[string]interface{})

	
	sensitiveKeys := map[string]bool{
		"password":           true,
		"token":              true,
		"secret":             true,
		"key":                true,
		"auth":               true,
		"credential":         true,
		"private":            true,
		"session_id":         true, 
		"verification_token": true,
		"reset_token":        true,
	}

	for key, value := range details {
		keyLower := strings.ToLower(key)

		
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
			
			if str, ok := value.(string); ok && len(str) > 100 {
				sanitized[key] = str[:100] + "..."
			} else {
				sanitized[key] = value
			}
		}
	}

	return sanitized
}


func generateEventID() string {
	return GenerateSecureToken()[:16] 
}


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


func LogAuthError(err error, userID uint, email, clientIP string, context map[string]interface{}) {
	authLogger.LogError(err, userID, email, clientIP, context)
}

func LogSecurityEvent(eventType string, severity string, userID uint, email, clientIP string, details map[string]interface{}) {
	authLogger.LogSecurityEvent(eventType, severity, userID, email, clientIP, details)
}
