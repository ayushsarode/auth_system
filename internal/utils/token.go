package utils

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ayushsarode/auth_system/internal/models"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// TokenType specifies the type of token
type TokenType string

const (
	// AccessToken is a short-lived token for API access
	AccessToken TokenType = "access"
	// RefreshToken is a longer-lived token for refreshing access tokens
	RefreshToken TokenType = "refresh"
)

// JWTClaims represents the claims in a JWT token
type JWTClaims struct {
	UserID    uint   `json:"user_id"`
	Email     string `json:"email"`
	Type      string `json:"type"` // "access" or "refresh"
	SessionID string `json:"session_id,omitempty"`
	jwt.RegisteredClaims
}

// GenerateToken creates a new JWT token
func GenerateToken(user *models.User, tokenType TokenType, sessionID string) (string, time.Time, error) {
	// Get the secret key from environment
	secretKey := []byte(os.Getenv("JWT_SECRET"))

	// Set expiry time
	var expiryTime time.Time
	if tokenType == AccessToken {
		// Access token expires in 15 minutes
		expiryTime = time.Now().Add(15 * time.Minute)
	} else {
		// Refresh token expires in 7 days
		expiryTime = time.Now().Add(7 * 24 * time.Hour)
	}

	// Create claims
	claims := JWTClaims{
		UserID: user.ID,
		Email:  user.Email,
		Type:   string(tokenType),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiryTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "auth_system",
			Subject:   fmt.Sprintf("%d", user.ID),
		},
	}

	// Add session ID to refresh tokens
	if tokenType == RefreshToken {
		claims.SessionID = sessionID
	}

	// Create the token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// Sign the token with the secret key
	tokenString, err := token.SignedString(secretKey)
	if err != nil {
		return "", time.Time{}, err
	}

	return tokenString, expiryTime, nil
}

// ValidateToken validates a JWT token
func ValidateToken(tokenString string, tokenType TokenType) (*JWTClaims, error) {
	secretKey := []byte(os.Getenv("JWT_SECRET"))

	// Parse the token
	token, err := jwt.ParseWithClaims(
		tokenString,
		&JWTClaims{},
		func(token *jwt.Token) (interface{}, error) {
			// Validate the signing method
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return secretKey, nil
		},
	)

	if err != nil {
		return nil, err
	}

	// Extract and validate claims
	if claims, ok := token.Claims.(*JWTClaims); ok && token.Valid {
		// Check if token type matches expected type
		if TokenType(claims.Type) != tokenType {
			return nil, fmt.Errorf("invalid token type: expected %s, got %s", tokenType, claims.Type)
		}
		return claims, nil
	}

	return nil, fmt.Errorf("invalid token")
}

// GenerateSecureToken creates a random secure token
func GenerateSecureToken() string {
	return uuid.New().String()
}

// NormalizeEmail converts an email to lowercase for consistent storage and comparison
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}
