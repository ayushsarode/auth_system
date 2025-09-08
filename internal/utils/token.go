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


type TokenType string

const (
	
	AccessToken TokenType = "access"
	
	RefreshToken TokenType = "refresh"
)


type JWTClaims struct {
	UserID    uint   `json:"user_id"`
	Email     string `json:"email"`
	Type      string `json:"type"` 
	SessionID string `json:"session_id,omitempty"`
	jwt.RegisteredClaims
}


func GenerateToken(user *models.User, tokenType TokenType, sessionID string) (string, time.Time, error) {
	
	secretKey := []byte(os.Getenv("JWT_SECRET"))

	
	var expiryTime time.Time
	if tokenType == AccessToken {
		
		expiryTime = time.Now().Add(15 * time.Minute)
	} else {
		
		expiryTime = time.Now().Add(7 * 24 * time.Hour)
	}

	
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

	
	if tokenType == RefreshToken {
		claims.SessionID = sessionID
	}

	
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	
	tokenString, err := token.SignedString(secretKey)
	if err != nil {
		return "", time.Time{}, err
	}

	return tokenString, expiryTime, nil
}


func ValidateToken(tokenString string, tokenType TokenType) (*JWTClaims, error) {
	secretKey := []byte(os.Getenv("JWT_SECRET"))

	
	token, err := jwt.ParseWithClaims(
		tokenString,
		&JWTClaims{},
		func(token *jwt.Token) (interface{}, error) {
			
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return secretKey, nil
		},
	)

	if err != nil {
		return nil, err
	}

	
	if claims, ok := token.Claims.(*JWTClaims); ok && token.Valid {
		
		if TokenType(claims.Type) != tokenType {
			return nil, fmt.Errorf("invalid token type: expected %s, got %s", tokenType, claims.Type)
		}
		return claims, nil
	}

	return nil, fmt.Errorf("invalid token")
}


func GenerateSecureToken() string {
	return uuid.New().String()
}


func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}
