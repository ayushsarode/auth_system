package models

import (
	"time"
)

// Session represents a user session with refresh token
type Session struct {
	ID           string    `json:"-" db:"id"`
	UserID       uint      `json:"-" db:"user_id"`
	RefreshToken string    `json:"-" db:"refresh_token"`
	UserAgent    string    `json:"-" db:"user_agent"`
	ClientIP     string    `json:"-" db:"client_ip"`
	ExpiresAt    time.Time `json:"-" db:"expires_at"`
	CreatedAt    time.Time `json:"-" db:"created_at"`
}

// Token represents the JWT token response
type Token struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"` // Seconds until expiration
}

// RefreshRequest is used for the refresh token endpoint
type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// RegisterRequest represents user registration data
type RegisterRequest struct {
	Email     string `json:"email" validate:"required,email"`
	Password  string `json:"password" validate:"required,min=8"`
	FirstName string `json:"first_name" validate:"required"`
	LastName  string `json:"last_name" validate:"required"`
}

// LoginRequest represents login credentials
type LoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
}

// ForgotPasswordRequest represents a password reset request
type ForgotPasswordRequest struct {
	Email string `json:"email" validate:"required,email"`
}

// ResetPasswordRequest represents a password reset with token
type ResetPasswordRequest struct {
	Token       string `json:"token" validate:"required"`
	NewPassword string `json:"new_password" validate:"required,min=8"`
}

// APIResponse represents a standard API response
type APIResponse struct {
	Success bool        `json:"success"`
	Message string      `json:"message,omitempty"`
	Data    interface{} `json:"data,omitempty"`
	Error   interface{} `json:"error,omitempty"`
}
