package models

import (
	"time"
)


type Session struct {
	ID           string    `json:"-" db:"id"`
	UserID       uint      `json:"-" db:"user_id"`
	RefreshToken string    `json:"-" db:"refresh_token"`
	UserAgent    string    `json:"-" db:"user_agent"`
	ClientIP     string    `json:"-" db:"client_ip"`
	ExpiresAt    time.Time `json:"-" db:"expires_at"`
	CreatedAt    time.Time `json:"-" db:"created_at"`
}


type Token struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"` 
}


type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}


type RegisterRequest struct {
	Email     string `json:"email" validate:"required,email"`
	Password  string `json:"password" validate:"required,min=8"`
	FirstName string `json:"first_name" validate:"required"`
	LastName  string `json:"last_name" validate:"required"`
}


type LoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
}


type ForgotPasswordRequest struct {
	Email string `json:"email" validate:"required,email"`
}


type ResetPasswordRequest struct {
	Token       string `json:"token" validate:"required"`
	NewPassword string `json:"new_password" validate:"required,min=8"`
}


type APIResponse struct {
	Success bool        `json:"success"`
	Message string      `json:"message,omitempty"`
	Data    interface{} `json:"data,omitempty"`
	Error   interface{} `json:"error,omitempty"`
}
