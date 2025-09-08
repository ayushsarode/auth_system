package models

import (
	"time"

	"golang.org/x/crypto/bcrypt"
)

// User represents a user in the system
type User struct {
	ID                uint      `json:"id" db:"id"`
	Email             string    `json:"email" db:"email"`
	NormalizedEmail   string    `json:"-" db:"normalized_email"`
	Password          string    `json:"-" db:"password_hash"`
	FirstName         string    `json:"first_name" db:"first_name"`
	LastName          string    `json:"last_name" db:"last_name"`
	Verified          bool      `json:"verified" db:"verified"`
	FailedLoginCount  int       `json:"-" db:"failed_login_count"`
	LockedUntil       time.Time `json:"-" db:"locked_until"`
	CreatedAt         time.Time `json:"created_at" db:"created_at"`
	UpdatedAt         time.Time `json:"updated_at" db:"updated_at"`
	VerificationToken string    `json:"-" db:"verification_token"`
	ResetToken        string    `json:"-" db:"reset_token"`
	ResetTokenExpiry  time.Time `json:"-" db:"reset_token_expiry"`
}

// HashPassword generates a bcrypt hash of the password
func (u *User) HashPassword(password string) error {
	// Use bcrypt cost of 12 as specified in requirements
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	u.Password = string(hashedPassword)
	return nil
}

// CheckPassword compares the provided password with the stored hash
func (u *User) CheckPassword(password string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(u.Password), []byte(password))
	return err == nil
}

// IsAccountLocked checks if the account is locked
func (u *User) IsAccountLocked() bool {
	return !u.LockedUntil.IsZero() && u.LockedUntil.After(time.Now())
}
