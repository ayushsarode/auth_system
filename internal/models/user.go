package models

import (
	"time"

	"golang.org/x/crypto/bcrypt"
)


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


func (u *User) HashPassword(password string) error {
	
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	u.Password = string(hashedPassword)
	return nil
}


func (u *User) CheckPassword(password string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(u.Password), []byte(password))
	return err == nil
}


func (u *User) IsAccountLocked() bool {
	return !u.LockedUntil.IsZero() && u.LockedUntil.After(time.Now())
}
