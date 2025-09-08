



package db

import (
	"github.com/jackc/pgx/v5/pgtype"
)

type User struct {
	ID                int32            `json:"id"`
	Email             string           `json:"email"`
	NormalizedEmail   string           `json:"normalized_email"`
	PasswordHash      string           `json:"password_hash"`
	FirstName         string           `json:"first_name"`
	LastName          string           `json:"last_name"`
	Verified          bool             `json:"verified"`
	FailedLoginCount  int32            `json:"failed_login_count"`
	LockedUntil       pgtype.Timestamp `json:"locked_until"`
	VerificationToken pgtype.Text      `json:"verification_token"`
	ResetToken        pgtype.Text      `json:"reset_token"`
	ResetTokenExpiry  pgtype.Timestamp `json:"reset_token_expiry"`
	CreatedAt         pgtype.Timestamp `json:"created_at"`
	UpdatedAt         pgtype.Timestamp `json:"updated_at"`
}
