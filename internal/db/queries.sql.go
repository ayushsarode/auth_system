




package db

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

const checkEmailExists = `-- name: CheckEmailExists :one
SELECT COUNT(*) 
FROM users 
WHERE normalized_email = $1
`

func (q *Queries) CheckEmailExists(ctx context.Context, normalizedEmail string) (int64, error) {
	row := q.db.QueryRow(ctx, checkEmailExists, normalizedEmail)
	var count int64
	err := row.Scan(&count)
	return count, err
}

const createUser = `-- name: CreateUser :one
INSERT INTO users (email, normalized_email, password_hash, first_name, last_name, 
                   verification_token, created_at, updated_at) 
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id
`

type CreateUserParams struct {
	Email             string           `json:"email"`
	NormalizedEmail   string           `json:"normalized_email"`
	PasswordHash      string           `json:"password_hash"`
	FirstName         string           `json:"first_name"`
	LastName          string           `json:"last_name"`
	VerificationToken pgtype.Text      `json:"verification_token"`
	CreatedAt         pgtype.Timestamp `json:"created_at"`
	UpdatedAt         pgtype.Timestamp `json:"updated_at"`
}

func (q *Queries) CreateUser(ctx context.Context, arg CreateUserParams) (int32, error) {
	row := q.db.QueryRow(ctx, createUser,
		arg.Email,
		arg.NormalizedEmail,
		arg.PasswordHash,
		arg.FirstName,
		arg.LastName,
		arg.VerificationToken,
		arg.CreatedAt,
		arg.UpdatedAt,
	)
	var id int32
	err := row.Scan(&id)
	return id, err
}

const getUserBasicByID = `-- name: GetUserBasicByID :one
SELECT id, email, first_name, last_name, verified
FROM users 
WHERE id = $1
`

type GetUserBasicByIDRow struct {
	ID        int32  `json:"id"`
	Email     string `json:"email"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Verified  bool   `json:"verified"`
}

func (q *Queries) GetUserBasicByID(ctx context.Context, id int32) (GetUserBasicByIDRow, error) {
	row := q.db.QueryRow(ctx, getUserBasicByID, id)
	var i GetUserBasicByIDRow
	err := row.Scan(
		&i.ID,
		&i.Email,
		&i.FirstName,
		&i.LastName,
		&i.Verified,
	)
	return i, err
}

const getUserByID = `-- name: GetUserByID :one
SELECT id, email, normalized_email, password_hash, first_name, last_name, 
       verified, failed_login_count, locked_until, verification_token, 
       reset_token, reset_token_expiry, created_at, updated_at
FROM users 
WHERE id = $1
`

func (q *Queries) GetUserByID(ctx context.Context, id int32) (User, error) {
	row := q.db.QueryRow(ctx, getUserByID, id)
	var i User
	err := row.Scan(
		&i.ID,
		&i.Email,
		&i.NormalizedEmail,
		&i.PasswordHash,
		&i.FirstName,
		&i.LastName,
		&i.Verified,
		&i.FailedLoginCount,
		&i.LockedUntil,
		&i.VerificationToken,
		&i.ResetToken,
		&i.ResetTokenExpiry,
		&i.CreatedAt,
		&i.UpdatedAt,
	)
	return i, err
}

const getUserByNormalizedEmail = `-- name: GetUserByNormalizedEmail :one
SELECT id, email, normalized_email, password_hash, first_name, last_name, 
       verified, failed_login_count, locked_until, verification_token, 
       reset_token, reset_token_expiry, created_at, updated_at
FROM users 
WHERE normalized_email = $1
`

func (q *Queries) GetUserByNormalizedEmail(ctx context.Context, normalizedEmail string) (User, error) {
	row := q.db.QueryRow(ctx, getUserByNormalizedEmail, normalizedEmail)
	var i User
	err := row.Scan(
		&i.ID,
		&i.Email,
		&i.NormalizedEmail,
		&i.PasswordHash,
		&i.FirstName,
		&i.LastName,
		&i.Verified,
		&i.FailedLoginCount,
		&i.LockedUntil,
		&i.VerificationToken,
		&i.ResetToken,
		&i.ResetTokenExpiry,
		&i.CreatedAt,
		&i.UpdatedAt,
	)
	return i, err
}

const resetFailedLoginCount = `-- name: ResetFailedLoginCount :exec
UPDATE users
SET failed_login_count = 0,
    locked_until = NULL,
    updated_at = NOW()
WHERE id = $1
`

func (q *Queries) ResetFailedLoginCount(ctx context.Context, id int32) error {
	_, err := q.db.Exec(ctx, resetFailedLoginCount, id)
	return err
}

const resetPassword = `-- name: ResetPassword :one
UPDATE users
SET password_hash = $1,
    reset_token = NULL,
    reset_token_expiry = NULL,
    updated_at = NOW()
WHERE reset_token = $2
    AND reset_token_expiry > NOW()
RETURNING id, email
`

type ResetPasswordParams struct {
	PasswordHash string      `json:"password_hash"`
	ResetToken   pgtype.Text `json:"reset_token"`
}

type ResetPasswordRow struct {
	ID    int32  `json:"id"`
	Email string `json:"email"`
}

func (q *Queries) ResetPassword(ctx context.Context, arg ResetPasswordParams) (ResetPasswordRow, error) {
	row := q.db.QueryRow(ctx, resetPassword, arg.PasswordHash, arg.ResetToken)
	var i ResetPasswordRow
	err := row.Scan(&i.ID, &i.Email)
	return i, err
}

const setPasswordResetToken = `-- name: SetPasswordResetToken :one
UPDATE users
SET reset_token = $1,
    reset_token_expiry = $2,
    updated_at = NOW()
WHERE normalized_email = $3
RETURNING id, email
`

type SetPasswordResetTokenParams struct {
	ResetToken       pgtype.Text      `json:"reset_token"`
	ResetTokenExpiry pgtype.Timestamp `json:"reset_token_expiry"`
	NormalizedEmail  string           `json:"normalized_email"`
}

type SetPasswordResetTokenRow struct {
	ID    int32  `json:"id"`
	Email string `json:"email"`
}

func (q *Queries) SetPasswordResetToken(ctx context.Context, arg SetPasswordResetTokenParams) (SetPasswordResetTokenRow, error) {
	row := q.db.QueryRow(ctx, setPasswordResetToken, arg.ResetToken, arg.ResetTokenExpiry, arg.NormalizedEmail)
	var i SetPasswordResetTokenRow
	err := row.Scan(&i.ID, &i.Email)
	return i, err
}

const updateFailedLoginCount = `-- name: UpdateFailedLoginCount :exec
UPDATE users
SET failed_login_count = failed_login_count + 1,
    locked_until = CASE WHEN failed_login_count + 1 >= 5 THEN NOW() + INTERVAL '15 minutes' ELSE NULL END,
    updated_at = NOW()
WHERE id = $1
`

func (q *Queries) UpdateFailedLoginCount(ctx context.Context, id int32) error {
	_, err := q.db.Exec(ctx, updateFailedLoginCount, id)
	return err
}

const verifyUserEmail = `-- name: VerifyUserEmail :one
UPDATE users
SET verified = true,
    verification_token = NULL,
    updated_at = NOW()
WHERE verification_token = $1
RETURNING id, email
`

type VerifyUserEmailRow struct {
	ID    int32  `json:"id"`
	Email string `json:"email"`
}

func (q *Queries) VerifyUserEmail(ctx context.Context, verificationToken pgtype.Text) (VerifyUserEmailRow, error) {
	row := q.db.QueryRow(ctx, verifyUserEmail, verificationToken)
	var i VerifyUserEmailRow
	err := row.Scan(&i.ID, &i.Email)
	return i, err
}
