-- name: GetUserByNormalizedEmail :one
SELECT id, email, normalized_email, password_hash, first_name, last_name, 
       verified, failed_login_count, locked_until, verification_token, 
       reset_token, reset_token_expiry, created_at, updated_at
FROM users 
WHERE normalized_email = $1;

-- name: GetUserByID :one
SELECT id, email, normalized_email, password_hash, first_name, last_name, 
       verified, failed_login_count, locked_until, verification_token, 
       reset_token, reset_token_expiry, created_at, updated_at
FROM users 
WHERE id = $1;

-- name: GetUserBasicByID :one
SELECT id, email, first_name, last_name, verified
FROM users 
WHERE id = $1;

-- name: CheckEmailExists :one
SELECT COUNT(*) 
FROM users 
WHERE normalized_email = $1;

-- name: CreateUser :one
INSERT INTO users (email, normalized_email, password_hash, first_name, last_name, 
                   verification_token, created_at, updated_at) 
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id;

-- name: UpdateFailedLoginCount :exec
UPDATE users
SET failed_login_count = failed_login_count + 1,
    locked_until = CASE WHEN failed_login_count + 1 >= 5 THEN NOW() + INTERVAL '15 minutes' ELSE NULL END,
    updated_at = NOW()
WHERE id = $1;

-- name: ResetFailedLoginCount :exec
UPDATE users
SET failed_login_count = 0,
    locked_until = NULL,
    updated_at = NOW()
WHERE id = $1;

-- name: VerifyUserEmail :one
UPDATE users
SET verified = true,
    verification_token = NULL,
    updated_at = NOW()
WHERE verification_token = $1
RETURNING id, email;

-- name: SetPasswordResetToken :one
UPDATE users
SET reset_token = $1,
    reset_token_expiry = $2,
    updated_at = NOW()
WHERE normalized_email = $3
RETURNING id, email;

-- name: ResetPassword :one
UPDATE users
SET password_hash = $1,
    reset_token = NULL,
    reset_token_expiry = NULL,
    updated_at = NOW()
WHERE reset_token = $2
    AND reset_token_expiry > NOW()
RETURNING id, email;
