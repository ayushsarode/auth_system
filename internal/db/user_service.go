package db

import (
	"context"
	"database/sql"
	"time"

	"github.com/ayushsarode/auth_system/internal/models"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UserService provides type-safe database operations for users
type UserService struct {
	queries *Queries
	db      *sql.DB
	pool    *pgxpool.Pool
}

// NewUserService creates a new user service with sqlc queries
func NewUserService(db *sql.DB, dsn string) (*UserService, error) {
	// Create pgx pool for sqlc
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		return nil, err
	}

	return &UserService{
		queries: New(pool),
		db:      db,
		pool:    pool,
	}, nil
}

// Close closes the pgx pool
func (s *UserService) Close() {
	s.pool.Close()
}

// Helper function to convert time.Time to pgtype.Timestamp
func timeToPgTimestamp(t time.Time) pgtype.Timestamp {
	return pgtype.Timestamp{
		Time:  t,
		Valid: !t.IsZero(),
	}
}

// Helper function to convert pgtype.Timestamp to time.Time
func pgTimestampToTime(ts pgtype.Timestamp) time.Time {
	if ts.Valid {
		return ts.Time
	}
	return time.Time{}
}

// Helper function to convert string to pgtype.Text
func stringToPgText(s string) pgtype.Text {
	return pgtype.Text{
		String: s,
		Valid:  s != "",
	}
}

// Helper function to convert pgtype.Text to string
func pgTextToString(t pgtype.Text) string {
	if t.Valid {
		return t.String
	}
	return ""
}

// Helper function to convert sqlc User to models.User
func (s *UserService) sqlcUserToModel(u User) models.User {
	return models.User{
		ID:                uint(u.ID),
		Email:             u.Email,
		NormalizedEmail:   u.NormalizedEmail,
		Password:          u.PasswordHash,
		FirstName:         u.FirstName,
		LastName:          u.LastName,
		Verified:          u.Verified,
		FailedLoginCount:  int(u.FailedLoginCount),
		LockedUntil:       pgTimestampToTime(u.LockedUntil),
		VerificationToken: pgTextToString(u.VerificationToken),
		ResetToken:        pgTextToString(u.ResetToken),
		ResetTokenExpiry:  pgTimestampToTime(u.ResetTokenExpiry),
		CreatedAt:         pgTimestampToTime(u.CreatedAt),
		UpdatedAt:         pgTimestampToTime(u.UpdatedAt),
	}
}

// GetUserByNormalizedEmail gets a user by normalized email
func (s *UserService) GetUserByNormalizedEmail(ctx context.Context, normalizedEmail string) (*models.User, error) {
	user, err := s.queries.GetUserByNormalizedEmail(ctx, normalizedEmail)
	if err != nil {
		return nil, err
	}

	modelUser := s.sqlcUserToModel(user)
	return &modelUser, nil
}

// GetUserByID gets a user by ID
func (s *UserService) GetUserByID(ctx context.Context, userID uint) (*models.User, error) {
	user, err := s.queries.GetUserByID(ctx, int32(userID))
	if err != nil {
		return nil, err
	}

	modelUser := s.sqlcUserToModel(user)
	return &modelUser, nil
}

// GetUserBasicByID gets basic user info by ID
func (s *UserService) GetUserBasicByID(ctx context.Context, userID uint) (*models.User, error) {
	user, err := s.queries.GetUserBasicByID(ctx, int32(userID))
	if err != nil {
		return nil, err
	}

	return &models.User{
		ID:        uint(user.ID),
		Email:     user.Email,
		FirstName: user.FirstName,
		LastName:  user.LastName,
		Verified:  user.Verified,
	}, nil
}

// CheckEmailExists checks if an email already exists
func (s *UserService) CheckEmailExists(ctx context.Context, normalizedEmail string) (bool, error) {
	count, err := s.queries.CheckEmailExists(ctx, normalizedEmail)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// CreateUser creates a new user
func (s *UserService) CreateUser(ctx context.Context, user *models.User) error {
	params := CreateUserParams{
		Email:             user.Email,
		NormalizedEmail:   user.NormalizedEmail,
		PasswordHash:      user.Password,
		FirstName:         user.FirstName,
		LastName:          user.LastName,
		VerificationToken: stringToPgText(user.VerificationToken),
		CreatedAt:         timeToPgTimestamp(user.CreatedAt),
		UpdatedAt:         timeToPgTimestamp(user.UpdatedAt),
	}

	id, err := s.queries.CreateUser(ctx, params)
	if err != nil {
		return err
	}

	user.ID = uint(id)
	return nil
}

// UpdateFailedLoginCount increments failed login count
func (s *UserService) UpdateFailedLoginCount(ctx context.Context, userID uint) error {
	return s.queries.UpdateFailedLoginCount(ctx, int32(userID))
}

// ResetFailedLoginCount resets failed login count
func (s *UserService) ResetFailedLoginCount(ctx context.Context, userID uint) error {
	return s.queries.ResetFailedLoginCount(ctx, int32(userID))
}

// VerifyUserEmail verifies user email with token
func (s *UserService) VerifyUserEmail(ctx context.Context, token string) (uint, string, error) {
	result, err := s.queries.VerifyUserEmail(ctx, stringToPgText(token))
	if err != nil {
		return 0, "", err
	}
	return uint(result.ID), result.Email, nil
}

// SetPasswordResetToken sets password reset token for user
func (s *UserService) SetPasswordResetToken(ctx context.Context, normalizedEmail, token string, expiry time.Time) (uint, string, error) {
	params := SetPasswordResetTokenParams{
		ResetToken:       stringToPgText(token),
		ResetTokenExpiry: timeToPgTimestamp(expiry),
		NormalizedEmail:  normalizedEmail,
	}

	result, err := s.queries.SetPasswordResetToken(ctx, params)
	if err != nil {
		return 0, "", err
	}
	return uint(result.ID), result.Email, nil
}

// ResetPassword resets user password with token
func (s *UserService) ResetPassword(ctx context.Context, token, newPasswordHash string) (uint, string, error) {
	params := ResetPasswordParams{
		PasswordHash: newPasswordHash,
		ResetToken:   stringToPgText(token),
	}

	result, err := s.queries.ResetPassword(ctx, params)
	if err != nil {
		return 0, "", err
	}
	return uint(result.ID), result.Email, nil
}
