



package db

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
)

type Querier interface {
	CheckEmailExists(ctx context.Context, normalizedEmail string) (int64, error)
	CreateUser(ctx context.Context, arg CreateUserParams) (int32, error)
	GetUserBasicByID(ctx context.Context, id int32) (GetUserBasicByIDRow, error)
	GetUserByID(ctx context.Context, id int32) (User, error)
	GetUserByNormalizedEmail(ctx context.Context, normalizedEmail string) (User, error)
	ResetFailedLoginCount(ctx context.Context, id int32) error
	ResetPassword(ctx context.Context, arg ResetPasswordParams) (ResetPasswordRow, error)
	SetPasswordResetToken(ctx context.Context, arg SetPasswordResetTokenParams) (SetPasswordResetTokenRow, error)
	UpdateFailedLoginCount(ctx context.Context, id int32) error
	VerifyUserEmail(ctx context.Context, verificationToken pgtype.Text) (VerifyUserEmailRow, error)
}

var _ Querier = (*Queries)(nil)
