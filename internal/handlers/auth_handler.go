package handlers

import (
	"database/sql"
	"log"
	"net/http"
	"time"

	"github.com/ayushsarode/auth_system/internal/db"
	"github.com/ayushsarode/auth_system/internal/models"
	"github.com/ayushsarode/auth_system/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// AuthHandler handles authentication-related endpoints
type AuthHandler struct {
	DB          *sql.DB
	UserService *db.UserService
	Redis       *db.RedisDB
	EmailSender *utils.EmailSender
}

// NewAuthHandler creates a new auth handler
func NewAuthHandler(database *sql.DB, redis *db.RedisDB, dsn string) (*AuthHandler, error) {
	userService, err := db.NewUserService(database, dsn)
	if err != nil {
		return nil, err
	}

	return &AuthHandler{
		DB:          database,
		UserService: userService,
		Redis:       redis,
		EmailSender: utils.NewEmailSender(),
	}, nil
}

// Register handles user registration
func (h *AuthHandler) Register(c *gin.Context) {
	var req models.RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Invalid request data",
		})
		return
	}

	// Normalize email
	normalizedEmail := utils.NormalizeEmail(req.Email)

	// Check if email already exists
	exists, err := h.UserService.CheckEmailExists(c.Request.Context(), normalizedEmail)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Database error",
		})
		return
	}

	if exists {
		// Log potential security event - duplicate registration attempt
		utils.LogSecurityEvent("DUPLICATE_REGISTRATION_ATTEMPT", "medium", 0, req.Email, c.ClientIP(), map[string]interface{}{
			"attempted_email": req.Email,
			"user_agent":      c.GetHeader("User-Agent"),
		})

		c.JSON(http.StatusConflict, gin.H{
			"success": false,
			"error":   "Email already registered",
		})
		return
	}

	// Create the user
	user := models.User{
		Email:           req.Email,
		NormalizedEmail: normalizedEmail,
		FirstName:       req.FirstName,
		LastName:        req.LastName,
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
	}

	// Hash the password
	if err := user.HashPassword(req.Password); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error processing password",
		})
		return
	}

	// Generate verification token
	verificationToken := utils.GenerateSecureToken()
	user.VerificationToken = verificationToken

	// Insert user into database
	err = h.UserService.CreateUser(c.Request.Context(), &user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error creating user",
		})
		return
	}

	// Send verification email
	go h.EmailSender.SendVerificationEmail(user.Email, verificationToken)

	// Log registration event
	utils.LogAuthEvent(utils.EventRegister, user.ID, user.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
		"verification_required": true,
	})

	c.JSON(http.StatusCreated, gin.H{
		"success": true,
		"message": "User registered successfully. Please verify your email.",
		"data": gin.H{
			"id":    user.ID,
			"email": user.Email,
		},
	})
}

// Login handles user authentication
func (h *AuthHandler) Login(c *gin.Context) {
	log.Printf("[DEBUG] Login attempt started")

	var req models.LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		log.Printf("[DEBUG] JSON bind error: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Invalid request data",
		})
		return
	}

	log.Printf("[DEBUG] Login request for email: %s", req.Email)

	// Normalize email
	normalizedEmail := utils.NormalizeEmail(req.Email)
	log.Printf("[DEBUG] Normalized email: %s", normalizedEmail)

	// Get the user
	log.Printf("[DEBUG] Executing database query for user lookup")

	userPtr, err := h.UserService.GetUserByNormalizedEmail(c.Request.Context(), normalizedEmail)
	if err != nil {
		log.Printf("[DEBUG] Database query error: %v", err)
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid credentials",
		})
		return
	}

	user := *userPtr
	log.Printf("[DEBUG] User found: ID=%d, Email=%s, Verified=%t", user.ID, user.Email, user.Verified)

	// Check if the account is locked
	if user.IsAccountLocked() {
		log.Printf("[DEBUG] Account is locked")
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"error":   "Account is temporarily locked. Please try again later.",
		})
		return
	}

	// Check if the account is verified
	if !user.Verified {
		log.Printf("[DEBUG] Account not verified for user: %s", user.Email)
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"error":   "Please verify your email before logging in.",
		})
		return
	}

	log.Printf("[DEBUG] Account is verified, checking password")

	// Verify password
	if !user.CheckPassword(req.Password) {
		log.Printf("[DEBUG] Password verification failed for user: %s", user.Email)
		// Log failed login attempt
		utils.LogAuthEvent(utils.EventLoginFailed, user.ID, user.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
			"reason": "invalid_password",
		})

		// Increment failed login count
		err = h.UserService.UpdateFailedLoginCount(c.Request.Context(), user.ID)
		if err != nil {
			// Log the error but don't expose it to user
		}

		// Check if account should be locked
		if user.FailedLoginCount+1 >= 5 {
			utils.LogAuthEvent(utils.EventAccountLocked, user.ID, user.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
				"failed_attempts": user.FailedLoginCount + 1,
			})

			// Log as high severity security event
			utils.LogSecurityEvent("ACCOUNT_LOCKED_BRUTE_FORCE", "high", user.ID, user.Email, c.ClientIP(), map[string]interface{}{
				"failed_attempts": user.FailedLoginCount + 1,
				"lock_duration":   "15 minutes",
				"user_agent":      c.GetHeader("User-Agent"),
			})
		}

		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid credentials",
		})
		return
	}

	// Reset failed login count on successful login
	err = h.UserService.ResetFailedLoginCount(c.Request.Context(), user.ID)
	if err != nil {
		// Log the error but don't expose it to user
	}

	// Generate session ID
	sessionID := uuid.New().String()

	// Generate tokens
	accessToken, accessExpiry, err := utils.GenerateToken(&user, utils.AccessToken, "")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error generating access token",
		})
		return
	}

	refreshToken, refreshExpiry, err := utils.GenerateToken(&user, utils.RefreshToken, sessionID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error generating refresh token",
		})
		return
	}

	// Store refresh token in Redis
	expiry := time.Until(refreshExpiry)
	err = h.Redis.StoreRefreshToken(user.ID, sessionID, refreshToken, expiry)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error storing session",
		})
		return
	}

	// Set cookies
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "access_token",
		Value:    accessToken,
		Expires:  accessExpiry,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
	})

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "refresh_token",
		Value:    refreshToken,
		Expires:  refreshExpiry,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/auth", // Restrict to auth paths only
	})

	// Log successful login
	utils.LogAuthEvent(utils.EventLogin, user.ID, user.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
		"login_method":      "password",
		"access_expires":    accessExpiry.Format(time.RFC3339),
		"refresh_expires":   refreshExpiry.Format(time.RFC3339),
		"previous_failures": user.FailedLoginCount,
	})

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Login successful",
		"data": gin.H{
			"access_token":  accessToken,
			"refresh_token": refreshToken,
			"expires_in":    int(time.Until(accessExpiry).Seconds()),
			"user": gin.H{
				"id":         user.ID,
				"email":      user.Email,
				"first_name": user.FirstName,
				"last_name":  user.LastName,
			},
		},
	})
}

// RefreshToken handles token refresh
func (h *AuthHandler) RefreshToken(c *gin.Context) {
	var req models.RefreshRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		// Try to get refresh token from cookie if not in request body
		var err error
		req.RefreshToken, err = c.Cookie("refresh_token")
		if err != nil || req.RefreshToken == "" {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "Refresh token is required",
			})
			return
		}
	}

	// Validate refresh token
	claims, err := utils.ValidateToken(req.RefreshToken, utils.RefreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid refresh token",
		})
		return
	}

	// Verify token in Redis
	valid, err := h.Redis.ValidateRefreshToken(claims.UserID, claims.SessionID, req.RefreshToken)
	if err != nil || !valid {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid or expired refresh token",
		})
		return
	}

	// Get user information
	userPtr, err := h.UserService.GetUserBasicByID(c.Request.Context(), claims.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error retrieving user",
		})
		return
	}

	user := *userPtr

	// Generate new tokens
	accessToken, accessExpiry, err := utils.GenerateToken(&user, utils.AccessToken, "")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error generating access token",
		})
		return
	}

	// Set access token cookie
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "access_token",
		Value:    accessToken,
		Expires:  accessExpiry,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
	})

	// Log token refresh event
	utils.LogAuthEvent(utils.EventTokenRefresh, user.ID, user.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
		"session_id": claims.SessionID,
	})

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Token refreshed",
		"data": gin.H{
			"access_token": accessToken,
			"expires_in":   int(time.Until(accessExpiry).Seconds()),
		},
	})
}

// Logout handles user logout
func (h *AuthHandler) Logout(c *gin.Context) {
	// Get refresh token
	refreshToken, err := c.Cookie("refresh_token")
	if err != nil || refreshToken == "" {
		var req models.RefreshRequest
		if err := c.ShouldBindJSON(&req); err != nil || req.RefreshToken == "" {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "Refresh token is required",
			})
			return
		}
		refreshToken = req.RefreshToken
	}

	// Validate refresh token
	claims, err := utils.ValidateToken(refreshToken, utils.RefreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid refresh token",
		})
		return
	}

	// Revoke token in Redis
	err = h.Redis.RevokeRefreshToken(claims.UserID, claims.SessionID)
	if err != nil {
		// Just log the error, don't expose to user
	}

	// Log logout event
	utils.LogAuthEvent(utils.EventLogout, claims.UserID, claims.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
		"logout_method": "explicit",
		"token_revoked": err == nil,
	})

	// Clear cookies
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "access_token",
		Value:    "",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
	})

	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "refresh_token",
		Value:    "",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/auth",
	})

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Logout successful",
	})
}

// VerifyEmail handles email verification
func (h *AuthHandler) VerifyEmail(c *gin.Context) {
	token := c.Query("token")
	if token == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Verification token is required",
		})
		return
	}

	// Find and update user
	userID, email, err := h.UserService.VerifyUserEmail(c.Request.Context(), token)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error":   "Invalid or expired verification token",
		})
		return
	}

	// Log email verification event
	utils.LogAuthEvent(utils.EventEmailVerified, userID, email, c.ClientIP(), c.GetHeader("User-Agent"), nil)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Email verified successfully. You can now log in.",
	})
}

// ForgotPassword handles password reset requests
func (h *AuthHandler) ForgotPassword(c *gin.Context) {
	var req models.ForgotPasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Email is required",
		})
		return
	}

	normalizedEmail := utils.NormalizeEmail(req.Email)

	// Generate reset token
	resetToken := utils.GenerateSecureToken()
	resetExpiry := time.Now().Add(1 * time.Hour)

	// Update user with reset token
	userID, email, err := h.UserService.SetPasswordResetToken(c.Request.Context(), normalizedEmail, resetToken, resetExpiry)
	if err == nil {
		// Log password reset request
		utils.LogAuthEvent(utils.EventPasswordReset, userID, email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
			"action":          "request",
			"token_expires":   resetExpiry.Format(time.RFC3339),
			"delivery_method": "email",
		})

		// Send reset email
		go h.EmailSender.SendPasswordResetEmail(email, resetToken)
	} else {
		// Log security event for password reset on non-existent email
		utils.LogSecurityEvent("PASSWORD_RESET_INVALID_EMAIL", "medium", 0, req.Email, c.ClientIP(), map[string]interface{}{
			"attempted_email": req.Email,
			"user_agent":      c.GetHeader("User-Agent"),
		})
	}

	// Always return success to prevent email enumeration
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "If your email is registered, you will receive password reset instructions.",
	})
}

// ResetPassword handles password reset with token (JSON API only)
func (h *AuthHandler) ResetPassword(c *gin.Context) {
	var req models.ResetPasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Invalid request data",
		})
		return
	}

	if len(req.NewPassword) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Password must be at least 8 characters",
		})
		return
	}

	// Create a new user object to hash the password
	user := models.User{}
	if err := user.HashPassword(req.NewPassword); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error processing password",
		})
		return
	}

	// Update user password
	userID, email, err := h.UserService.ResetPassword(c.Request.Context(), req.Token, user.Password)
	if err != nil {
		// Log security event for invalid token usage
		utils.LogSecurityEvent("INVALID_PASSWORD_RESET_TOKEN", "medium", 0, "", c.ClientIP(), map[string]interface{}{
			"error":      "invalid_or_expired_token",
			"user_agent": c.GetHeader("User-Agent"),
		})

		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Invalid or expired reset token",
		})
		return
	}

	// Log password reset event
	utils.LogAuthEvent(utils.EventPasswordReset, userID, email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
		"action":            "completed",
		"method":            "token_reset",
		"password_strength": "validated", // Don't log actual password details
	})

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Password reset successful. You can now log in with your new password.",
	})
}
