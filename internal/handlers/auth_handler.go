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


type AuthHandler struct {
	DB          *sql.DB
	UserService *db.UserService
	Redis       *db.RedisDB
	EmailSender *utils.EmailSender
}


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


func (h *AuthHandler) Register(c *gin.Context) {
	var req models.RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Invalid request data",
		})
		return
	}

	
	normalizedEmail := utils.NormalizeEmail(req.Email)

	
	exists, err := h.UserService.CheckEmailExists(c.Request.Context(), normalizedEmail)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Database error",
		})
		return
	}

	if exists {
		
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

	
	user := models.User{
		Email:           req.Email,
		NormalizedEmail: normalizedEmail,
		FirstName:       req.FirstName,
		LastName:        req.LastName,
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
	}

	
	if err := user.HashPassword(req.Password); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error processing password",
		})
		return
	}

	
	verificationToken := utils.GenerateSecureToken()
	user.VerificationToken = verificationToken

	
	err = h.UserService.CreateUser(c.Request.Context(), &user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error creating user",
		})
		return
	}

	
	go h.EmailSender.SendVerificationEmail(user.Email, verificationToken)

	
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

	
	normalizedEmail := utils.NormalizeEmail(req.Email)
	log.Printf("[DEBUG] Normalized email: %s", normalizedEmail)

	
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

	
	if user.IsAccountLocked() {
		log.Printf("[DEBUG] Account is locked")
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"error":   "Account is temporarily locked. Please try again later.",
		})
		return
	}

	
	if !user.Verified {
		log.Printf("[DEBUG] Account not verified for user: %s", user.Email)
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"error":   "Please verify your email before logging in.",
		})
		return
	}

	log.Printf("[DEBUG] Account is verified, checking password")

	
	if !user.CheckPassword(req.Password) {
		log.Printf("[DEBUG] Password verification failed for user: %s", user.Email)
		
		utils.LogAuthEvent(utils.EventLoginFailed, user.ID, user.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
			"reason": "invalid_password",
		})

		
		err = h.UserService.UpdateFailedLoginCount(c.Request.Context(), user.ID)
		if err != nil {
			
		}

		
		if user.FailedLoginCount+1 >= 5 {
			utils.LogAuthEvent(utils.EventAccountLocked, user.ID, user.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
				"failed_attempts": user.FailedLoginCount + 1,
			})

			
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

	
	err = h.UserService.ResetFailedLoginCount(c.Request.Context(), user.ID)
	if err != nil {
		
	}

	
	sessionID := uuid.New().String()

	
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

	
	expiry := time.Until(refreshExpiry)
	err = h.Redis.StoreRefreshToken(user.ID, sessionID, refreshToken, expiry)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error storing session",
		})
		return
	}

	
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
		Path:     "/auth", 
	})

	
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


func (h *AuthHandler) RefreshToken(c *gin.Context) {
	var req models.RefreshRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		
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

	
	claims, err := utils.ValidateToken(req.RefreshToken, utils.RefreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid refresh token",
		})
		return
	}

	
	valid, err := h.Redis.ValidateRefreshToken(claims.UserID, claims.SessionID, req.RefreshToken)
	if err != nil || !valid {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid or expired refresh token",
		})
		return
	}

	
	userPtr, err := h.UserService.GetUserBasicByID(c.Request.Context(), claims.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error retrieving user",
		})
		return
	}

	user := *userPtr

	
	accessToken, accessExpiry, err := utils.GenerateToken(&user, utils.AccessToken, "")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error generating access token",
		})
		return
	}

	
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "access_token",
		Value:    accessToken,
		Expires:  accessExpiry,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
	})

	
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


func (h *AuthHandler) Logout(c *gin.Context) {
	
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

	
	claims, err := utils.ValidateToken(refreshToken, utils.RefreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"error":   "Invalid refresh token",
		})
		return
	}

	
	err = h.Redis.RevokeRefreshToken(claims.UserID, claims.SessionID)
	if err != nil {
		
	}

	
	utils.LogAuthEvent(utils.EventLogout, claims.UserID, claims.Email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
		"logout_method": "explicit",
		"token_revoked": err == nil,
	})

	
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


func (h *AuthHandler) VerifyEmail(c *gin.Context) {
	token := c.Query("token")
	if token == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "Verification token is required",
		})
		return
	}

	
	userID, email, err := h.UserService.VerifyUserEmail(c.Request.Context(), token)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error":   "Invalid or expired verification token",
		})
		return
	}

	
	utils.LogAuthEvent(utils.EventEmailVerified, userID, email, c.ClientIP(), c.GetHeader("User-Agent"), nil)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Email verified successfully. You can now log in.",
	})
}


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

	
	resetToken := utils.GenerateSecureToken()
	resetExpiry := time.Now().Add(1 * time.Hour)

	
	userID, email, err := h.UserService.SetPasswordResetToken(c.Request.Context(), normalizedEmail, resetToken, resetExpiry)
	if err == nil {
		
		utils.LogAuthEvent(utils.EventPasswordReset, userID, email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
			"action":          "request",
			"token_expires":   resetExpiry.Format(time.RFC3339),
			"delivery_method": "email",
		})

		
		go h.EmailSender.SendPasswordResetEmail(email, resetToken)
	} else {
		
		utils.LogSecurityEvent("PASSWORD_RESET_INVALID_EMAIL", "medium", 0, req.Email, c.ClientIP(), map[string]interface{}{
			"attempted_email": req.Email,
			"user_agent":      c.GetHeader("User-Agent"),
		})
	}

	
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "If your email is registered, you will receive password reset instructions.",
	})
}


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

	
	user := models.User{}
	if err := user.HashPassword(req.NewPassword); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "Error processing password",
		})
		return
	}

	
	userID, email, err := h.UserService.ResetPassword(c.Request.Context(), req.Token, user.Password)
	if err != nil {
		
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

	
	utils.LogAuthEvent(utils.EventPasswordReset, userID, email, c.ClientIP(), c.GetHeader("User-Agent"), map[string]interface{}{
		"action":            "completed",
		"method":            "token_reset",
		"password_strength": "validated", 
	})

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Password reset successful. You can now log in with your new password.",
	})
}
