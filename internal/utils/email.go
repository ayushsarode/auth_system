package utils

import (
	"fmt"
	"net/smtp"
	"os"
)

// EmailSender provides functionality to send emails
type EmailSender struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
}

// NewEmailSender creates a new email sender
func NewEmailSender() *EmailSender {
	return &EmailSender{
		Host:     os.Getenv("SMTP_HOST"),
		Port:     os.Getenv("SMTP_PORT"),
		Username: os.Getenv("SMTP_USERNAME"),
		Password: os.Getenv("SMTP_PASSWORD"),
		From:     os.Getenv("SMTP_FROM"),
	}
}

// SendVerificationEmail sends an email verification link
func (s *EmailSender) SendVerificationEmail(toEmail, token string) error {
	subject := "Verify Your Email Address"
	baseURL := os.Getenv("APP_URL")

	verifyLink := fmt.Sprintf("%s/auth/verify?token=%s", baseURL, token)

	body := fmt.Sprintf(`
	<html>
	<body>
		<h2>Email Verification</h2>
		<p>Thank you for registering! Please verify your email address by clicking the link below:</p>
		<p><a href="%s">Verify Email</a></p>
		<p>Or copy and paste this URL into your browser:</p>
		<p>%s</p>
		<p>This link will expire in 24 hours.</p>
		<p>If you did not request this verification, please ignore this email.</p>
	</body>
	</html>
	`, verifyLink, verifyLink)

	return s.sendEmail(toEmail, subject, body)
}

// SendPasswordResetEmail sends a password reset email - Updated 2025-09-07
func (s *EmailSender) SendPasswordResetEmail(toEmail, token string) error {
	subject := "Password Reset Token"

	body := fmt.Sprintf(`
	<html>
	<body>
		<h2>Password Reset Token</h2>
		<p>Your password reset token:</p>
		<div style="background: #f5f5f5; padding: 15px; margin: 10px 0; font-family: monospace; font-size: 16px; border: 1px solid #ddd;">
			%s
		</div>
		<p>Use this token with the API to reset your password.</p>
		<p>Token expires in 1 hour.</p>
	</body>
	</html>
	`, token)

	return s.sendEmail(toEmail, subject, body)
}

// sendEmail handles the actual email sending
func (s *EmailSender) sendEmail(to, subject, htmlBody string) error {
	addr := fmt.Sprintf("%s:%s", s.Host, s.Port)

	headers := make(map[string]string)
	headers["From"] = s.From
	headers["To"] = to
	headers["Subject"] = subject
	headers["MIME-Version"] = "1.0"
	headers["Content-Type"] = "text/html; charset=UTF-8"

	message := ""
	for k, v := range headers {
		message += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	message += "\r\n" + htmlBody

	auth := smtp.PlainAuth("", s.Username, s.Password, s.Host)

	return smtp.SendMail(addr, auth, s.From, []string{to}, []byte(message))
}
