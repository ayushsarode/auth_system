# Authentication System

A secure authentication system built with Go (Gin), PostgreSQL, Redis, and JWT.

## 🚀 Quick Start for Reviewers

```bash
# 1. Copy environment template
cp .env.template .env

# 2. Edit secrets (or use defaults for testing)
nano .env

# 3. Start with Docker
docker-compose up -d

# 4. Test API
curl http://localhost:8080/health
```


## Features

- User registration with email verification
- Login with JWT (access + refresh tokens)
- Token refresh mechanism
- Logout (token revocation)
- Password reset flow
- Rate limiting for login attempts
- Account lockout after repeated failed logins
- Secure password storage with bcrypt
- CSRF protection
- HttpOnly, Secure cookies

## API Endpoints

### Authentication

- `POST /auth/register` - Register a new user
- `POST /auth/login` - Login and receive tokens
- `POST /auth/refresh` - Refresh access token
- `POST /auth/logout` - Logout and invalidate tokens
- `GET /auth/verify?token=...` - Verify email address
- `POST /auth/password/forgot` - Request password reset
- `POST /auth/password/reset` - Reset password with token

### Protected Routes

- `GET /api/profile` - Example protected endpoint

## Tech Stack

- **Go (Gin)**: Web framework
- **PostgreSQL**: Database for storing users
- **Redis**: Session storage, token revocation, rate limiting
- **JWT**: Authentication tokens (access + refresh)
- **bcrypt**: Password hashing (cost ≥ 12)
- **Docker Compose**: Run app + Postgres + Redis

## Security Features

- Passwords hashed with bcrypt (cost 12)
- Short-lived access tokens (15 minutes)
- Rotating refresh tokens stored in Redis (7 days)
- Tokens stored in HttpOnly, Secure cookies
- Rate limiting for login attempts
- Account lockout after failed logins
- HTTPS/TLS ready (configure in production)
- CSRF protection
- Strong secrets loaded from environment variables

## Getting Started

### Prerequisites

- Go 1.19+
- Docker and Docker Compose (for local development)
- PostgreSQL
- Redis

### Development Setup

1. Clone the repository:

   ```bash
   git clone https://github.com/ayushsarode/auth_system.git
   cd auth_system
   ```

2. Set up environment variables:

   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

3. Run with Docker Compose:

   ```bash
   docker-compose up -d
   ```

4. Or run locally:
   ```bash
   # Start PostgreSQL and Redis separately
   go run main.go
   ```

### API Usage Examples

#### 1. Register a new user

```bash
curl -X POST http://localhost:8080/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "password123",
    "first_name": "John",
    "last_name": "Doe"
  }'
```

**Response:**

```json
{
  "message": "User registered successfully. Please check your email for verification.",
  "user_id": 1
}
```

#### 2. Verify email address

Check your email for the verification link and click it, or use:

```bash
curl -X GET "http://localhost:8080/auth/verify?token=YOUR_VERIFICATION_TOKEN"
```

**Response:**

```json
{
  "message": "Email verified successfully"
}
```

#### 3. Login

```bash
curl -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "password123"
  }'
```

**Response:**

```json
{
  "message": "Login successful",
  "user": {
    "id": 1,
    "email": "user@example.com",
    "first_name": "John",
    "last_name": "Doe",
    "verified": true
  },
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

#### 4. Access protected endpoint

```bash
curl -X GET http://localhost:8080/api/profile \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

**Response:**

```json
{
  "user_id": 1,
  "email": "user@example.com",
  "message": "This is a protected endpoint"
}
```

#### 5. Refresh access token

```bash
curl -X POST http://localhost:8080/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "YOUR_REFRESH_TOKEN"
  }'
```

**Response:**

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

#### 6. Forgot password

```bash
curl -X POST http://localhost:8080/auth/password/forgot \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com"
  }'
```

**Response:**

```json
{
  "message": "Password reset email sent successfully"
}
```

#### 7. Reset password

After receiving the password reset email, copy the token and use:

```bash
curl -X POST http://localhost:8080/auth/password/reset \
  -H "Content-Type: application/json" \
  -d '{
    "token": "RESET_TOKEN_FROM_EMAIL",
    "new_password": "newpassword123"
  }'
```

**Response:**

```json
{
  "message": "Password reset successfully"
}
```

#### 8. Logout

```bash
curl -X POST http://localhost:8080/auth/logout \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json"
```

**Response:**

```json
{
  "message": "Logged out successfully"
}
```

### Complete Testing Flow

1. **Register** → Check email → **Verify**
2. **Login** → Save tokens
3. **Access protected routes** with access token
4. **Refresh tokens** when access token expires
5. **Test password reset flow** if needed
6. **Logout** when done

### Error Responses

All endpoints return appropriate HTTP status codes:

- `400 Bad Request` - Invalid input data
- `401 Unauthorized` - Invalid credentials or expired token
- `403 Forbidden` - Account not verified or locked
- `404 Not Found` - User not found
- `409 Conflict` - Email already exists
- `429 Too Many Requests` - Rate limit exceeded
- `500 Internal Server Error` - Server error

Example error response:

```json
{
  "error": "Invalid credentials"
}
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.
