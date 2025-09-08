package config

import (
	"database/sql"
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ayushsarode/auth_system/internal/db"
)

// Config holds application configuration
type Config struct {
	Server    ServerConfig
	Database  DatabaseConfig
	Redis     RedisConfig
	JWT       JWTConfig
	Email     EmailConfig
	RateLimit RateLimitConfig
}

// ServerConfig holds server-specific configuration
type ServerConfig struct {
	Port string
	Mode string // "release", "debug"
}

// DatabaseConfig holds database-specific configuration
type DatabaseConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	DBName   string
}

// RedisConfig holds Redis-specific configuration
type RedisConfig struct {
	URL      string
	Password string
}

// JWTConfig holds JWT-specific configuration
type JWTConfig struct {
	Secret             string
	AccessExpiryHours  float64 // in hours
	RefreshExpiryHours float64 // in hours
}

// EmailConfig holds email-specific configuration
type EmailConfig struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
}

// RateLimitConfig holds rate limiting configuration
type RateLimitConfig struct {
	LoginLimit      int
	LoginWindow     time.Duration
	RegisterLimit   int
	RegisterWindow  time.Duration
	APILimit        int
	APIWindow       time.Duration
	MaxFailedLogins int
	LockDuration    time.Duration
}

// LoadConfig loads configuration from environment variables
func LoadConfig() *Config {
	// Set defaults
	config := &Config{
		Server: ServerConfig{
			Port: "8080",
			Mode: "release",
		},
		Database: DatabaseConfig{
			Host:     "localhost",
			Port:     "5432",
			User:     "postgres",
			Password: "postgres",
			DBName:   "auth_system",
		},
		Redis: RedisConfig{
			URL:      "localhost:6379",
			Password: "",
		},
		JWT: JWTConfig{
			Secret:             "supersecretkey",
			AccessExpiryHours:  0.25, // 15 minutes
			RefreshExpiryHours: 168,  // 7 days
		},
		Email: EmailConfig{
			Host:     "smtp.example.com",
			Port:     "587",
			Username: "noreply@example.com",
			Password: "password",
			From:     "Auth System <noreply@example.com>",
		},
		RateLimit: RateLimitConfig{
			LoginLimit:      5,
			LoginWindow:     time.Minute * 5,
			RegisterLimit:   10,
			RegisterWindow:  time.Minute * 60,
			APILimit:        60,
			APIWindow:       time.Minute,
			MaxFailedLogins: 5,
			LockDuration:    time.Minute * 15,
		},
	}

	// Override with environment variables if provided
	if val := os.Getenv("PORT"); val != "" {
		config.Server.Port = val
	}

	if val := os.Getenv("GIN_MODE"); val != "" {
		config.Server.Mode = val
	}

	// Parse DATABASE_URL if provided (for Cloud Run)
	if databaseURL := os.Getenv("DATABASE_URL"); databaseURL != "" {
		if err := parseDatabaseURL(databaseURL, config); err != nil {
			log.Printf("Warning: Failed to parse DATABASE_URL: %v", err)
		}
	}

	// Individual database environment variables (override DATABASE_URL if provided)
	if val := os.Getenv("POSTGRES_HOST"); val != "" {
		config.Database.Host = val
	}

	if val := os.Getenv("POSTGRES_PORT"); val != "" {
		config.Database.Port = val
	}

	if val := os.Getenv("POSTGRES_USER"); val != "" {
		config.Database.User = val
	}

	if val := os.Getenv("POSTGRES_PASSWORD"); val != "" {
		config.Database.Password = val
	}

	if val := os.Getenv("POSTGRES_DB"); val != "" {
		config.Database.DBName = val
	}

	if val := os.Getenv("REDIS_URL"); val != "" {
		config.Redis.URL = val
	}

	if val := os.Getenv("REDIS_PASSWORD"); val != "" {
		config.Redis.Password = val
	}

	if val := os.Getenv("JWT_SECRET"); val != "" {
		config.JWT.Secret = val
	}

	if val := os.Getenv("JWT_ACCESS_EXPIRY_HOURS"); val != "" {
		if parsed, err := strconv.ParseFloat(val, 64); err == nil {
			config.JWT.AccessExpiryHours = parsed
		}
	}

	if val := os.Getenv("JWT_REFRESH_EXPIRY_HOURS"); val != "" {
		if parsed, err := strconv.ParseFloat(val, 64); err == nil {
			config.JWT.RefreshExpiryHours = parsed
		}
	}

	// Email settings
	if val := os.Getenv("SMTP_HOST"); val != "" {
		config.Email.Host = val
	}

	if val := os.Getenv("SMTP_PORT"); val != "" {
		config.Email.Port = val
	}

	if val := os.Getenv("SMTP_USERNAME"); val != "" {
		config.Email.Username = val
	}

	if val := os.Getenv("SMTP_PASSWORD"); val != "" {
		config.Email.Password = val
	}

	if val := os.Getenv("SMTP_FROM"); val != "" {
		config.Email.From = val
	}

	// Rate limiting settings
	if val := os.Getenv("RATE_LIMIT_LOGIN"); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil {
			config.RateLimit.LoginLimit = parsed
		}
	}

	return config
}

// InitializeDatabase initializes the database connection
func (c *Config) InitializeDatabase() (*sql.DB, error) {
	// Set environment variables for database connection
	os.Setenv("DB_HOST", c.Database.Host)
	// Only set DB_PORT for TCP connections, not Unix sockets
	if c.Database.Host[0] != '/' && c.Database.Port != "" {
		os.Setenv("DB_PORT", c.Database.Port)
	}
	os.Setenv("DB_USER", c.Database.User)
	os.Setenv("DB_PASSWORD", c.Database.Password)
	os.Setenv("DB_NAME", c.Database.DBName)
	os.Setenv("DB_SSLMODE", "disable")

	// Create database connection
	database, err := db.InitDB()
	if err != nil {
		log.Printf("Failed to connect to database: %v", err)
		return nil, err
	}

	return database, nil
}

// InitializeRedis initializes the Redis connection
func (c *Config) InitializeRedis() (*db.RedisDB, error) {
	// Set environment variables for Redis connection
	os.Setenv("REDIS_URL", c.Redis.URL)
	os.Setenv("REDIS_PASSWORD", c.Redis.Password)

	// Create Redis connection
	redisDB, err := db.NewRedisDB()
	if err != nil {
		log.Printf("Failed to connect to Redis: %v", err)
		return nil, err
	}

	return redisDB, nil
}

// parseDatabaseURL parses a DATABASE_URL and updates the config
func parseDatabaseURL(databaseURL string, config *Config) error {
	// Handle Cloud SQL unix socket format: postgres://user:pass@/dbname?host=/cloudsql/connection-name
	if strings.Contains(databaseURL, "host=/cloudsql/") {
		// Extract user, password, and database name
		parts := strings.Split(databaseURL, "@")
		if len(parts) != 2 {
			return fmt.Errorf("invalid DATABASE_URL format")
		}

		// Parse user:password part
		userPass := strings.TrimPrefix(parts[0], "postgres://")
		if userPassParts := strings.Split(userPass, ":"); len(userPassParts) == 2 {
			config.Database.User = userPassParts[0]
			config.Database.Password = userPassParts[1]
		}

		// Parse database and host part
		dbHost := parts[1]
		if strings.Contains(dbHost, "?") {
			dbParts := strings.Split(dbHost, "?")
			config.Database.DBName = strings.TrimPrefix(dbParts[0], "/")

			// Parse host parameter
			if strings.Contains(dbParts[1], "host=") {
				hostPart := strings.Split(dbParts[1], "host=")[1]
				config.Database.Host = hostPart
				config.Database.Port = "5432" // Default for Cloud SQL
			}
		}
	} else {
		// Standard DATABASE_URL format
		u, err := url.Parse(databaseURL)
		if err != nil {
			return err
		}

		config.Database.Host = u.Hostname()
		config.Database.Port = u.Port()
		if config.Database.Port == "" {
			config.Database.Port = "5432"
		}

		config.Database.User = u.User.Username()
		if password, ok := u.User.Password(); ok {
			config.Database.Password = password
		}

		config.Database.DBName = strings.TrimPrefix(u.Path, "/")
	}

	return nil
}
