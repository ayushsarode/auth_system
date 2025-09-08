package db

import (
	"database/sql"
	"fmt"
	"os"

	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
)

var db *sql.DB

func InitDB() (*sql.DB, error) {

	if os.Getenv("DB_HOST") == "" {
		_ = godotenv.Load()
	}

	dbUser := os.Getenv("DB_USER")
	dbPassword := os.Getenv("DB_PASSWORD")
	dbName := os.Getenv("DB_NAME")
	dbHost := os.Getenv("DB_HOST")
	dbPort := os.Getenv("DB_PORT")
	dbSSLMode := os.Getenv("DB_SSLMODE")

	var connStr string
	if dbPort == "" || dbHost[0] == '/' {
		// Unix socket connection (Cloud SQL)
		connStr = fmt.Sprintf(
			"user=%s password=%s dbname=%s host=%s sslmode=%s",
			dbUser, dbPassword, dbName, dbHost, dbSSLMode,
		)
	} else {
		// TCP connection (local development)
		connStr = fmt.Sprintf(
			"user=%s password=%s dbname=%s host=%s port=%s sslmode=%s",
			dbUser, dbPassword, dbName, dbHost, dbPort, dbSSLMode,
		)
	}

	database, err := sql.Open("postgres", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to database: %v", err)
	}

	if err := database.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %v", err)
	}

	db = database

	if err := createTables(database); err != nil {
		return nil, err
	}

	return database, nil
}

func createTables(db *sql.DB) error {
	query := `
		CREATE TABLE IF NOT EXISTS users (
			id SERIAL PRIMARY KEY,
			email VARCHAR(255) UNIQUE NOT NULL,
			normalized_email VARCHAR(255) UNIQUE NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			first_name VARCHAR(100) NOT NULL,
			last_name VARCHAR(100) NOT NULL,
			verified BOOLEAN NOT NULL DEFAULT FALSE,
			failed_login_count INT NOT NULL DEFAULT 0,
			locked_until TIMESTAMP,
			verification_token VARCHAR(255),
			reset_token VARCHAR(255),
			reset_token_expiry TIMESTAMP,
			created_at TIMESTAMP NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
		CREATE INDEX IF NOT EXISTS idx_users_normalized_email ON users(normalized_email);
		`

	_, err := db.Exec(query)
	if err != nil {
		return fmt.Errorf("failed to create tables: %v", err)
	}
	return nil
}
