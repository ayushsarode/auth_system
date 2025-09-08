package db

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisDB represents the Redis client
type RedisDB struct {
	Client *redis.Client
}

// NewRedisDB creates a new Redis database connection
func NewRedisDB() (*RedisDB, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     os.Getenv("REDIS_URL"),
		Password: os.Getenv("REDIS_PASSWORD"),
		DB:       0,
	})

	// Test the connection
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, err
	}

	return &RedisDB{Client: client}, nil
}

// Close closes the Redis connection
func (db *RedisDB) Close() {
	if db.Client != nil {
		_ = db.Client.Close()
	}
}

// StoreRefreshToken stores a refresh token in Redis with expiry time
func (db *RedisDB) StoreRefreshToken(userId uint, sessionId string, token string, expiry time.Duration) error {
	key := fmt.Sprintf("refresh_token:%d:%s", userId, sessionId)
	return db.Client.Set(context.Background(), key, token, expiry).Err()
}

// ValidateRefreshToken checks if a refresh token is valid
func (db *RedisDB) ValidateRefreshToken(userId uint, sessionId string, token string) (bool, error) {
	key := fmt.Sprintf("refresh_token:%d:%s", userId, sessionId)
	storedToken, err := db.Client.Get(context.Background(), key).Result()
	if err != nil {
		if err == redis.Nil {
			return false, nil // Token not found
		}
		return false, err
	}

	return storedToken == token, nil
}

// RevokeRefreshToken removes a refresh token from Redis
func (db *RedisDB) RevokeRefreshToken(userId uint, sessionId string) error {
	key := fmt.Sprintf("refresh_token:%d:%s", userId, sessionId)
	return db.Client.Del(context.Background(), key).Err()
}

// RateLimit checks and updates rate limiting for a specific IP or user
// Returns true if rate limit is exceeded
func (db *RedisDB) RateLimit(key string, limit int, window time.Duration) (bool, error) {
	ctx := context.Background()

	// Get the current count
	count, err := db.Client.Get(ctx, key).Int()
	if err != nil && err != redis.Nil {
		return false, err
	}

	// Check if rate limit is exceeded
	if count >= limit {
		return true, nil
	}

	// Increment the counter, start the timer if it doesn't exist
	if err == redis.Nil {
		err = db.Client.Set(ctx, key, 1, window).Err()
	} else {
		err = db.Client.Incr(ctx, key).Err()
	}

	if err != nil {
		return false, err
	}

	return false, nil
}
