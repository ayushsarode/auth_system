package db

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/redis/go-redis/v9"
)


type RedisDB struct {
	Client *redis.Client
}


func NewRedisDB() (*RedisDB, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     os.Getenv("REDIS_URL"),
		Password: os.Getenv("REDIS_PASSWORD"),
		DB:       0,
	})

	
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, err
	}

	return &RedisDB{Client: client}, nil
}


func (db *RedisDB) Close() {
	if db.Client != nil {
		_ = db.Client.Close()
	}
}


func (db *RedisDB) StoreRefreshToken(userId uint, sessionId string, token string, expiry time.Duration) error {
	key := fmt.Sprintf("refresh_token:%d:%s", userId, sessionId)
	return db.Client.Set(context.Background(), key, token, expiry).Err()
}


func (db *RedisDB) ValidateRefreshToken(userId uint, sessionId string, token string) (bool, error) {
	key := fmt.Sprintf("refresh_token:%d:%s", userId, sessionId)
	storedToken, err := db.Client.Get(context.Background(), key).Result()
	if err != nil {
		if err == redis.Nil {
			return false, nil 
		}
		return false, err
	}

	return storedToken == token, nil
}


func (db *RedisDB) RevokeRefreshToken(userId uint, sessionId string) error {
	key := fmt.Sprintf("refresh_token:%d:%s", userId, sessionId)
	return db.Client.Del(context.Background(), key).Err()
}



func (db *RedisDB) RateLimit(key string, limit int, window time.Duration) (bool, error) {
	ctx := context.Background()

	
	count, err := db.Client.Get(ctx, key).Int()
	if err != nil && err != redis.Nil {
		return false, err
	}

	
	if count >= limit {
		return true, nil
	}

	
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
