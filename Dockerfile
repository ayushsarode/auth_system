# ================================
# Build stage - Compile Go binary
# ================================
FROM golang:1.25-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates tzdata

# Set working directory
WORKDIR /app

# Copy go mod and sum files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy the source code
COPY . .

# Build the application with optimizations
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags='-w -s -extldflags "-static"' \
    -a -installsuffix cgo \
    -o /app/auth-system .

# ================================
# Production stage - Minimal image
# ================================
FROM scratch

# Copy CA certificates from builder
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Copy timezone data
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

# Copy the binary from the builder stage
COPY --from=builder /app/auth-system /auth-system

# Copy migrations directory if it exists
COPY --from=builder /app/migrations ./migrations

# Create non-root user (in scratch, we use numeric IDs)
USER 65534:65534

# Expose port
EXPOSE 8080

# Health check for container orchestration
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/auth-system", "--health-check"] || exit 1

# Set timezone
ENV TZ=UTC

# Run the application
ENTRYPOINT ["/auth-system"]
