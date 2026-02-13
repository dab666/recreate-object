# Multi-stage build for Dshell Go
FROM golang:1.21-alpine AS builder

# Install build dependencies
RUN apk add --no-cache \
    git \
    gcc \
    musl-dev \
    libpcap-dev

# Set working directory
WORKDIR /app

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the application
RUN CGO_ENABLED=1 GOOS=linux go build \
    -ldflags "-s -w" \
    -trimpath \
    -o dshell \
    cmd/dshell/main.go

# Final stage
FROM alpine:latest

# Install runtime dependencies
RUN apk add --no-cache \
    libpcap \
    ca-certificates \
    tzdata

# Create non-root user
RUN addgroup -g 1001 dshell && \
    adduser -D -s /bin/sh -u 1001 -G dshell dshell

# Set working directory
WORKDIR /app

# Copy binary from builder stage
COPY --from=builder /app/dshell /usr/local/bin/dshell

# Copy documentation
COPY --from=builder /app/README.md /app/LICENSE /app/

# Create directories for data and output
RUN mkdir -p /app/data /app/output && \
    chown -R dshell:dshell /app

# Switch to non-root user
USER dshell

# Set environment variables
ENV DSHELL_CONFIG_PATH=/app/config
ENV DSHELL_DATA_PATH=/app/data
ENV DSHELL_OUTPUT_PATH=/app/output

# Expose any ports if needed (for future web interface)
# EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD dshell --version || exit 1

# Default command
ENTRYPOINT ["dshell"]
CMD ["--help"]