# Makefile for Dshell Go

# Variables
BINARY_NAME=dshell
BINARY_UNIX=$(BINARY_NAME)_unix
BINARY_WINDOWS=$(BINARY_NAME).exe
VERSION=1.0.0
BUILD_DIR=build
CMD_DIR=cmd/dshell
PKG_DIR=pkg
MAIN_FILE=$(CMD_DIR)/main.go

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod
GOFMT=$(GOCMD) fmt
GOVET=$(GOCMD) vet

# Build flags
LDFLAGS=-ldflags "-X main.version=$(VERSION) -s -w"
BUILD_FLAGS=-trimpath $(LDFLAGS)

# Default target
.PHONY: all
all: clean deps fmt vet test build

# Build the binary
.PHONY: build
build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) $(BUILD_FLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) $(MAIN_FILE)

# Build for multiple platforms
.PHONY: build-all
build-all: build-linux build-windows build-darwin

.PHONY: build-linux
build-linux:
	@echo "Building for Linux..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 $(GOBUILD) $(BUILD_FLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)_linux_amd64 $(MAIN_FILE)

.PHONY: build-windows
build-windows:
	@echo "Building for Windows..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=1 GOOS=windows GOARCH=amd64 $(GOBUILD) $(BUILD_FLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)_windows_amd64.exe $(MAIN_FILE)

.PHONY: build-darwin
build-darwin:
	@echo "Building for macOS..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 $(GOBUILD) $(BUILD_FLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)_darwin_amd64 $(MAIN_FILE)

# Build with debug information
.PHONY: build-debug
build-debug:
	@echo "Building debug version..."
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) -gcflags="all=-N -l" -o $(BUILD_DIR)/$(BINARY_NAME)_debug $(MAIN_FILE)

# Install dependencies
.PHONY: deps
deps:
	@echo "Installing dependencies..."
	$(GOMOD) download
	$(GOMOD) tidy

# Run tests
.PHONY: test
test:
	@echo "Running tests..."
	$(GOTEST) -v ./...

# Run tests with coverage
.PHONY: test-coverage
test-coverage:
	@echo "Running tests with coverage..."
	$(GOTEST) -v -coverprofile=coverage.out ./...
	$(GOCMD) tool cover -html=coverage.out -o coverage.html

# Run tests with race detection
.PHONY: test-race
test-race:
	@echo "Running tests with race detection..."
	$(GOTEST) -v -race ./...

# Run benchmarks
.PHONY: bench
bench:
	@echo "Running benchmarks..."
	$(GOTEST) -bench=. -benchmem ./...

# Format code
.PHONY: fmt
fmt:
	@echo "Formatting code..."
	$(GOFMT) ./...

# Vet code
.PHONY: vet
vet:
	@echo "Vetting code..."
	$(GOVET) ./...

# Lint code (requires golangci-lint)
.PHONY: lint
lint:
	@echo "Linting code..."
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo "golangci-lint not installed. Install with: go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest"; \
	fi

# Clean build artifacts
.PHONY: clean
clean:
	@echo "Cleaning..."
	$(GOCLEAN)
	rm -rf $(BUILD_DIR)
	rm -f coverage.out coverage.html

# Install the binary
.PHONY: install
install: build
	@echo "Installing $(BINARY_NAME)..."
	cp $(BUILD_DIR)/$(BINARY_NAME) $(GOPATH)/bin/

# Uninstall the binary
.PHONY: uninstall
uninstall:
	@echo "Uninstalling $(BINARY_NAME)..."
	rm -f $(GOPATH)/bin/$(BINARY_NAME)

# Run the application
.PHONY: run
run: build
	@echo "Running $(BINARY_NAME)..."
	./$(BUILD_DIR)/$(BINARY_NAME) --help

# Run with sample data
.PHONY: run-sample
run-sample: build
	@echo "Running $(BINARY_NAME) with sample data..."
	@if [ -f "test/sample.pcap" ]; then \
		./$(BUILD_DIR)/$(BINARY_NAME) -f test/sample.pcap -v; \
	else \
		echo "No sample PCAP file found at test/sample.pcap"; \
	fi

# Development server (for live reload during development)
.PHONY: dev
dev:
	@echo "Starting development mode..."
	@if command -v air >/dev/null 2>&1; then \
		air; \
	else \
		echo "air not installed. Install with: go install github.com/cosmtrek/air@latest"; \
		echo "Running without live reload..."; \
		$(GOCMD) run $(MAIN_FILE) --help; \
	fi

# Generate documentation
.PHONY: docs
docs:
	@echo "Generating documentation..."
	@if command -v godoc >/dev/null 2>&1; then \
		echo "Starting godoc server at http://localhost:6060"; \
		godoc -http=:6060; \
	else \
		echo "godoc not installed. Install with: go install golang.org/x/tools/cmd/godoc@latest"; \
	fi

# Security scan
.PHONY: security
security:
	@echo "Running security scan..."
	@if command -v gosec >/dev/null 2>&1; then \
		gosec ./...; \
	else \
		echo "gosec not installed. Install with: go install github.com/securecodewarrior/gosec/v2/cmd/gosec@latest"; \
	fi

# Check for vulnerabilities
.PHONY: vuln-check
vuln-check:
	@echo "Checking for vulnerabilities..."
	@if command -v govulncheck >/dev/null 2>&1; then \
		govulncheck ./...; \
	else \
		echo "govulncheck not installed. Install with: go install golang.org/x/vuln/cmd/govulncheck@latest"; \
	fi

# Create release package
.PHONY: package
package: build-all
	@echo "Creating release packages..."
	@mkdir -p $(BUILD_DIR)/releases
	
	# Linux package
	@tar -czf $(BUILD_DIR)/releases/$(BINARY_NAME)_$(VERSION)_linux_amd64.tar.gz -C $(BUILD_DIR) $(BINARY_NAME)_linux_amd64 -C .. README.md LICENSE
	
	# Windows package
	@zip -j $(BUILD_DIR)/releases/$(BINARY_NAME)_$(VERSION)_windows_amd64.zip $(BUILD_DIR)/$(BINARY_NAME)_windows_amd64.exe README.md LICENSE
	
	# macOS package
	@tar -czf $(BUILD_DIR)/releases/$(BINARY_NAME)_$(VERSION)_darwin_amd64.tar.gz -C $(BUILD_DIR) $(BINARY_NAME)_darwin_amd64 -C .. README.md LICENSE
	
	@echo "Release packages created in $(BUILD_DIR)/releases/"

# Docker build
.PHONY: docker-build
docker-build:
	@echo "Building Docker image..."
	docker build -t dshell-go:$(VERSION) .
	docker tag dshell-go:$(VERSION) dshell-go:latest

# Docker run
.PHONY: docker-run
docker-run:
	@echo "Running Docker container..."
	docker run --rm -it dshell-go:latest --help

# Performance profiling
.PHONY: profile-cpu
profile-cpu: build
	@echo "Running CPU profiling..."
	@if [ -f "test/sample.pcap" ]; then \
		./$(BUILD_DIR)/$(BINARY_NAME) -f test/sample.pcap -cpuprofile=cpu.prof; \
		$(GOCMD) tool pprof cpu.prof; \
	else \
		echo "No sample PCAP file found for profiling"; \
	fi

.PHONY: profile-mem
profile-mem: build
	@echo "Running memory profiling..."
	@if [ -f "test/sample.pcap" ]; then \
		./$(BUILD_DIR)/$(BINARY_NAME) -f test/sample.pcap -memprofile=mem.prof; \
		$(GOCMD) tool pprof mem.prof; \
	else \
		echo "No sample PCAP file found for profiling"; \
	fi

# Setup development environment
.PHONY: setup-dev
setup-dev:
	@echo "Setting up development environment..."
	$(GOGET) -u golang.org/x/tools/cmd/godoc
	$(GOGET) -u github.com/golangci/golangci-lint/cmd/golangci-lint
	$(GOGET) -u github.com/securecodewarrior/gosec/v2/cmd/gosec
	$(GOGET) -u golang.org/x/vuln/cmd/govulncheck
	$(GOGET) -u github.com/cosmtrek/air
	@echo "Development environment setup complete!"

# Show help
.PHONY: help
help:
	@echo "Available targets:"
	@echo "  build          - Build the binary"
	@echo "  build-all      - Build for all platforms"
	@echo "  build-debug    - Build with debug information"
	@echo "  clean          - Clean build artifacts"
	@echo "  deps           - Install dependencies"
	@echo "  test           - Run tests"
	@echo "  test-coverage  - Run tests with coverage"
	@echo "  test-race      - Run tests with race detection"
	@echo "  bench          - Run benchmarks"
	@echo "  fmt            - Format code"
	@echo "  vet            - Vet code"
	@echo "  lint           - Lint code"
	@echo "  install        - Install binary"
	@echo "  uninstall      - Uninstall binary"
	@echo "  run            - Run the application"
	@echo "  run-sample     - Run with sample data"
	@echo "  dev            - Start development mode"
	@echo "  docs           - Generate documentation"
	@echo "  security       - Run security scan"
	@echo "  vuln-check     - Check for vulnerabilities"
	@echo "  package        - Create release packages"
	@echo "  docker-build   - Build Docker image"
	@echo "  docker-run     - Run Docker container"
	@echo "  profile-cpu    - Run CPU profiling"
	@echo "  profile-mem    - Run memory profiling"
	@echo "  setup-dev      - Setup development environment"
	@echo "  help           - Show this help"

# Default help target
.DEFAULT_GOAL := help