#!/bin/bash

# Build script for Dshell Go
# This script builds the Dshell Go binary for multiple platforms

set -e

# Configuration
BINARY_NAME="dshell"
VERSION=${VERSION:-"1.0.0"}
BUILD_DIR="build"
CMD_DIR="cmd/dshell"
LDFLAGS="-ldflags \"-X main.version=${VERSION} -s -w\""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if Go is installed
check_go() {
    if ! command -v go &> /dev/null; then
        log_error "Go is not installed or not in PATH"
        exit 1
    fi
    
    GO_VERSION=$(go version | awk '{print $3}')
    log_info "Using Go version: ${GO_VERSION}"
}

# Clean previous builds
clean() {
    log_info "Cleaning previous builds..."
    rm -rf ${BUILD_DIR}
    mkdir -p ${BUILD_DIR}
    log_success "Clean completed"
}

# Install dependencies
deps() {
    log_info "Installing dependencies..."
    go mod download
    go mod tidy
    log_success "Dependencies installed"
}

# Format code
format() {
    log_info "Formatting code..."
    go fmt ./...
    log_success "Code formatted"
}

# Vet code
vet() {
    log_info "Vetting code..."
    go vet ./...
    log_success "Code vetted"
}

# Run tests
test() {
    log_info "Running tests..."
    go test -v ./...
    log_success "Tests completed"
}

# Build for current platform
build_current() {
    log_info "Building for current platform..."
    CGO_ENABLED=1 go build ${LDFLAGS} -trimpath -o ${BUILD_DIR}/${BINARY_NAME} ${CMD_DIR}/main.go
    log_success "Build completed: ${BUILD_DIR}/${BINARY_NAME}"
}

# Build for Linux
build_linux() {
    log_info "Building for Linux (amd64)..."
    CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build ${LDFLAGS} -trimpath -o ${BUILD_DIR}/${BINARY_NAME}_linux_amd64 ${CMD_DIR}/main.go
    log_success "Linux build completed"
}

# Build for Windows
build_windows() {
    log_info "Building for Windows (amd64)..."
    CGO_ENABLED=1 GOOS=windows GOARCH=amd64 go build ${LDFLAGS} -trimpath -o ${BUILD_DIR}/${BINARY_NAME}_windows_amd64.exe ${CMD_DIR}/main.go
    log_success "Windows build completed"
}

# Build for macOS
build_darwin() {
    log_info "Building for macOS (amd64)..."
    CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build ${LDFLAGS} -trimpath -o ${BUILD_DIR}/${BINARY_NAME}_darwin_amd64 ${CMD_DIR}/main.go
    log_success "macOS build completed"
}

# Build for all platforms
build_all() {
    log_info "Building for all platforms..."
    build_linux
    build_windows
    build_darwin
    log_success "All builds completed"
}

# Create release packages
package() {
    log_info "Creating release packages..."
    
    RELEASE_DIR="${BUILD_DIR}/releases"
    mkdir -p ${RELEASE_DIR}
    
    # Linux package
    if [ -f "${BUILD_DIR}/${BINARY_NAME}_linux_amd64" ]; then
        tar -czf ${RELEASE_DIR}/${BINARY_NAME}_${VERSION}_linux_amd64.tar.gz -C ${BUILD_DIR} ${BINARY_NAME}_linux_amd64 -C .. README.md LICENSE
        log_success "Linux package created"
    fi
    
    # Windows package
    if [ -f "${BUILD_DIR}/${BINARY_NAME}_windows_amd64.exe" ]; then
        zip -j ${RELEASE_DIR}/${BINARY_NAME}_${VERSION}_windows_amd64.zip ${BUILD_DIR}/${BINARY_NAME}_windows_amd64.exe README.md LICENSE
        log_success "Windows package created"
    fi
    
    # macOS package
    if [ -f "${BUILD_DIR}/${BINARY_NAME}_darwin_amd64" ]; then
        tar -czf ${RELEASE_DIR}/${BINARY_NAME}_${VERSION}_darwin_amd64.tar.gz -C ${BUILD_DIR} ${BINARY_NAME}_darwin_amd64 -C .. README.md LICENSE
        log_success "macOS package created"
    fi
    
    log_success "Release packages created in ${RELEASE_DIR}/"
}

# Install binary
install() {
    if [ ! -f "${BUILD_DIR}/${BINARY_NAME}" ]; then
        log_error "Binary not found. Run build first."
        exit 1
    fi
    
    INSTALL_DIR=${INSTALL_DIR:-"/usr/local/bin"}
    log_info "Installing to ${INSTALL_DIR}..."
    
    sudo cp ${BUILD_DIR}/${BINARY_NAME} ${INSTALL_DIR}/
    sudo chmod +x ${INSTALL_DIR}/${BINARY_NAME}
    
    log_success "Installed to ${INSTALL_DIR}/${BINARY_NAME}"
}

# Show help
show_help() {
    echo "Dshell Go Build Script"
    echo ""
    echo "Usage: $0 [command]"
    echo ""
    echo "Commands:"
    echo "  check      - Check Go installation"
    echo "  clean      - Clean build directory"
    echo "  deps       - Install dependencies"
    echo "  format     - Format code"
    echo "  vet        - Vet code"
    echo "  test       - Run tests"
    echo "  build      - Build for current platform"
    echo "  linux      - Build for Linux"
    echo "  windows    - Build for Windows"
    echo "  darwin     - Build for macOS"
    echo "  all        - Build for all platforms"
    echo "  package    - Create release packages"
    echo "  install    - Install binary"
    echo "  full       - Run full build pipeline"
    echo "  help       - Show this help"
    echo ""
    echo "Environment variables:"
    echo "  VERSION      - Version string (default: 1.0.0)"
    echo "  INSTALL_DIR  - Installation directory (default: /usr/local/bin)"
}

# Full build pipeline
full_build() {
    log_info "Starting full build pipeline..."
    check_go
    clean
    deps
    format
    vet
    test
    build_all
    package
    log_success "Full build pipeline completed!"
}

# Main script logic
case "${1:-help}" in
    check)
        check_go
        ;;
    clean)
        clean
        ;;
    deps)
        deps
        ;;
    format)
        format
        ;;
    vet)
        vet
        ;;
    test)
        test
        ;;
    build)
        check_go
        clean
        deps
        build_current
        ;;
    linux)
        check_go
        clean
        deps
        build_linux
        ;;
    windows)
        check_go
        clean
        deps
        build_windows
        ;;
    darwin)
        check_go
        clean
        deps
        build_darwin
        ;;
    all)
        check_go
        clean
        deps
        build_all
        ;;
    package)
        package
        ;;
    install)
        install
        ;;
    full)
        full_build
        ;;
    help|*)
        show_help
        ;;
esac