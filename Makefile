# CryptoPlayground Makefile

.PHONY: all build build-release wasm wasm-release serve clean test check fmt lint install-deps

# Default target
all: build

# Install required dependencies
install-deps:
	@echo "Installing dependencies..."
	rustup target add wasm32-unknown-unknown
	cargo install wasm-bindgen-cli --version 0.2.92
	@echo "Dependencies installed"

# Build in debug mode
build:
	cargo build --workspace

# Build in release mode
build-release:
	cargo build --release --workspace

# Build WASM in debug mode
wasm:
	@echo "Building WASM (debug)..."
	cargo build -p crypto-wasm --target wasm32-unknown-unknown
	wasm-bindgen --target web --out-dir web/wasm target/wasm32-unknown-unknown/debug/crypto_wasm.wasm
	@echo "WASM built successfully"

# Build WASM in release mode (optimized)
wasm-release:
	@echo "Building WASM (release)..."
	cargo build --release -p crypto-wasm --target wasm32-unknown-unknown
	wasm-bindgen --target web --out-dir web/wasm target/wasm32-unknown-unknown/release/crypto_wasm.wasm
	@echo "Optimizing WASM..."
	@if command -v wasm-opt > /dev/null; then \
		wasm-opt -Os -o web/wasm/crypto_wasm_bg.wasm web/wasm/crypto_wasm_bg.wasm; \
		echo "WASM optimized"; \
	else \
		echo "wasm-opt not found, skipping optimization"; \
	fi
	@echo "WASM release build complete"

# Run tests
test:
	cargo test --workspace

# Run tests with output
test-verbose:
	cargo test --workspace -- --nocapture

# Check code without building
check:
	cargo check --workspace
	cargo check -p crypto-wasm --target wasm32-unknown-unknown

# Format code
fmt:
	cargo fmt --all

# Format check
fmt-check:
	cargo fmt --all -- --check

# Lint with clippy
lint:
	cargo clippy --workspace -- -D warnings
	cargo clippy -p crypto-wasm --target wasm32-unknown-unknown -- -D warnings

# Start development server
serve: wasm
	@echo "Starting development server at http://localhost:8080"
	python3 -m http.server 8080 -d web

# Start production server
serve-release: wasm-release
	@echo "Starting server at http://localhost:8080"
	python3 -m http.server 8080 -d web

# Clean build artifacts
clean:
	cargo clean
	rm -rf web/wasm/*.wasm web/wasm/*.js

# Full rebuild
rebuild: clean wasm-release

# Generate documentation
docs:
	cargo doc --workspace --no-deps --open

# Package for distribution
dist: wasm-release
	@echo "Creating distribution package..."
	mkdir -p dist
	cp -r web/* dist/
	@echo "Distribution package created in dist/"

# Watch for changes and rebuild
watch:
	@echo "Watching for changes..."
	@while true; do \
		inotifywait -r -e modify,create,delete crates/ 2>/dev/null && \
		make wasm || true; \
	done

# Help
help:
	@echo "CryptoPlayground Build System"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  all           - Build the project (default)"
	@echo "  build         - Build Rust code in debug mode"
	@echo "  build-release - Build Rust code in release mode"
	@echo "  wasm          - Build WASM module (debug)"
	@echo "  wasm-release  - Build WASM module (release, optimized)"
	@echo "  serve         - Build and start development server"
	@echo "  serve-release - Build release and start server"
	@echo "  test          - Run all tests"
	@echo "  check         - Check code without building"
	@echo "  fmt           - Format all code"
	@echo "  lint          - Run clippy linter"
	@echo "  clean         - Remove build artifacts"
	@echo "  docs          - Generate and open documentation"
	@echo "  dist          - Create distribution package"
	@echo "  install-deps  - Install required dependencies"
	@echo "  help          - Show this help message"
