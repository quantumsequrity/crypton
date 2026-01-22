#!/bin/bash
# CryptoPlayground Build Script

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

echo -e "${GREEN}CryptoPlayground Build Script${NC}"
echo "================================"

# Check for required tools
check_requirements() {
    echo -e "\n${YELLOW}Checking requirements...${NC}"

    if ! command -v rustc &> /dev/null; then
        echo -e "${RED}Error: Rust is not installed${NC}"
        echo "Install from https://rustup.rs"
        exit 1
    fi

    if ! command -v cargo &> /dev/null; then
        echo -e "${RED}Error: Cargo is not installed${NC}"
        exit 1
    fi

    if ! rustup target list --installed | grep -q wasm32-unknown-unknown; then
        echo -e "${YELLOW}Installing wasm32-unknown-unknown target...${NC}"
        rustup target add wasm32-unknown-unknown
    fi

    if ! command -v wasm-bindgen &> /dev/null; then
        echo -e "${YELLOW}Installing wasm-bindgen-cli...${NC}"
        cargo install wasm-bindgen-cli
    fi

    echo -e "${GREEN}All requirements satisfied${NC}"
}

# Build the WASM module
build_wasm() {
    local mode="${1:-release}"

    echo -e "\n${YELLOW}Building WASM module ($mode)...${NC}"

    cd "$PROJECT_DIR"

    if [ "$mode" = "release" ]; then
        cargo build --release -p crypto-wasm --target wasm32-unknown-unknown
        wasm-bindgen --target web --out-dir web/wasm \
            target/wasm32-unknown-unknown/release/crypto_wasm.wasm

        # Optimize if wasm-opt is available
        if command -v wasm-opt &> /dev/null; then
            echo -e "${YELLOW}Optimizing WASM...${NC}"
            wasm-opt -Os -o web/wasm/crypto_wasm_bg.wasm web/wasm/crypto_wasm_bg.wasm
        fi
    else
        cargo build -p crypto-wasm --target wasm32-unknown-unknown
        wasm-bindgen --target web --out-dir web/wasm \
            target/wasm32-unknown-unknown/debug/crypto_wasm.wasm
    fi

    echo -e "${GREEN}WASM build complete${NC}"
}

# Run tests
run_tests() {
    echo -e "\n${YELLOW}Running tests...${NC}"
    cd "$PROJECT_DIR"
    cargo test --workspace
    echo -e "${GREEN}All tests passed${NC}"
}

# Start development server
start_server() {
    local port="${1:-8080}"
    echo -e "\n${GREEN}Starting development server on http://localhost:$port${NC}"
    cd "$PROJECT_DIR/web"
    python3 -m http.server "$port"
}

# Clean build artifacts
clean() {
    echo -e "\n${YELLOW}Cleaning build artifacts...${NC}"
    cd "$PROJECT_DIR"
    cargo clean
    rm -rf web/wasm/*.wasm web/wasm/*.js
    echo -e "${GREEN}Clean complete${NC}"
}

# Main
main() {
    case "${1:-build}" in
        build)
            check_requirements
            build_wasm release
            ;;
        build-debug)
            check_requirements
            build_wasm debug
            ;;
        test)
            run_tests
            ;;
        serve)
            check_requirements
            build_wasm release
            start_server "${2:-8080}"
            ;;
        serve-debug)
            check_requirements
            build_wasm debug
            start_server "${2:-8080}"
            ;;
        clean)
            clean
            ;;
        check)
            check_requirements
            ;;
        *)
            echo "Usage: $0 {build|build-debug|test|serve|serve-debug|clean|check}"
            echo ""
            echo "Commands:"
            echo "  build        Build WASM in release mode (default)"
            echo "  build-debug  Build WASM in debug mode"
            echo "  test         Run all tests"
            echo "  serve [port] Build and start server (default port: 8080)"
            echo "  serve-debug  Build debug and start server"
            echo "  clean        Remove build artifacts"
            echo "  check        Check requirements"
            exit 1
            ;;
    esac
}

main "$@"
