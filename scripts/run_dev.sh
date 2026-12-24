#!/usr/bin/env bash
# ==============================================================================
# TRACE — Local Development Runner Script
# ==============================================================================

set -e

# Change to project root directory
cd "$(dirname "$0")/.."

# Resolve Python interpreter (.venv/bin/python with fallback to python3)
if [ -x ".venv/bin/python" ]; then
    PYTHON_BIN=".venv/bin/python"
elif [ -d ".venv" ] && [ -f ".venv/bin/activate" ]; then
    source .venv/bin/activate
    PYTHON_BIN="python3"
else
    PYTHON_BIN="python3"
fi

# Ensure .env exists
if [ ! -f ".env" ]; then
    echo "Creating .env from .env.example..."
    cp .env.example .env
fi

MODE="${1:-api}"

case "$MODE" in
    api)
        echo "🛡️ Starting TRACE FastAPI backend server on http://localhost:8000..."
        "$PYTHON_BIN" -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
        ;;
    test)
        echo "🧪 Running Pytest suite..."
        "$PYTHON_BIN" -m pytest -v
        ;;
    *)
        echo "Usage: $0 [api|test]"
        exit 1
        ;;
esac
