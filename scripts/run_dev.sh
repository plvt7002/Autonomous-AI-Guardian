#!/usr/bin/env bash
# ==============================================================================
# AEGIS — Local Development Runner Script
# ==============================================================================

set -e

# Change to project root directory
cd "$(dirname "$0")/.."

# Activate virtualenv if present
if [ -d ".venv" ]; then
    source .venv/bin/activate
fi

# Ensure .env exists
if [ ! -f ".env" ]; then
    echo "Creating .env from .env.example..."
    cp .env.example .env
fi

MODE="${1:-all}"

case "$MODE" in
    api)
        echo "🛡️ Starting AEGIS FastAPI server on http://localhost:8000..."
        python -m uvicorn aegis.api.main:app --host 0.0.0.0 --port 8000 --reload
        ;;
    dashboard)
        echo "📊 Starting AEGIS SOC Dashboard on http://localhost:8501..."
        python -m streamlit run dashboard/app.py --server.port 8501 --server.address 0.0.0.0
        ;;
    all)
        echo "🚀 Starting AEGIS API and Dashboard in parallel..."
        python -m uvicorn aegis.api.main:app --host 0.0.0.0 --port 8000 &
        API_PID=$!
        python -m streamlit run dashboard/app.py --server.port 8501 --server.address 0.0.0.0 &
        DASH_PID=$!

        trap "kill $API_PID $DASH_PID 2>/dev/null" EXIT INT TERM
        wait
        ;;
    test)
        echo "🧪 Running Pytest suite..."
        pytest -v
        ;;
    *)
        echo "Usage: $0 [api|dashboard|all|test]"
        exit 1
        ;;
esac
