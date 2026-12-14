#!/bin/bash

# Cleanup function to kill all background processes
cleanup() {
    echo "Stopping all servers..."
    [ -n "${BACKEND_PID:-}" ] && kill "$BACKEND_PID" 2>/dev/null
    [ -n "${FRONTEND_PID:-}" ] && kill "$FRONTEND_PID" 2>/dev/null
    [ -n "$BRIDGE_PID" ] && kill $BRIDGE_PID 2>/dev/null
    exit 0
}

# Monitor backend; if it exits unexpectedly, report but don't kill others
monitor_backend() {
    wait "$BACKEND_PID" 2>/dev/null
    echo "[CyberWing] ⚠️  Backend process exited. Frontend still running."
}

# Set up the trap to catch Ctrl+C (SIGINT) and call cleanup
trap cleanup SIGINT SIGTERM

# Get the directory of the script
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
BACKEND_DIR="$ROOT_DIR/cyberwing"
FRONTEND_DIR="$BACKEND_DIR/frontend"
BRIDGE_DIR="$ROOT_DIR/whatsapp-bridge"
BACKEND_PYTHON="$ROOT_DIR/venv/bin/python3"

echo "============================================================"
echo "  🛡️  CYBERWING — CHENNAI CYBER WING AI AGENT"
echo "============================================================"
echo ""

# 1. Check if Ollama is running
echo "[CyberWing] Checking Ollama status..."
if ! curl -s -f http://localhost:11434/api/tags > /dev/null 2>&1; then
    echo "[CyberWing] ⚠️ Ollama not reachable. Continuing with deterministic-only mode (no AI draft)."
else
    echo "[CyberWing] ✅ Ollama is active."
fi

# 2. Start Backend Server
echo "[CyberWing] Starting Backend Server..."
if [ ! -x "$BACKEND_PYTHON" ]; then
    echo "[CyberWing] ❌ Python environment not found: $BACKEND_PYTHON"
    echo "[CyberWing] Create it with: python3 -m venv venv && venv/bin/python3 -m pip install -r cyberwing/requirements.txt"
    exit 1
fi
cd "$BACKEND_DIR" || exit
"$BACKEND_PYTHON" run.py &
BACKEND_PID=$!

echo "[CyberWing] Waiting for the local API..."
BACKEND_READY=""
for _ in $(seq 1 30); do
    if curl -s -f http://localhost:8000/api/health > /dev/null 2>&1; then
        BACKEND_READY="1"
        break
    fi
    sleep 1
done

if [ -z "$BACKEND_READY" ]; then
    echo "[CyberWing] ❌ Backend did not become ready on http://localhost:8000"
    echo "[CyberWing] Review the backend output above for the actual Python error."
    kill "$BACKEND_PID" 2>/dev/null
    exit 1
fi
echo "[CyberWing] ✅ Local API is ready."

# 3. Start Frontend Server
echo "[CyberWing] Starting Frontend Server (Vite)..."
cd "$FRONTEND_DIR" || exit
npm run dev &
FRONTEND_PID=$!

# 4. WhatsApp is an opt-in integration. It is never required for Cyrex.
if [ "${CYREX_ENABLE_WHATSAPP:-0}" = "1" ] && [ -f "$BRIDGE_DIR/index.js" ]; then
    echo "[CyberWing] Starting optional WhatsApp Bridge..."
    cd "$BRIDGE_DIR" || true
    node index.js > /dev/null 2>&1 &
    BRIDGE_PID=$!
    echo "[CyberWing] WhatsApp Bridge started. It may reconnect independently."
else
    echo "[CyberWing] Local-first mode: WhatsApp Bridge disabled (set CYREX_ENABLE_WHATSAPP=1 to opt in)."
    BRIDGE_PID=""
fi

open http://localhost:5173

echo ""
echo "============================================================"
echo "  ✅ SUCCESS: Backend and Frontend are ready."
echo "  Browser will open to http://localhost:5173 shortly."
echo "  Press Ctrl+C in this terminal to stop all servers."
echo "============================================================"
echo ""

# Wait only on backend and frontend — bridge exit must not stop everything
wait $BACKEND_PID $FRONTEND_PID 2>/dev/null
