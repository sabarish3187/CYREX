"""
CyberWing -- Single command startup
Usage: python run.py
Starts FastAPI backend on port 8000.
Open http://localhost:5173 after running: npm run dev in /frontend
"""
import os
import subprocess
import sys
import time

import requests

OLLAMA_URL = "http://localhost:11434"
MODEL = "qwen2.5"
EMBED_MODEL = "nomic-embed-text"   # 768-dim embeddings for RAG (see agent/vector_store.py)

def _has_model(models: list, name: str) -> bool:
    return any(m == name or m.startswith(f"{name}:") for m in models)

def check_ollama():
    print("[*] Checking Ollama...")
    try:
        r = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
        models = [m["name"] for m in r.json().get("models", [])]
        if not _has_model(models, MODEL):
            print(f"[LOCAL MODE] Ollama is running, but {MODEL} is not installed.")
            print("[LOCAL MODE] Starting Cyrex with deterministic evidence analysis and bundled knowledge.")
            print(f"[LOCAL MODE] To enable local generative answers later: ollama pull {MODEL}")
            return
        if not _has_model(models, EMBED_MODEL):
            print(f"[!] {EMBED_MODEL} not found — pulling now (one-time, ~270MB) for vector RAG...")
            try:
                subprocess.run(["ollama", "pull", EMBED_MODEL], check=True)
            except Exception:
                print(f"[LOCAL MODE] Could not pull {EMBED_MODEL}; RAG will use keyword (lite) mode.")
        print(f"[OK] Ollama running -- {MODEL} + {EMBED_MODEL} ready")
    except Exception:
        print("[LOCAL MODE] Ollama is unavailable. Starting with deterministic evidence analysis and bundled knowledge.")
        print(f"[LOCAL MODE] To enable local generative answers later: install Ollama and run: ollama pull {MODEL}")

def main():
    check_ollama()
    os.makedirs("uploads", exist_ok=True)
    os.makedirs("reports", exist_ok=True)
    print("[>>] Starting Cyrex backend on http://localhost:8000")
    print("[i]  Open frontend: cd frontend && npm run dev -> http://localhost:5173")
    subprocess.run([
        sys.executable, "-m", "uvicorn",
        "api.main:app",
        "--host", "0.0.0.0",
        "--port", "8000",
        "--reload"
    ])

if __name__ == "__main__":
    main()
