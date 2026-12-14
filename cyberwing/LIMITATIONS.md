# Cyrex — Offline Guarantee & Limitations

## Runs with zero internet

Cyrex is designed to run on an air-gapped laptop. After a one-time install, it makes
**no network calls except to `localhost:11434` (Ollama)**. Verified by audit:

- **No phone-home Python libraries** — no `torch`, `transformers`, `sentence-transformers`,
  `fastembed`, `huggingface_hub`, `openai`, `anthropic`, or `google.generativeai` imported
  anywhere in the runtime (`agent/`, `api/`, `tools/`, `llm/`, `trust/`, `retrieval/`).
- **No external URLs** in any runtime code path (only `localhost`).
- **Frontend fully bundled** — Inter fonts are vendored via `@fontsource` (no Google Fonts
  CDN); Vite inlines every asset. No CDN, no external script.
- **Local everything** — LLM (Ollama `qwen2.5`), embeddings (`nomic-embed-text`), vector DB
  (Qdrant embedded), GeoIP (bundled CIDR ranges), threat intel (local SQLite), grounding
  entailment judge (local Ollama, **not** a HuggingFace download).
- **Enforced in CI** — `scripts/verify_offline.sh` runs the whole suite with all non-localhost
  egress blocked in-process (`tests/conftest.py`); it must exit 0 on every commit.

### One-time setup needs internet (then never again)

- `pip install -r requirements.txt` (pinned lockfile).
- `ollama pull qwen2.5 && ollama pull nomic-embed-text`.
- `npm install` (frontend build deps).

After that, unplug the network and everything works: upload evidence, investigate, ground,
review, and generate reports.

## What Cyrex does NOT claim

- **Grounding verifies support, not truth.** The verifier confirms a claim is *supported by
  the evidence*, not that the investigative *conclusion* is correct — that remains the
  officer's judgment. The human-review gate (D14) exists for exactly this.
- **GeoIP / threat ranges are snapshots.** Bundled CIDR and watchlist data age without
  updates; there is no live feed (by design — offline).
- **Confidence bands describe provenance, not calibrated probability.** They are not validated
  against a labelled set yet (WP12).
- **Not certified forensic software.** This is a research / portfolio build.
