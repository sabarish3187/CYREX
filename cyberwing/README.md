<div align="center">
  <img src="frontend/src/assets/logo.png" alt="Cyrex" width="120" />
  <h1>Cyrex</h1>
  <p><strong>AI-Powered Offline Cybersecurity Forensic Investigation Platform</strong></p>
  <p>Built for Tamil Nadu Cyber Wing &nbsp;·&nbsp; 100% Offline &nbsp;·&nbsp; qwen2.5 via Ollama &nbsp;·&nbsp; FastAPI + React</p>

  <img src="https://img.shields.io/badge/status-active-brightgreen?style=flat-square" />
  <img src="https://img.shields.io/badge/model-qwen2.5-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/offline-100%25-black?style=flat-square" />
  <img src="https://img.shields.io/badge/platform-macOS%20%2F%20Linux-lightgrey?style=flat-square" />
</div>

---

## Overview

Cyrex is a fully offline AI forensic investigation platform built for law enforcement, cybercrime investigators, and security analysts. It ingests evidence files — logs, PCAPs, CSVs, PDFs, emails, images — runs a deterministic multi-stage analysis pipeline, and produces court-ready reports with zero cloud dependency. Every finding stays on your machine.

The platform is built around a single design principle: **speed without sacrifice**. The full investigation pipeline — parsing, IOC extraction, risk scoring, law matching, geolocation, malware scanning — completes in under 10 seconds. The LLM makes exactly one call to synthesize findings into a narrative.

### V2 document chat and offline fallback

Ask mode now extracts the complete uploaded document (including DOCX resumes), splits it into overlapping chunks, and retrieves the relevant chunks from a per-session local index before answering. This prevents a project or skill near the end of a resume from being missed. When a local chat model is unavailable, Cyrex returns a deterministic answer from the retrieved evidence instead of an integration error.

For semantic Qdrant retrieval, install the local embedding model once:

```bash
ollama pull nomic-embed-text
```

If it is not installed, Cyrex automatically uses its persistent local keyword chunk index. WhatsApp is optional and disabled by default; it never affects local analysis.

---

## Features

### Smart Agent (LangGraph v3)

Every investigation runs through a multi-node LangGraph state machine:

```
START → deterministic pipeline → plan → agent ⇄ tools → verify → END
```

- **Plan** — a fast LLM pass drafts a 2–5 step investigation plan, shown live in the UI
- **Agent loop** — qwen2.5 with native tool-calling picks from 17 forensic tools
  (raw evidence reader, semantic evidence search, GeoIP, threat-intel/watchlist lookup,
  knowledge base, email forensics, malware scan, timeline, risk, law matcher, reports…)
- **Verify** — a deterministic grounding pass checks every IP / hash / UPI ID / phone
  number in the answer against the actual evidence; unverified indicators are flagged
  in the response instead of being presented as fact
- **Session-aware tools** — tools resolve uploaded files and the active session through
  the run config, so the agent can re-read primary sources at any point

### Investigation Pipeline

| Stage | What it does |
|---|---|
| **File parsing** | Parallel async parsing of logs, PCAPs, CSVs, PDFs, JSONs, EMLs, images (OCR) |
| **IOC extraction** | IPs, domains, hashes, emails, CVEs, Bitcoin, MACs, registry keys, Windows paths + Indian-specific: phone numbers, UPI IDs, IFSC codes, Aadhaar, IMEI |
| **Confidence scoring** | Every IOC tagged `CONFIRMED` / `HIGH` / `MEDIUM` / `LOW` based on pattern specificity |
| **Malware scanning** | Shannon entropy, magic byte fingerprinting, 15 YARA-like threat patterns, Office macro detection (oletools), ClamAV integration |
| **Timeline builder** | Chronological attack timeline with MITRE ATT&CK phase mapping |
| **Risk scorer** | Deterministic 0–100 risk score with severity level (CRITICAL / HIGH / MEDIUM / LOW) |
| **GeoIP** | Fully offline CIDR-based attribution — Tor exit nodes, bulletproof hosters, nation-state ranges, Indian ISPs |
| **Law matcher** | Auto-maps findings to IT Act 2000, IPC, DPDP Act 2023, CERT-In directions |
| **RAG knowledge base** | 104 indexed documents — MITRE ATT&CK techniques, IR playbooks, India-specific fraud patterns, legal references |

### Evidence Formats Supported

`.log` `.txt` `.auth` `.evtx` `.xml` `.json` `.pdf` `.pcap` `.pcapng` `.csv` `.eml` `.msg` `.jpg` `.jpeg` `.png` `.webp` `.bmp` `.tiff` `.exe` `.dll` `.doc` `.docx` `.xls` `.xlsx` `.ps1` `.sh` `.js` `.vbs`

### OCR for Image Evidence

Screenshots, WhatsApp chat photos, scam payment screens, and handwritten notes are processed via `pytesseract` (English + Hindi) or `easyocr`. IOC hints (phone numbers, UPI IDs, amounts, URLs) are automatically extracted from OCR output.

### Chain of Custody

Every uploaded file gets a SHA-256 hash computed at intake. An immutable JSONL log records filename, hash, size, session ID, and timestamp. Accessible via `GET /api/custody/{session_id}`. Makes investigation data defensible in court.

### Cross-Session IOC Correlation

After every pipeline run, all extracted IOCs are recorded in a local SQLite database. If a phone number, IP, or UPI ID appeared in a previous case, the system flags it automatically — connecting repeat offenders across unrelated investigations.

### Officer Watchlist

Officers can manually flag known-bad IOCs (phone numbers, UPI IDs, IPs, hashes) with labels, case references, and notes via `POST /api/threat-intel/watchlist`. Every pipeline run checks extracted IOCs against the watchlist and surfaces hits in the dashboard.

### MITRE ATT&CK Heatmap

The Live Dashboard shows a real-time 14-tactic ATT&CK grid. Detected tactics glow red with a pulsing indicator. Per-file focus lets you switch between uploaded files and see which phases each file triggered individually.

### Report Generation

- Full forensic PDF and DOCX reports with risk gauge charts, IOC tables, timeline summaries, and legal references
- Reports are court-presentable with case ID, timestamp, and file manifest
- Download directly from the dashboard sidebar

### WhatsApp Bridge

A `whatsapp-web.js` bridge lets officers query the AI and submit evidence files directly from WhatsApp. Fully offline once connected. Auto-reconnects with exponential backoff (5s → 5 min cap) if the connection drops.

**Supported commands:** `/help` `/new` `/status` `/mode ask|investigate` `/session` `/ping` `/about`

---

## Tech Stack

| Layer | Technology |
|---|---|
| LLM | Ollama — `qwen2.5` (fully local, no API keys) |
| Backend | FastAPI + asyncio, SSE streaming |
| Agent | LangGraph v3 investigation graph — plan → tool loop (17 forensic tools) → grounding verify |
| Vector DB | Qdrant local — knowledge base + per-session evidence indexing |
| Frontend | React 18 + Vite, custom CSS (White Tiger dark theme) |
| Embeddings | Ollama `nomic-embed-text` (768-dim, fully local) |
| Reports | ReportLab PDF + python-docx + matplotlib charts |
| Network analysis | Scapy (PCAP) |
| OCR | pytesseract / easyocr (optional, graceful fallback) |
| Malware analysis | Entropy + magic bytes + YARA patterns + oletools + ClamAV |
| Threat intel | SQLite local — watchlist + cross-session IOC correlation |
| WhatsApp | whatsapp-web.js + Node.js bridge |

---

## Quick Start

### Prerequisites

- macOS or Linux
- Python 3.9+
- Node.js 18+
- [Ollama](https://ollama.com) installed

### 1. Pull the AI model

```bash
ollama pull qwen2.5
```

One-time ~4 GB download. No account or API key needed.

### 2. Install Python dependencies

```bash
cd cyberwing
pip install -r requirements.txt
```

### 3. Install frontend dependencies

```bash
cd cyberwing/frontend
npm install
cd ..
```

### 4. Run

```bash
# Terminal 1 — backend
python3 run.py

# Terminal 2 — frontend
cd frontend && npm run dev
```

Open `http://localhost:5173`

---

## Optional: Enhanced Capabilities

```bash
# OCR for image evidence (screenshots, scam photos)
brew install tesseract tesseract-lang
pip install pytesseract
# alternative:
pip install easyocr

# Antivirus scanning
brew install clamav && freshclam

# YARA rule engine
pip install yara-python

# Office macro analysis
pip install oletools
```

All optional — the pipeline runs without them and activates each capability automatically when detected.

---

## WhatsApp Bridge Setup

```bash
cd whatsapp-bridge
npm install
node index.js
```

Scan the QR code with your WhatsApp. The bridge connects to `http://localhost:8000`. Works fully offline; handles reconnects automatically.

---

## Project Structure

```
cyberwing/
├── run.py                          # Single-command startup
├── requirements.txt
├── agent/
│   ├── graph.py                    # LangGraph investigation graph: plan → agent ⇄ tools → verify
│   ├── graph_runner.py             # Streams graph events → UI step events (SSE)
│   ├── tool_registry.py            # 17 LangChain tools (session-aware via RunnableConfig)
│   ├── fast_pipeline.py            # Deterministic async investigation pipeline
│   ├── professional_agent.py       # Agent modes + SSE event emission
│   ├── knowledge_seeder.py         # RAG knowledge base (104 documents)
│   ├── document_ingestion.py       # Full-document extraction + per-session retrieval
│   ├── session_manager.py          # Persistent session storage
│   └── vector_store.py             # Qdrant RAG interface (vector + lite keyword fallback)
├── tools/
│   ├── ioc_extractor.py            # IOC extraction + Indian patterns + confidence scoring
│   ├── malware_scanner.py          # Entropy, magic bytes, YARA patterns, oletools, ClamAV
│   ├── image_ocr.py                # OCR for image evidence (pytesseract / easyocr)
│   ├── threat_intel.py             # SQLite watchlist + cross-session IOC correlation
│   ├── geo_ip.py                   # Offline CIDR geolocation (70+ ranges, Tor/APT flags)
│   ├── log_parser.py               # Log + Windows Event parsing
│   ├── pcap_analyzer.py            # PCAP network analysis
│   ├── timeline_builder.py         # Attack timeline + MITRE phase mapping
│   ├── risk_scorer.py              # Deterministic 0–100 risk scoring
│   ├── law_matcher.py              # IT Act / DPDP / CERT-In mapping
│   ├── report_generator.py         # PDF + DOCX report generation
│   └── image_metadata.py           # EXIF + AI-generation detection
├── api/
│   └── main.py                     # FastAPI routes, SSE, chain of custody
├── llm/
│   └── ollama_client.py            # Ollama interface
├── frontend/
│   └── src/
│       ├── App.jsx                 # State management + SSE handling
│       └── components/
│           ├── LiveDashboard.jsx   # Live metrics, heatmap, confidence badges
│           ├── AttackHeatmap.jsx   # MITRE ATT&CK 14-tactic grid
│           ├── AttackTimeline.jsx  # Chronological attack timeline
│           ├── Sidebar.jsx         # Sessions + per-file switcher
│           ├── ChatThread.jsx      # Message rendering
│           └── StartupScreen.jsx   # Backend readiness check
├── whatsapp-bridge/
│   └── index.js                    # WhatsApp bridge + commands + auto-reconnect
└── sessions_data/                  # Session JSON + chain of custody logs
```

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/status` | System status, model, active sessions |
| `GET` | `/api/health` | Liveness probe |
| `POST` | `/api/upload` | Upload evidence file — returns session_id + SHA-256 |
| `POST` | `/api/chat` | Main chat — investigate / ask / sectionwise modes |
| `GET` | `/api/stream/{sid}` | SSE stream for live pipeline events |
| `GET` | `/api/session/{sid}` | Session data, history, report paths |
| `GET` | `/api/sessions` | List all sessions |
| `DELETE` | `/api/session/{sid}` | Delete session |
| `GET` | `/api/custody/{sid}` | Chain of custody log for a session |
| `GET` | `/api/session/{sid}/related-cases` | Cross-session IOC correlations |
| `GET` | `/api/threat-intel/stats` | Threat intel DB stats |
| `GET` | `/api/threat-intel/watchlist` | Get officer watchlist |
| `POST` | `/api/threat-intel/watchlist` | Add IOC to watchlist |
| `DELETE` | `/api/threat-intel/watchlist` | Remove IOC from watchlist |
| `GET` | `/api/reports/{filename}` | Download generated report |

---

## Indian Cybercrime Coverage

IOC extraction and the knowledge base are tuned for the most common patterns seen in Indian cybercrime cases:

- **UPI fraud** — UPI ID extraction (`name@paytm`, `number@okaxis`), social engineering strings
- **SIM swapping** — OTP-sharing pattern detection, vishing indicators
- **Sextortion** — threat and coercion pattern detection in communications
- **Investment fraud** — fake return promise language, mule account identifiers
- **KYC / Aadhaar fraud** — Aadhaar pattern extraction, masked number detection
- **Cyber loan harassment** — app-based loan recovery pattern signatures
- **Phishing** — account suspension / credential harvesting social engineering

**Legal coverage:** IT Act 2000 (Sections 43, 66, 66B–66F, 67–67B, 70, 72), IPC Sections 419 / 420 / 465 / 471 / 500, DPDP Act 2023, CERT-In 2022 directions.

---

## Security & Privacy

- All processing is local — no data leaves the machine
- No cloud API calls, no telemetry, no accounts required
- Sessions stored as JSON in `sessions_data/` — delete folder to purge all data
- Chain of custody logs are append-only (`{sid}_custody.jsonl`)
- Threat intel database stored at `cyberwing_intel.db` — portable, backupable, wipeable

---

*Cyrex — Tamil Nadu Cyber Wing*
