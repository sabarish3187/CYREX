<div align="center">

# 🐅 Cyrex

### An offline, AI‑powered cyber‑forensic investigation platform

**Local LLM (Ollama) · LangGraph agent · FastAPI · React** — runs 100% on your machine, no cloud, no API keys.

<img src="https://img.shields.io/badge/offline-100%25-black?style=flat-square" />
<img src="https://img.shields.io/badge/LLM-qwen2.5%20via%20Ollama-blue?style=flat-square" />
<img src="https://img.shields.io/badge/agent-LangGraph-8A2BE2?style=flat-square" />
<img src="https://img.shields.io/badge/backend-FastAPI-009688?style=flat-square" />
<img src="https://img.shields.io/badge/frontend-React%2018%20%2B%20Vite-61DAFB?style=flat-square" />
<img src="https://img.shields.io/badge/platform-macOS%20%2F%20Linux-lightgrey?style=flat-square" />

</div>

---

## What is this?

**Cyrex** is an AI forensic analyst for cybercrime investigation. An officer uploads
digital evidence — logs, PCAPs, CSVs, PDFs, emails, images — and Cyrex parses it,
extracts indicators of compromise, scores the risk, reconstructs an attack timeline,
maps findings to Indian cyber law, and produces a court‑ready PDF/DOCX report.

The whole thing runs **on the investigator's laptop**. No evidence ever leaves the
machine — a hard requirement when the "data" is criminal evidence under chain‑of‑custody
rules. A **local LLM (qwen2.5 via Ollama)**, orchestrated by a **LangGraph agent**, plans
the investigation, calls forensic tools, and verifies its own answer against the evidence
before presenting it.

> **The thesis:** *determinism does the facts, the LLM does the language, a verifier keeps
> the language honest.*

---

## Why it's built this way

Cloud AI can't be used here — uploading criminal evidence to a third‑party API violates
data‑handling and chain‑of‑custody rules. So every layer is local and offline:

| Concern | How Cyrex answers it |
|---|---|
| **Privacy** | Architectural, not a promise: there is no code path that sends evidence off the machine. The only network call is to `localhost:11434` (Ollama). |
| **Speed** | A deterministic Python pipeline extracts every fact in seconds; the LLM makes a short, tool‑assisted pass on top. |
| **Trust** | A verifier checks every indicator in the answer against the actual evidence and flags anything unsupported. |
| **Legal defensibility** | SHA‑256 at intake, append‑only custody log, deterministic (reproducible) findings, automatic law‑section mapping. |
| **India‑specific** | Custom IOC patterns (UPI IDs, IFSC, Aadhaar, IMEI, Indian phone formats) and a knowledge base of IT Act / BNS / DPDP / CERT‑In. |

---

## The agent (LangGraph)

Every investigation runs through an explicit multi‑node state machine — not a single prompt:

```
START
  ▼
route ─▶ pipeline ─▶ plan ─▶ agent ⇄ tools ─▶ verify ─▶ END
         (deterministic)   (LLM)   (tiered)   (grounding)
```

- **pipeline** — pure‑Python parse → IOC → risk → law → timeline. Reproducible, never hallucinated.
- **plan** — a fast LLM pass drafts a 2–5 step investigation plan, streamed live to the UI.
- **agent ⇄ tools** — qwen2.5 with **native tool‑calling**, bound to a small **tiered** toolset.
- **verify** — a deterministic grounding pass; unverified indicators are flagged, not asserted.

### Tool tiering — the reliability trick

Small local models pick the *wrong* tool once they're bound to more than ~5–6 options.
So the agent is only ever bound to **5 core tools**:

`search_evidence` · `read_evidence_span` · `list_evidence_files` · `lookup_knowledge` · `dispatch_specialist`

Everything deeper — email forensics, PCAP analysis, malware scanning, GeoIP, threat‑intel,
timelines, risk scoring, law matching, report generation — sits behind **`dispatch_specialist`**,
which routes a task to the right domain and runs it in an **isolated sub‑loop** bound to only
that domain's 2–4 tools. Measured tool‑selection accuracy: **flat 18‑tool binding 91% → tiered 5‑tool 100%** on the ambiguous‑query eval set.

---

## Features

- **Multi‑format ingestion** — `.log .txt .csv .json .pdf .eml .pcap .docx .xlsx` + images (OCR).
- **IOC extraction + confidence** — IPs, domains, hashes, emails, CVEs, Bitcoin, MACs, plus
  Indian identifiers (UPI, IFSC, Aadhaar, IMEI, phone). Each tagged `CONFIRMED/HIGH/MEDIUM/LOW`.
- **Offline GeoIP** — CIDR‑based attribution; flags Tor exit nodes, bulletproof hosts, nation‑state ranges.
- **Deterministic risk scoring** — explainable 0–100 score with severity.
- **Attack timeline + MITRE ATT&CK** — chronological reconstruction with kill‑chain phases.
- **Legal mapping** — IT Act 2000, BNS/IPC, DPDP 2023, CERT‑In, with sections and penalties.
- **Local RAG** — 104‑document offline knowledge base (MITRE, Indian law, fraud patterns).
- **Grounding verifier** — every reported IP/hash/UPI/phone checked against the evidence.
- **Threat intel** — SQLite watchlist + cross‑case IOC correlation (repeat‑offender detection).
- **Chain of custody** — SHA‑256 at intake, append‑only audit log.
- **Reports** — court‑ready PDF + DOCX with risk gauge, IOC tables, timeline, legal refs; plus an
  in‑app PDF preview.
- **Live dashboard** — real‑time MITRE heatmap, IOC link graph, money‑trail map, streaming agent steps.

---

## Tech stack

| Layer | Technology |
|---|---|
| LLM runtime | Ollama — `qwen2.5` (local, no keys) |
| Agent | LangGraph state machine + LangChain tools |
| Embeddings | `nomic-embed-text` (768‑dim, local) |
| Vector DB | Qdrant (embedded, local) + keyword fallback |
| Backend | FastAPI + asyncio, SSE streaming, in‑process rate limiting |
| Frontend | React 18 + Vite (custom "White Tiger" dark theme) |
| Reports | ReportLab + python‑docx + matplotlib |
| Evidence parsing | pdfplumber, pandas, scapy, exifread |
| Threat intel | SQLite (watchlist + cross‑case correlation) |

---

## Quick start

**Prerequisites:** macOS or Linux · Python 3.12 · Node 18+ · [Ollama](https://ollama.com)

```bash
# 1. Pull the local models (one‑time)
ollama pull qwen2.5
ollama pull nomic-embed-text

# 2. Python deps
cd cyberwing
python3.12 -m venv ../venv
../venv/bin/pip install -r requirements.txt

# 3. Frontend deps
cd frontend && npm install && cd ..

# 4. Run
../venv/bin/python -m uvicorn api.main:app --port 8000    # backend
cd frontend && npm run dev                                # frontend → http://localhost:5173
```

Or start everything at once from the repo root:

```bash
./start_cyberwing.sh
```

Sample evidence to try it on lives in [`sample_evidence/`](sample_evidence/) (synthetic fixtures for
bank fraud, phishing email, WhatsApp export, crypto trail, VoIP records, and more).

---

## Project structure

```
cyberwing/
├── api/              # FastAPI routes, SSE streaming, rate limiting, custody
├── agent/
│   ├── graph.py      # LangGraph investigation state machine
│   ├── tools/        # tiered tool layer: core.py + specialists.py + dispatch.py
│   ├── fast_pipeline.py    # deterministic parse → IOC → risk → law
│   ├── knowledge_seeder.py # 104-doc offline knowledge base
│   └── vector_store.py     # Qdrant RAG (+ keyword fallback)
├── tools/            # pure-Python forensic tools (parsers, geo_ip, risk, law, reports…)
├── llm/              # Ollama client (all model access)
├── evals/            # eval harness + golden cases (tool-selection, baseline)
├── tests/            # offline-guarded pytest suite
├── scripts/          # verify_offline.sh (the CI-style gate)
└── frontend/         # React 18 + Vite
sample_evidence/      # synthetic demo fixtures
```

Deep architecture write‑up: [`cyberwing/PROJECT_DEEP_DIVE.md`](cyberwing/PROJECT_DEEP_DIVE.md).
The v2 trust‑pipeline roadmap: [`cyberwing/CYREX_V2_REARCHITECTURE_PROMPT.md`](cyberwing/CYREX_V2_REARCHITECTURE_PROMPT.md).

---

## Verify it's honest

The offline gate runs the suite with **all network egress blocked** except localhost, plus a
deterministic‑reproducibility check (same evidence → identical findings):

```bash
cd cyberwing && bash scripts/verify_offline.sh    # exits 0
```

---

## What Cyrex does *not* claim

Being honest about scope is part of using this responsibly:

- The grounding verifier checks that claims are **supported by the evidence**, not that the
  investigative **conclusion** is correct — that remains the officer's judgment.
- Bundled GeoIP / threat ranges are **snapshots**; they age without updates.
- Confidence bands describe **provenance**, not calibrated probability.
- This is a research / portfolio project, not certified forensic software.

---

<div align="center">

*Cyrex — fast because it's deterministic first, trustworthy because it verifies itself,
and private because nothing ever leaves the machine.*

</div>
