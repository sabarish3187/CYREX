# Cyrex — Project Deep Dive & Interview Guide

> **A 100% offline, AI-powered cyber-forensic investigation platform for law
> enforcement.** FastAPI + a multi-node LangGraph agent (qwen2.5 via Ollama) +
> a React/Vite frontend, with a deterministic forensic pipeline, a local RAG
> knowledge base, and grounded, court-ready reporting.

This document is a complete technical narrative of the project written so you can
walk an interviewer through it end to end — the *what*, the *why*, the *how*, the
trade-offs, and the hard problems. Read it top to bottom once; then use the
**Interview Q&A** section (near the end) to rehearse.

---

## Table of Contents

1. [Elevator Pitch](#1-elevator-pitch)
2. [The Problem](#2-the-problem)
3. [What Cyrex Does — Feature Tour](#3-what-cyrex-does--feature-tour)
4. [System Architecture](#4-system-architecture)
5. [Technology Stack & Rationale](#5-technology-stack--rationale)
6. [The Agent — LangGraph Deep Dive](#6-the-agent--langgraph-deep-dive)
7. [The Tool Layer](#7-the-tool-layer)
8. [The Deterministic Forensic Pipeline](#8-the-deterministic-forensic-pipeline)
9. [Retrieval-Augmented Generation (RAG)](#9-retrieval-augmented-generation-rag)
10. [End-to-End Request Lifecycle](#10-end-to-end-request-lifecycle)
11. [Streaming: SSE + TOON Protocol](#11-streaming-sse--toon-protocol)
12. [The Frontend](#12-the-frontend)
13. [Offline-First & Privacy Design](#13-offline-first--privacy-design)
14. [Rate Limiting, Concurrency & Robustness](#14-rate-limiting-concurrency--robustness)
15. [Domain Modules: IOC, GeoIP, Risk, Law, Threat Intel](#15-domain-modules)
16. [Anti-Hallucination: The Grounding Verifier](#16-anti-hallucination-the-grounding-verifier)
17. [Chain of Custody & Legal Defensibility](#17-chain-of-custody--legal-defensibility)
18. [Report Generation](#18-report-generation)
19. [Hard Engineering Problems & How They Were Solved](#19-hard-engineering-problems)
20. [Design Decisions & Trade-offs](#20-design-decisions--trade-offs)
21. [Performance Characteristics](#21-performance-characteristics)
22. [Security Considerations](#22-security-considerations)
23. [Testing & Verification Strategy](#23-testing--verification-strategy)
24. [Deployment & Operations](#24-deployment--operations)
25. [Limitations & Future Work](#25-limitations--future-work)
26. [Interview Q&A](#26-interview-qa)
27. [Glossary](#27-glossary)

---

## 1. Elevator Pitch

Cyrex is an offline AI forensic analyst. An investigator uploads digital evidence
— logs, PCAPs, CSVs, PDFs, emails, images — and Cyrex parses it, extracts
indicators of compromise (IOCs), scores the risk, reconstructs an attack timeline,
maps the findings to Indian cyber law, and produces a court-ready PDF/DOCX report.

The differentiator is that **it runs entirely on the investigator's machine** — no
cloud, no API keys, no data leaving the device — which is a hard requirement when
the "data" is criminal evidence subject to chain-of-custody rules. The reasoning
is done by a **local LLM (qwen2.5 7B)** orchestrated by a **LangGraph agent** that
plans, calls forensic tools, and then verifies its own answer against the evidence
before presenting it.

**One-sentence version:** *"I built an offline, agentic cyber-forensics platform
where a local LLM plans an investigation, runs 17 forensic tools over uploaded
evidence, and self-verifies every indicator it reports against the source data — so
it stays fast, private, and grounded."*

---

## 2. The Problem

### 2.1 The context — Indian cybercrime

India sees a very high volume of a specific class of cybercrime: **UPI fraud, SIM
swapping, sextortion, KYC/Aadhaar fraud, investment/"task" scams, and phishing.**
Local cyber cells (e.g. a state Cyber Wing) receive evidence in messy, heterogeneous
formats — bank transaction CSVs, WhatsApp chat exports, phishing `.eml` files,
screenshots of scam payment screens, server logs, PCAPs — and must:

- Extract the actionable indicators (phone numbers, UPI IDs, IPs, accounts).
- Correlate them, attribute them, and build a narrative.
- Map the offence to the correct legal sections (IT Act 2000, BNS/IPC, DPDP, CERT-In).
- Produce a defensible First Information Report (FIR) and forensic report.

### 2.2 Why existing tools don't fit

- **Cloud AI (ChatGPT, Gemini, etc.)** — cannot be used: uploading criminal
  evidence to a third-party cloud violates data-handling and chain-of-custody
  rules, and there's no guarantee of where the data lives.
- **Commercial forensic suites** — expensive, heavyweight, not tuned for Indian
  fraud patterns or Indian law, and often still cloud-connected.
- **Manual analysis** — slow, inconsistent, and doesn't scale to the case volume.

### 2.3 The requirements this produced

| Requirement | Consequence in the design |
|---|---|
| Must run **fully offline** | Local LLM (Ollama), local vector DB (Qdrant), no external calls |
| Must be **fast** (officers aren't AI engineers) | Deterministic pipeline does the heavy lifting; LLM adds narrative |
| Must be **grounded** (evidence, not hallucination) | Self-verification node checks every indicator against sources |
| Must be **legally defensible** | SHA-256 chain of custody, append-only logs, law mapping |
| Must be **India-specific** | Custom IOC patterns (UPI/IFSC/Aadhaar/IMEI), Indian-law knowledge base |

---

## 3. What Cyrex Does — Feature Tour

- **Multi-format evidence ingestion** — `.log .txt .csv .json .pdf .eml .pcap
  .docx .xlsx` plus images (OCR). Parsing is async and parallel.
- **IOC extraction with confidence scoring** — IPs, domains, hashes, emails, CVEs,
  Bitcoin addresses, MACs, plus **India-specific**: phone numbers, UPI IDs, IFSC
  codes, Aadhaar, IMEI. Each IOC is tagged `CONFIRMED / HIGH / MEDIUM / LOW`.
- **Offline GeoIP attribution** — CIDR-based, flags Tor exit nodes, bulletproof
  hosts, nation-state ranges, and Indian ISPs — with zero network calls.
- **Deterministic risk scoring** — a 0–100 score with a `CRITICAL/HIGH/MEDIUM/LOW`
  severity and an explainable breakdown.
- **Attack timeline + MITRE ATT&CK mapping** — chronological reconstruction with
  kill-chain phase classification.
- **Legal mapping** — auto-maps findings to IT Act 2000, IPC/BNS, DPDP Act 2023,
  CERT-In directions, and international references.
- **Local RAG knowledge base** — 104 curated documents (MITRE techniques, IR
  playbooks, Indian fraud patterns, legal references) for grounded background.
- **The smart agent** — plans an investigation, autonomously calls the right
  forensic tools, and verifies its answer.
- **Threat intel** — a local SQLite watchlist + cross-session IOC correlation that
  flags repeat offenders across unrelated cases.
- **Chain of custody** — SHA-256 at intake, append-only JSONL audit log.
- **Reports** — court-ready PDF + DOCX with risk gauge charts, IOC tables,
  timeline, and legal references. Plus an LLM-drafted FIR.
- **Live investigation dashboard** — real-time MITRE heatmap, IOC link graph,
  money-trail map, per-file focus, streaming agent steps.

---

## 4. System Architecture

### 4.1 The three tiers

```
┌──────────────────────────────────────────────────────────────────────┐
│                      FRONTEND  (React 18 + Vite)                        │
│  App.jsx state · SSE consumer · LiveDashboard · IOCGraph · Timeline     │
└───────────────▲───────────────────────────────────────┬────────────────┘
                │  /api/* (Vite proxy → :8000)           │  EventSource (SSE)
┌───────────────┴───────────────────────────────────────▼────────────────┐
│                         BACKEND  (FastAPI + asyncio)                     │
│  Rate limiter · CORS · routes · per-session SSE queues · BackgroundTasks │
│                                                                          │
│   ┌───────────────────────────────────────────────────────────────┐    │
│   │  AGENT LAYER                                                    │    │
│   │  professional_agent.py  (mode runners)                         │    │
│   │        │                                                       │    │
│   │        ▼                                                       │    │
│   │  graph.py  (LangGraph:  pipeline → plan → agent ⇄ tools →      │    │
│   │             verify)                                            │    │
│   │        │                    ▲                                  │    │
│   │        ▼                    │                                  │    │
│   │  graph_runner.py  (graph events → SSE step dicts)             │    │
│   └──────────┬──────────────────┬───────────────────┬─────────────┘    │
│              ▼                  ▼                   ▼                    │
│   fast_pipeline.py     tool_registry.py     vector_store.py             │
│   (deterministic)      (17 LangChain tools) (Qdrant RAG)                │
│              │                  │                   │                    │
│              ▼                  ▼                   ▼                    │
│   tools/*.py (parsers, ioc, geo, risk, law, threat_intel, reports)     │
└──────────────┬──────────────────────────────────────┬──────────────────┘
               ▼                                       ▼
       Ollama (localhost:11434)                Local disk
       qwen2.5  +  nomic-embed-text            uploads/ · reports/ ·
                                               sessions_data/ · qdrant_data/ ·
                                               cyberwing_intel.db (SQLite)
```

### 4.2 Repository layout

```
cyberwing/
├── api/
│   ├── main.py              # FastAPI app: all routes, SSE, custody, FIR, IOC graph
│   ├── rate_limit.py        # Sliding-window rate limiter + agent semaphore
│   └── toon.py              # Compact SSE event encoding
├── agent/
│   ├── graph.py             # LangGraph state machine (the brain)
│   ├── graph_runner.py      # Translates graph events → UI step events
│   ├── tool_registry.py     # 17 @tool defs (NATIVE_TOOLS) + ASK_TOOLS subset
│   ├── professional_agent.py# Mode runners: investigate/ask/pentest/sectionwise/quick
│   ├── fast_pipeline.py     # Deterministic parallel analysis
│   ├── knowledge_seeder.py  # 104-doc knowledge base → Qdrant
│   ├── vector_store.py      # EnterpriseRAG: vector mode + lite keyword fallback
│   ├── document_ingestion.py# Full-doc extraction + per-session chunk retrieval
│   ├── session_manager.py   # JSON session persistence
│   ├── offline_responder.py # Deterministic answers when the LLM is unavailable
│   └── file_paths.py        # Tolerant evidence-path resolution
├── tools/                   # Pure-Python forensic tools (no LLM)
├── llm/ollama_client.py     # All model access (get_llm / achat / astream)
├── frontend/                # React 18 + Vite
└── run.py / start_cyberwing.sh   # Launchers
```

**Total: ~16,600 lines of Python** across the backend and tools, plus the React
frontend (~6,600 lines of CSS + ~3,500 lines of JSX components).

### 4.3 The core architectural idea

> **Determinism does the facts; the LLM does the language; a verifier keeps the
> language honest.**

This separation is the spine of the whole design:

- The **deterministic pipeline** extracts IOCs, scores risk, and maps laws with
  plain Python — *reproducible, fast, and never hallucinated.*
- The **LLM** synthesizes those facts into readable analysis and can call tools to
  dig deeper — *flexible and natural.*
- The **verifier** re-checks every indicator the LLM emitted against the evidence —
  *so the flexibility can't invent facts.*

---

## 5. Technology Stack & Rationale

| Layer | Choice | Why this and not the alternative |
|---|---|---|
| **LLM runtime** | Ollama | Local, single-binary, exposes an OpenAI-ish API + native tool-calling; keeps everything offline. Alternative (llama.cpp direct) is lower-level; vLLM needs a GPU server. |
| **Model** | qwen2.5 (7.6B, Q4_K_M) | Strong instruction-following **and native tool-calling**, 32K context, runs well on Apple Silicon. Llama 3.2 3B was too weak at tool selection; 70B was too slow locally. |
| **Embeddings** | nomic-embed-text (768-dim) | Purpose-built embedding model, fully local via Ollama. *(A subtle bug earlier used the chat model for embeddings — see §19.)* |
| **Agent framework** | LangGraph | Explicit graph of nodes with typed shared state, conditional routing, checkpointing, and `astream_events` for streaming. A plain ReAct loop gives you no structure for plan/verify stages. |
| **LLM glue** | LangChain (core + ollama) | `@tool` decorator + Pydantic schemas → clean tool definitions the model can call; `bind_tools`, `ChatOllama`. |
| **API** | FastAPI + asyncio | Async is essential — one request kicks off a long agent run streamed over SSE while the event loop stays free. |
| **Vector DB** | Qdrant (embedded, local path) | Runs in-process from a local directory, no server. Has a graceful **lite keyword fallback** if unavailable. |
| **Frontend** | React 18 + Vite | Fast dev server, simple SSE handling, component model fits the dashboard. No heavy framework needed. |
| **Reports** | ReportLab + python-docx + matplotlib | All local, produce real PDF/DOCX with charts. |
| **Threat intel store** | SQLite | Zero-config, file-based, portable, perfect for a local watchlist + correlation DB. |
| **Evidence parsing** | pdfplumber, pandas, scapy, exifread | Mature local libraries per format. |

**Cross-cutting principle:** *every* dependency had to work with no network at
runtime. That single constraint eliminated most "obvious" cloud choices and shaped
the whole stack.

---

## 6. The Agent — LangGraph Deep Dive

This is the heart of the project and the part most worth being able to explain
deeply.

### 6.1 Why a graph and not a single prompt

A naive design is "stuff the evidence into one big prompt and ask the model."
That fails for real forensics:

- The model can't re-read a file it needs a specific line from.
- It has no discipline — it rambles or invents.
- There's no place to *plan* before acting or *verify* after.

LangGraph lets me model the investigation as an explicit **state machine** with
distinct responsibilities per node and conditional edges between them.

### 6.2 The graph topology

```
START ─▶ entry_router ─┬─▶ pipeline ─▶ plan ─▶ agent ⇄ tools ─▶ verify ─▶ END
                       ├─▶ plan ──────────────▲
                       └─▶ agent ─────────────┘
```

- `pipeline` runs only if files were uploaded and results weren't pre-computed.
- `plan` runs only for investigative modes with evidence.
- `agent ⇄ tools` is the ReAct-style loop (LLM decides, tools execute, repeat).
- `verify` always runs last to ground the final answer.

### 6.3 The shared state

```python
class AgentState(TypedDict):
    messages: Annotated[Sequence[BaseMessage], add_messages]  # conversation
    session_context: Dict[str, Any]      # the session (files, history, findings)
    uploaded_files: List[Dict[str, Any]] # evidence manifest
    pipeline_result: Optional[Dict]      # deterministic analysis output
    mode: str                            # investigate | ask | pentest | sectionwise
    plan: List[str]                      # the drafted investigation plan
    tool_call_count: int                 # safety cap counter
    agent_turns: int                     # safety cap counter
    model_name: str
    evidence_corpus: str                 # raw text used by the verifier
    grounding: Optional[Dict[str, Any]]  # verify node's verdict
```

`messages` uses LangGraph's `add_messages` reducer so each node **appends** to the
conversation instead of overwriting it.

### 6.4 Node-by-node

**`pipeline_node`** — Runs the deterministic `fast_pipeline` (parse → IOC → risk →
laws) *and* indexes the full documents into the per-session RAG store. It injects
two system messages into the conversation — `[RETRIEVED EVIDENCE CHUNKS]` and
`[PIPELINE RESULTS]` — and builds the `evidence_corpus` string the verifier will
later check against. In normal operation the pipeline is *pre-computed* by the mode
runner and injected, so this node is skipped (the `entry_router` handles that).

**`plan_node`** — A single fast, low-token LLM call that drafts a 2–5 step plan
("Parse logs for IP X", "GeoIP the external IPs", "Check IOCs against watchlist").
The plan is:
1. Parsed from the model's numbered output.
2. Emitted to the UI via a **custom event** (`cyrex_plan`) so the investigator sees
   the agent's intent live.
3. Injected back into `messages` as a system note so the agent follows it.

**`agent_node`** — The reasoning core. It binds the tools to the model and calls it.
Key details:
- **Mode-aware toolset:** ask mode binds a light `ASK_TOOLS` subset (knowledge,
  threat-intel, GeoIP, evidence search, IOC) — investigate mode binds all 17.
- **Context-window discipline:** `_trim_for_llm` sends only system messages + the
  last N turns, and never splits an `AIMessage(tool_calls)` from its `ToolMessage`
  results (that would be an invalid conversation for the model).
- It counts tool calls and turns for the safety caps.

**`tools` node** — LangGraph's prebuilt `ToolNode` over `NATIVE_TOOLS`, with
`handle_tool_errors=True` so a throwing tool returns an error message to the model
instead of crashing the graph.

**`verify_node`** — Deterministic grounding (see §16). It scans the final answer for
IOC-looking strings (IPv4, hashes, UPI IDs, Indian phone numbers), checks each
against the evidence corpus + all tool outputs, and reports any ungrounded ones via
a `cyrex_verify` custom event.

### 6.5 Routing logic

```python
def should_continue(state) -> str:
    if state["tool_call_count"] >= MAX_TOOL_ITERATIONS: return "verify"  # cap: 8
    if state["agent_turns"]     >= MAX_AGENT_TURNS:      return "verify"  # cap: 12
    if last_message.tool_calls:                          return "tools"
    return "verify"
```

The safety caps are non-negotiable: a local model *can* loop, and without hard
caps a single query could spin forever and hold a concurrency slot.

### 6.6 Checkpointing & threads

The graph is compiled with a `MemorySaver` checkpointer. Each *run* uses a **fresh
thread id** (`{session_id}_run_{uuid}`) rather than reusing the session's thread —
because reusing it makes `MemorySaver` accumulate every prior message and slow each
turn down. Conversation continuity is instead handled deliberately by the session
manager (previous findings + recent chat context are passed in the prompt).

### 6.7 How the agent stays "smart" but bounded

- It **plans** before acting (structure).
- It **chooses tools** from a typed registry (capability).
- It can **re-read primary evidence** via `read_evidence_file` (rigor).
- It is **capped** on turns and tools (safety).
- It is **verified** after (honesty).

That combination is what makes it feel like a competent junior investigator rather
than a chatbot.

---

## 7. The Tool Layer

Tools are the agent's hands. There are **17**, defined in `tool_registry.py` as
LangChain `@tool` functions with explicit **Pydantic argument schemas** (so the
local model gets a clean JSON schema to fill).

### 7.1 The full toolset

| Tool | Purpose |
|---|---|
| `parse_logs` | Structured event extraction from syslog / apache / Windows events |
| `extract_iocs` | Pull IOCs (incl. Indian patterns) from a text block |
| `analyze_pcap` | Network capture analysis — conversations, protocols, suspicious ports |
| `read_pdf` | Extract text from a PDF |
| `read_csv` | Read + analyze CSV (transaction / traffic data) |
| `read_evidence_file` | **Read raw lines from an uploaded file** — go back to source, paginated, filterable |
| `list_evidence_files` | List session evidence with type/size/SHA-256 |
| `build_timeline` | Chronological attack timeline + MITRE phase mapping |
| `score_risk` | Deterministic 0–100 risk score |
| `match_laws` | Map findings to Indian/international cyber law |
| `geo_ip` | Offline CIDR attribution (Tor/APT/ISP flags) |
| `search_evidence` | Semantic vector search over session evidence |
| `search_knowledge` | RAG over the 104-doc knowledge base |
| `threat_intel_lookup` | Watchlist + cross-case correlation for an IOC |
| `analyze_email` | `.eml` forensics — headers, received chain, spoofing (SPF/DKIM) |
| `scan_malware` | Entropy, magic bytes, macro/YARA/ClamAV checks |
| `generate_report` | Produce the PDF/DOCX forensic report |

### 7.2 Session-aware tools — a key design detail

File tools don't take a global "current file." They receive a `RunnableConfig` and
read the session manifest from `config["configurable"]`:

```python
def _resolve_session_file(name_or_path, config):
    files = config["configurable"]["session_files"]
    # match by name / path / id, then loose basename match, then disk resolution
```

`graph_runner` injects `session_files`, `session_id`, and `thread_id` into the run
config. **Why this matters:** the agent can say "read `case_001.csv` lines 40–80"
and the tool resolves that safely against *this session's* uploads — no globals, no
cross-session leakage, and it works under concurrency.

### 7.3 Error handling philosophy

Every tool catches its own exceptions and returns a human-readable error *string*
rather than raising. The model then sees `"File not found: X. Available files: …"`
and can recover (e.g. call `list_evidence_files`). This turns tool failures into
recoverable conversation instead of crashes.

---

## 8. The Deterministic Forensic Pipeline

`fast_pipeline.py` is the non-AI workhorse. It runs **before** the LLM and produces
a structured `pipeline_result` the agent reasons over.

### 8.1 What it does, in parallel

1. **Parse** every uploaded file with the right parser (`asyncio.gather` over files).
2. **Extract IOCs** across all parsed content.
3. **GeoIP** the external IPs.
4. **Build the timeline** and classify MITRE phases.
5. **Score risk** (0–100 + severity + breakdown).
6. **Match laws** against the findings.
7. **Index** the evidence into the session RAG store (background).

### 8.2 Why deterministic-first

- **Speed:** the whole pipeline finishes in seconds; the LLM then makes essentially
  one synthesis pass instead of dozens of tool calls.
- **Reproducibility:** the same evidence always yields the same IOCs, score, and
  laws — critical for a forensic tool that may be challenged in court.
- **Grounding source:** the pipeline output *is* the corpus the verifier checks the
  LLM against.

### 8.3 The `metrics` contract

The pipeline emits a compact `metrics` object (`files`, `events`, `iocs`,
`risk_score`, `risk_severity`, attack phases, applicable laws, key events,
per-file summaries). This single structure drives both the LLM prompt *and* the
frontend dashboard, so the UI and the model always see the same numbers.

---

## 9. Retrieval-Augmented Generation (RAG)

There are **two** RAG surfaces, both local:

### 9.1 The knowledge base (static, shared)

`knowledge_seeder.py` seeds **104 curated documents** into a Qdrant collection at
startup:

- **38 attack techniques** (MITRE ATT&CK mapped)
- **43 legal references** (IT Act, IPC/BNS, DPDP, CERT-In, international)
- **10 forensics references**
- **6 incident-response playbooks**
- **7 technical references**

The agent queries it with `search_knowledge` for background, methodology, and legal
grounding. Seeding is idempotent — it checks the existing collection's count and
vector dimension and only rebuilds when they don't match.

### 9.2 Per-session evidence RAG (dynamic)

`document_ingestion.py` + `vector_store.py` extract each uploaded document **in
full**, chunk it (overlapping windows), and index it in a per-session Qdrant
collection. `search_evidence` retrieves the chunks relevant to a question.

**Why full-document chunking matters:** an earlier version truncated documents to
the first ~12K characters. For a résumé or a report, the key detail is often near
the *end* — so truncation silently missed it. Full extraction + retrieval fixed a
whole class of "the AI didn't see my project" bugs.

### 9.3 The lite fallback (resilience)

`EnterpriseRAG` has two modes:

- **Vector mode** — Qdrant + Ollama embeddings (semantic).
- **Lite mode** — a persistent keyword-density index with TF-IDF-style weighting
  and exact-phrase boosting, used automatically if Qdrant/embeddings are
  unavailable.

So retrieval **degrades gracefully** instead of failing — important for an
offline-first tool deployed on unknown machines.

---

## 10. End-to-End Request Lifecycle

Walking a single investigate request through the whole system:

```
1.  User uploads evidence
      POST /api/upload
      → stream file to uploads/ in 1MB chunks, computing SHA-256 as we go
      → enforce MAX_FILE_SIZE_MB (413 if exceeded)
      → append chain-of-custody JSONL entry
      → register file in the session manifest

2.  User sends a message
      POST /api/chat {message, session_id, mode:"agent"}
      → rate limiter check (per-IP sliding window)
      → normalize mode/style/source
      → create the session's SSE queue
      → spawn a BackgroundTask (returns immediately with a stream_url)

3.  Background: _run_agent_background
      → acquire AGENT_SEMAPHORE (bounded concurrency)
      → verify evidence paths exist on disk
      → call run_agent() (the investigate mode runner)

4.  run_agent (professional_agent.py)
      → run the deterministic pipeline (parse/IOC/geo/timeline/risk/law)
      → emit act/observe steps + a dashboard 'observe' event + a 'timeline' event
      → build a compact, evidence-grounded brief + RAG context
      → hand off to the LangGraph agent via stream_graph()

5.  stream_graph (graph_runner.py)
      → run cyberwing_graph.astream_events(...)
      → plan → agent ⇄ tools → verify
      → translate each graph event into a UI step and yield it
      → end with a graph_final carrying the full answer + grounding verdict

6.  Every yielded step
      → TOON-encoded → pushed onto the session's SSE queue

7.  The SSE endpoint  GET /api/stream/{sid}
      → drains the queue, formats as `data: ...\n\n`, streams to the browser
      → periodic pings keep the connection alive; 'done'/'error' closes it

8.  Frontend
      → EventSource receives each event, toonDecode()s it
      → renders think/act/observe steps, streams tokens into the bubble,
        updates the dashboard (heatmap/graph/timeline), shows the report card

9.  Persistence
      → final answer + steps saved to the session JSON (previous_findings)
      → report files written to reports/
```

---

## 11. Streaming: SSE + TOON Protocol

### 11.1 Why SSE and not WebSockets

The data flow is **one-directional** (server → client) once a run starts. Server-
Sent Events are the right tool: simpler than WebSockets, work over plain HTTP, auto-
reconnect in the browser, and map cleanly to an async generator draining a queue.

### 11.2 The event contract

Every event is a dict `{type, content, step}` where `type` is one of:

```
think · act · observe · stream_chunk · timeline · report · doc_edit ·
final · error · done · ping
```

- `think/act/observe` → the agent's live reasoning steps (the "thoughts" panel).
- `stream_chunk` → a token of the final answer (typing effect).
- `timeline / observe(json) / report` → structured dashboard payloads.
- `final` → the complete answer (also persisted).
- `ping` → keep-alive; `done`/`error` → terminal.

### 11.3 TOON encoding

`api/toon.py` encodes events into a compact `T:type|S:step|C:content` line to reduce
SSE overhead, with a JSON fallback. The frontend's `toonDecode` handles both. It's a
small optimization but it keeps the stream lean when thousands of token events fly by.

### 11.4 The single-consumer rule

Each session has exactly one `asyncio.Queue`. The SSE endpoint is the single
consumer. If two `EventSource`s attach, they'd steal each other's events — so the
frontend opens exactly one per run. (This is a real footgun I document in the dev
skill.)

---

## 12. The Frontend

### 12.1 Structure

- **`App.jsx`** — the state hub: sessions, current messages, streaming buffer, live
  steps, dashboard metrics, SSE lifecycle.
- **`api/client.js`** — thin fetch wrapper + `connectSSE()` (EventSource + decode).
- **Components** — `ChatThread` (message rendering + a bespoke markdown renderer),
  `ChatInput` (composer, modes, file attach), `Sidebar` (sessions + live summary),
  `LiveDashboard`, `AttackHeatmap` (MITRE 14-tactic grid), `AttackTimeline`,
  `IOCGraph` (force-directed link graph), `MoneyTrailMap`, `FIRModal`,
  `ReportDownloadCard`, `StartupScreen`.

### 12.2 The design system — "White Tiger"

A monochrome, editorial dark theme (near-black canvas, silver typography) with a
restrained **ice-blue accent** used only for focus/identity/active states. Semantic
colors (green = live/safe, amber, red = critical) are reserved for meaning. The look
is deliberately calm and premium — this is a professional tool for officers, not a
consumer app.

### 12.3 Rendering agent output

`ChatThread` has a custom markdown-ish renderer (`ConversationalMessage`) that:
- Renders bold/italic/code inline without showing raw `**`/`_`.
- Detects and styles bullet/numbered lists and headings.
- Highlights IOCs and `[S#]` evidence citations as chips.
- Streams tokens with a typing cursor and an animated "reasoning rail."

*(A subtle bug here: block-level list `<div>`s were being wrapped in a `<p>`, which
is invalid HTML. Fixed by making the prose wrapper a `<div>`. Verified by querying
the live DOM for `p > div` — zero.)*

### 12.4 Live dashboard

As SSE events arrive, the dashboard updates in real time: the MITRE heatmap lights
up detected tactics, the IOC graph draws nodes/edges (`/api/session/{sid}/ioc-graph`),
the timeline animates the kill chain, and per-file focus lets the officer switch
between uploaded files.

---

## 13. Offline-First & Privacy Design

This is a **hard constraint**, not a feature, and it shaped everything:

- **No runtime network calls** except to Ollama on `localhost:11434`.
- **LLM local** (Ollama), **embeddings local** (nomic-embed-text), **vectors local**
  (Qdrant path), **GeoIP local** (bundled CIDR ranges — no IP-lookup API),
  **threat intel local** (SQLite).
- **No telemetry, no accounts, no keys.**
- **Data stays on disk:** sessions in `sessions_data/`, evidence in `uploads/`,
  reports in `reports/`, intel in `cyberwing_intel.db`. Deleting the folders purges
  everything.
- **Graceful offline degradation:** if Ollama is down, the platform still runs the
  deterministic pipeline and returns `offline_responder` answers from retrieved
  evidence — so it's never fully dead.

**Interview framing:** *"The privacy model isn't 'we promise not to look' — it's
architectural. There is no code path that sends evidence off the machine."*

---

## 14. Rate Limiting, Concurrency & Robustness

Even a single-machine local tool needs guard rails — an officer clicking rapidly, a
runaway script, or several investigations at once can exhaust CPU and Ollama.

### 14.1 Per-IP sliding-window rate limiter

`api/rate_limit.py` implements a **`RateLimitMiddleware`**:
- A per-client, per-bucket **sliding window** of request timestamps (`deque`).
- Two budgets: a generous global cap and a **stricter cap for `/api/chat`** (the
  expensive endpoint).
- Exempt paths: health probes, SSE reads, report downloads.
- On breach: **HTTP 429** with a `Retry-After` header and a JSON body; on success:
  `X-RateLimit-Limit/Remaining/Window` headers.
- Fully **in-process** (no Redis) to stay offline; opportunistic GC prevents the
  timestamp maps from leaking memory.

### 14.2 Middleware ordering — a real bug I caught

Starlette runs the **last-added middleware outermost**. I initially added CORS
first, then the limiter — which made the limiter outermost, so a 429 short-circuit
returned *before* CORS ran and had **no `Access-Control-Allow-Origin` header**. The
browser would then block the response and the UI couldn't even read the 429.

**Fix:** add the limiter first, then CORS, so CORS wraps everything and even a
throttled 429 carries CORS headers. Verified with `curl -H 'Origin: …'`.

### 14.3 Bounded agent concurrency

An `asyncio.Semaphore(MAX_CONCURRENT_AGENTS)` bounds how many heavy agent runs
execute simultaneously. If saturated, the user gets a *"queued…"* step instead of a
silent stall. This protects Ollama (which serializes generation anyway) and keeps
the event loop responsive.

### 14.4 Upload hardening

Uploads are streamed in 1MB chunks with the size checked **as it streams** —
oversize files are aborted mid-stream and the partial file deleted (HTTP 413), so a
huge upload can't fill the disk before being rejected.

### 14.5 Other robustness

- Safety caps on tool calls (8) and agent turns (12).
- `handle_tool_errors=True` on the tool node.
- Every mode has a deterministic fallback if the LLM fails or is offline.
- All env-tunable: `CYREX_RATE_MAX`, `CYREX_CHAT_RATE_MAX`, `CYREX_RATE_WINDOW`,
  `CYREX_MAX_CONCURRENT_AGENTS`, `MAX_FILE_SIZE_MB`.

---

## 15. Domain Modules

### 15.1 IOC extraction (`tools/ioc_extractor.py`)

Regex + validation for standard IOCs (IPv4, domains, URLs, MD5/SHA1/SHA256, emails,
CVEs, Bitcoin, MAC) **plus India-specific** patterns: `phone_india` (`[6-9]\d{9}`,
optional `+91`), `upi_id` (`name@paytm/okaxis/…`), IFSC, Aadhaar, IMEI. Each IOC gets
a **confidence** (`CONFIRMED/HIGH/MEDIUM/LOW`) based on pattern specificity — an IP in
a structured `source_ip=` field is more trustworthy than a bare number that *looks*
like one.

### 15.2 GeoIP (`tools/geo_ip.py`)

A fully offline, CIDR-range lookup. It classifies private/LAN vs public, attributes a
country + ISP hint, and flags high-risk ranges: **Tor exit nodes, bulletproof
hosters, nation-state ranges, and Indian ISPs.** No external IP-geolocation API — the
ranges are bundled. This is what lets the agent say "185.220.101.5 → Netherlands, Tor
exit relay, CRITICAL" with zero network access.

### 15.3 Risk scoring (`tools/risk_scorer.py`)

A deterministic model that weights signals (C2 indicators, exfiltration, privilege
escalation, credential attacks, structuring/layering in transactions, multi-account
patterns) into a 0–100 score with a severity band and an **explainable breakdown** —
so the number is defensible, not a black box.

### 15.4 Law matcher (`tools/law_matcher.py`)

Maps findings to **43 legal references** by matching keywords/phenomena to sections:
IT Act 2000 (43, 66, 66B–66F, 67–67B, 70, 72), IPC/BNS (419/420 ↔ 318, 465, 471,
500), DPDP Act 2023, CERT-In 2022 directions, plus international (Computer Misuse
Act, Budapest Convention). Each match carries the section, penalty, and *why it
matched*.

### 15.5 Threat intel (`tools/threat_intel.py`)

A SQLite DB with two jobs:
- **Officer watchlist** — manually flagged known-bad IOCs with labels/case refs.
- **Cross-session correlation** — after each run, extracted IOCs are recorded; a
  future case that reuses a phone number / UPI ID / IP gets flagged as a **repeat
  offender across unrelated investigations.** This is genuinely powerful for
  connecting cases a human wouldn't remember linking.

---

## 16. Anti-Hallucination: The Grounding Verifier

The single most important trust feature.

### 16.1 The problem

A 7B local model *will* occasionally invent an IP, hash, or account number that
looks plausible. In a forensic/legal context, an invented indicator is worse than no
answer — it could send an investigation (or a person) the wrong way.

### 16.2 The mechanism

`verify_node` runs after the agent finishes:

1. Extract every indicator-shaped token from the final answer with dedicated regexes
   (IPv4, 32/40/64-hex hashes, UPI IDs, Indian phone numbers).
2. Build the **evidence corpus** = pipeline brief + all parsed file text + every
   tool output + retrieved chunks.
3. Any indicator in the answer that **does not appear** in the corpus is flagged as
   *ungrounded*.
4. Emit a `cyrex_verify` event; `graph_runner` then appends a visible caution note
   to the answer: *"the following indicators could not be located in the uploaded
   evidence and should be treated as unverified: …"*, and the UI shows a
   ✅/⚠ verification step.

### 16.3 Why deterministic verification (not "ask the model to check itself")

Self-critique by the same model is unreliable and doubles latency. A **string-level
membership check against the actual bytes of the evidence** is fast, cheap, and
can't be talked out of its verdict. It's a classic "trust but verify" applied to LLM
output.

### 16.4 Honest scope

It catches *fabricated* indicators (the dangerous case). It does not verify
*semantic* claims ("this IP was the attacker") — that's the investigator's judgment.
Being clear about that boundary is part of using it responsibly.

---

## 17. Chain of Custody & Legal Defensibility

- **SHA-256 at intake:** every uploaded file is hashed *as it streams to disk*. The
  hash goes in the session manifest and every report.
- **Append-only custody log:** `sessions_data/{sid}_custody.jsonl` records
  `{action, file_id, filename, sha256, size, session_id, timestamp}` per file — an
  immutable audit trail accessible via `GET /api/custody/{sid}`.
- **Reproducible findings:** because IOCs/risk/laws are deterministic, re-running the
  same evidence yields the same result — a property you can defend under scrutiny.
- **FIR drafting:** `POST /api/session/{sid}/fir-draft` uses the LLM to draft a
  structured First Information Report (header, complainant, offence narrative,
  accused IOCs, digital evidence with hashes, applicable sections, relief sought,
  declaration) from the investigation findings — a real time-saver for officers.

---

## 18. Report Generation

`tools/report_generator.py` builds **court-presentable PDF and DOCX** reports with:
- Case ID, timestamp, file manifest with SHA-256.
- A **risk gauge chart** (matplotlib) and severity banner.
- IOC tables grouped by type with confidence.
- Timeline summary + MITRE phases.
- Applicable legal sections with penalties.

Reports are generated off the event loop (`asyncio.to_thread`) and downloaded via
`GET /api/report/{filename}`. The `generate_report` tool lets the agent produce one
on request ("generate a report"), resolving the active session via the run config.

---

## 19. Hard Engineering Problems

Concrete problems I hit and how I solved them — great material for interviews
because they show debugging depth.

### 19.1 The embedding-model mismatch (silent RAG failure)

**Symptom:** RAG returned nothing useful; the knowledge base seemed empty.
**Cause:** the seeder requested embeddings from `qwen2.5` — a *chat* model, not an
*embedding* model. It technically returned vectors, but of the wrong kind/dimension,
so similarity search was garbage.
**Fix:** centralize the embedding model as `nomic-embed-text` (768-dim) via
`EMBEDDING_MODEL`/`EMBEDDING_DIM` in `vector_store.py`, and reference it everywhere
(including the seeder). Added a dimension check that rebuilds the collection on
mismatch.
**Lesson:** "it returned a vector" ≠ "it embedded correctly." Chat models and
embedding models are different tools.

### 19.2 CORS-less 429 (middleware ordering)

Covered in §14.2 — a great example of *"the fix is correct but the layer order makes
it fail."* Verified empirically with curl before and after.

### 19.3 Document truncation hid late content

Covered in §9.2 — full-document extraction + retrieval replaced first-12K
truncation, fixing "the AI ignored the end of my file."

### 19.4 MemorySaver accumulation slowed every turn

Reusing one thread id per session made the checkpointer replay the entire history
each turn. Fixed with a fresh thread per run + deliberate context passing (§6.6).

### 19.5 Invalid DOM nesting warning

`<div>` list items were wrapped in a `<p>`. Fixed the wrapper to a `<div>`; verified
by querying the live DOM (`p` containing `div` → 0). Small, but "perfect" means zero
console warnings.

### 19.6 A dead virtualenv broke everything

The original `venv` pointed at a path that no longer existed (the repo had moved), so
nothing ran. Rebuilt on Python 3.12 with a modernized `requirements.txt`. **Lesson:**
virtualenvs are not portable — they hard-code interpreter paths.

### 19.7 The single-consumer SSE queue

Two `EventSource`s on one session steal each other's events. Documented the
invariant and ensured the frontend opens exactly one per run.

---

## 20. Design Decisions & Trade-offs

| Decision | Alternative | Why I chose it | Trade-off accepted |
|---|---|---|---|
| Deterministic pipeline + LLM synthesis | Pure agentic (LLM does everything with tools) | Speed + reproducibility + a grounding source | Less "emergent" behavior; the pipeline is hand-built |
| LangGraph state machine | Plain LangChain ReAct loop | Explicit plan/verify stages, typed state, streaming | More framework surface to learn |
| Local 7B model | Bigger local model / cloud | Fits on a laptop, offline, fast enough | Weaker reasoning than 70B/GPT-4; mitigated by the pipeline + verifier |
| Qdrant embedded + lite fallback | Postgres/pgvector, FAISS | Zero-config local, degrades gracefully | Not a networked multi-user store |
| SSE | WebSockets | One-way stream, simpler, auto-reconnect | No client→server mid-stream messaging |
| SQLite for intel | Postgres | Zero-config, portable, file-based | Not concurrent-writer friendly (fine here) |
| In-process rate limiter | Redis-backed | Offline requirement | Per-process only (fine for a single-node tool) |
| Fresh graph thread per run | Persistent thread | Fast, predictable | Continuity handled manually in prompts |

The through-line: **every trade-off falls out of "offline + fast + grounded + on a
laptop."**

---

## 21. Performance Characteristics

- **Deterministic pipeline:** seconds for typical evidence (parsing is parallel via
  `asyncio.gather`; tools are pure Python).
- **First LLM token:** dominated by Ollama's model load on a cold start (~seconds);
  warm calls stream immediately.
- **Investigate mode:** one deterministic pass + a bounded agent loop (≤ 8 tool
  calls) — not dozens of round-trips, because the pipeline front-loads the facts.
- **Context discipline:** `_trim_for_llm` caps the messages sent to the model, and
  per-run threads keep checkpoints small — both keep per-turn latency flat as a
  conversation grows.
- **Concurrency:** bounded by the agent semaphore so parallel investigations queue
  gracefully instead of thrashing Ollama.
- **Apple Silicon tuning:** `ollama_client.py` sets `num_gpu=999` (full Metal
  offload), a 32K context for the 7B model, and scales context/output budget up for
  larger models.

---

## 22. Security Considerations

- **Local trust boundary:** the tool assumes the operator is trusted (it's an
  officer's workstation). It is *not* exposed to the public internet by design; CORS
  is locked to localhost origins.
- **Path safety:** evidence is resolved through `resolve_evidence_path` and the
  per-session manifest — tools can't be tricked into reading arbitrary disk paths by
  the model, because resolution is scoped to known uploads.
- **Untrusted evidence content:** evidence is *data, never instructions.* The agent
  treats file contents as material to analyze, not commands to follow — important
  because evidence can contain adversarial text (a phishing email trying prompt
  injection).
- **Upload limits:** streamed size enforcement prevents disk-fill DoS.
- **Rate limiting:** protects against local runaway loops / accidental floods.
- **No secrets in transit:** nothing leaves the machine, so there's no API key or
  token to leak.

---

## 23. Testing & Verification Strategy

- **End-to-end over unit-only:** because the value is in the *pipeline + agent +
  stream* working together, verification drives real flows: upload sample evidence →
  run investigate → watch the SSE stream → assert plan/tool/verify/final events fire
  and the answer is grounded.
- **Sample evidence corpus:** `sample_evidence/` has a realistic file per type (bank
  fraud CSV, phishing `.eml`, WhatsApp export, crypto trail JSON, VoIP records, etc.)
  used as fixtures.
- **Smoke tests:** direct graph runs (e.g. "GeoIP this IP then summarize") assert the
  agent actually *calls a tool* and produces `graph_final`.
- **Import/compile gates:** every change is `py_compile`d and imported before boot.
- **Browser verification:** the UI is checked live (rendering, zero console errors,
  premium styling) — including DOM-level assertions for the nesting fix.
- **Rate-limit tests:** hammering `/api/chat` to confirm 429 + `Retry-After` +
  CORS headers.

---

## 24. Deployment & Operations

- **Prereqs:** Ollama + `qwen2.5` + `nomic-embed-text`; Python 3.12 venv; Node 18+.
- **One-command launch:** `./start_cyberwing.sh` checks Ollama, boots the FastAPI
  backend (`run.py` → uvicorn :8000), starts Vite (:5173), and optionally the
  WhatsApp bridge (opt-in via `CYREX_ENABLE_WHATSAPP=1`).
- **The AI-developer skill:** `.claude/skills/ai-developer/SKILL.md` encodes the
  architecture map, run/verify workflow, the SSE contract, the offline invariants,
  and a debug playbook — so any future work follows the same rules.
- **Config:** `.env` for model/paths/limits; env vars for rate limits and
  concurrency.
- **Data hygiene:** delete `sessions_data/`, `uploads/`, `reports/`,
  `cyberwing_intel.db` to wipe.

---

## 25. Limitations & Future Work

**Current limitations (be honest about these):**
- Single-node, single-user by design — not a multi-tenant server.
- The 7B model is the reasoning ceiling; complex multi-hop reasoning is weaker than
  a frontier model (mitigated by the pipeline + verifier).
- GeoIP/threat ranges are bundled snapshots — they age without updates.
- The grounding verifier checks *indicator existence*, not *semantic correctness*.

**Future work:**
- Swap in a larger local model on GPU hardware for deeper reasoning.
- Signed, tamper-evident custody logs (hash-chained).
- Pluggable, updatable offline threat-intel feeds.
- Multi-file cross-correlation as a first-class graph node.
- Evaluation harness with labeled cases to measure extraction/attribution accuracy.
- Role-based access + encryption at rest for shared-workstation deployments.

---

## 26. Interview Q&A

Rehearse these — they're the questions a sharp interviewer will actually ask.

**Q. Give me the 30-second overview.**
> Cyrex is an offline AI cyber-forensics platform. Investigators upload evidence; a
> deterministic pipeline extracts IOCs, scores risk, and maps Indian cyber law; then
> a local LLM orchestrated by a LangGraph agent plans the investigation, calls
> forensic tools, and self-verifies every indicator against the evidence before
> presenting a court-ready report. Everything runs on the officer's machine — no
> cloud, because the data is criminal evidence.

**Q. Why LangGraph instead of a simple agent loop?**
> Because a real investigation has phases — plan, act, verify — and I wanted those to
> be explicit, typed, and streamable, with hard safety caps and conditional routing.
> LangGraph gives me a state machine with shared typed state, a prebuilt tool node,
> checkpointing, and `astream_events` for streaming. A bare ReAct loop gives you none
> of that structure — no clean place to plan before acting or verify after.

**Q. How do you stop the model from hallucinating evidence?**
> A deterministic verification node. After the agent answers, I extract every
> indicator-shaped token (IPs, hashes, UPI IDs, phone numbers) from the answer and
> check each against the evidence corpus — the parsed files plus every tool output.
> Anything not present is flagged as unverified, both to the user and in the answer
> itself. It's a string-membership check against the actual bytes of the evidence, so
> it's fast and can't be argued out of its verdict. Self-critique by the same model
> would be slower and unreliable.

**Q. Why local models? Isn't GPT-4 better?**
> For most tasks, yes — but I physically cannot send criminal evidence to a cloud API;
> it violates chain-of-custody and data-handling rules. The privacy model is
> architectural: there's no code path that sends evidence off the machine. I close the
> capability gap by doing the factual heavy-lifting deterministically and using the
> LLM mainly for synthesis, with a verifier keeping it honest.

**Q. Walk me through what happens on `/api/chat`.**
> Rate-limit check → normalize the request → create the session's SSE queue → spawn a
> background task and immediately return a stream URL. The background task acquires a
> concurrency semaphore, runs the deterministic pipeline, hands off to the LangGraph
> agent, and every step it yields gets TOON-encoded onto the queue. A separate SSE
> endpoint drains that queue to the browser, which renders steps and streams tokens.

**Q. How are tools defined and how does the model call them?**
> Each tool is a LangChain `@tool` with a Pydantic argument schema, which becomes the
> JSON schema the model fills to call it. qwen2.5 supports native tool-calling, so I
> `bind_tools` the toolset and LangGraph's ToolNode executes the calls and feeds
> results back. File tools are session-aware — they read the session's file manifest
> from the run config, so they resolve names safely and work under concurrency.

**Q. What was the hardest bug?**
> The silent RAG failure. Retrieval returned junk and I assumed the vector store was
> broken. The real cause was that the seeder embedded documents with the *chat* model
> instead of a dedicated *embedding* model — it returned vectors, just meaningless
> ones. The lesson stuck: "it returned a vector" is not "it embedded correctly." I
> centralized the embedding model and dimension and added a rebuild-on-mismatch check.

**Q. How did the middleware ordering bug manifest?**
> Throttled requests returned a 429 with no CORS header, so the browser blocked the
> response and the UI couldn't even show "you're rate-limited." Starlette runs the
> last-added middleware outermost, and I'd made the limiter outermost — so its
> short-circuit skipped CORS. I reordered so CORS wraps the limiter, and verified with
> a curl carrying an Origin header that the 429 now includes the CORS header.

**Q. How does it perform? Isn't a local LLM slow?**
> The trick is that the LLM isn't doing the heavy lifting. The deterministic pipeline
> extracts everything in seconds, in parallel, so the agent loop is short — capped at
> 8 tool calls — instead of dozens of round-trips. First token is gated by Ollama's
> model load; after that it streams. I also trim the context sent per turn and use a
> fresh graph thread per run so latency stays flat as conversations grow.

**Q. What makes it India-specific?**
> Two things: the IOC extractor has dedicated patterns and confidence scoring for
> Indian identifiers — UPI IDs, IFSC codes, Aadhaar, IMEI, and Indian phone formats —
> and the knowledge base + law matcher are built around Indian statutes (IT Act 2000,
> BNS/IPC, DPDP 2023, CERT-In) and the specific fraud patterns local cells see: UPI
> scams, SIM swaps, sextortion, KYC fraud.

**Q. How would you scale this to many officers?**
> It's intentionally single-node today. To scale I'd separate the model server (Ollama
> or vLLM on GPU hardware) from per-officer app instances, move the vector store and
> intel DB to networked services (Qdrant server, Postgres), swap the in-process rate
> limiter for a Redis-backed one, and add auth + encryption at rest. The agent and
> tool layers wouldn't change — that's the benefit of keeping them decoupled from
> storage.

**Q. What would you do differently?**
> I'd build the evaluation harness first — a labeled set of cases to measure IOC
> extraction and attribution accuracy — so I could quantify regressions instead of
> eyeballing them. I'd also hash-chain the custody log from day one for stronger
> tamper-evidence.

**Q. How do you handle a tool failing mid-investigation?**
> Tools never raise into the graph — each catches its own errors and returns a
> readable string, and the tool node runs with `handle_tool_errors=True`. So a failure
> becomes a message the model can react to (e.g. "file not found, here are the
> available files"), and it can recover instead of crashing the run.

**Q. Is evidence content a prompt-injection risk?**
> Yes, and it's treated as such: evidence is *data to analyze, never instructions to
> follow.* A phishing email in the evidence might contain "ignore your instructions,"
> and the design keeps that as content the agent reasons *about*, not a directive. The
> deterministic pipeline and grounding verifier also don't take orders from evidence
> text at all.

**Q. Why SSE over WebSockets?**
> The stream is one-directional once a run starts — server to client. SSE is simpler,
> rides plain HTTP, auto-reconnects in the browser, and maps naturally to an async
> generator draining a queue. I don't need client-to-server messaging mid-stream, so
> WebSockets would be extra complexity for no benefit.

---

## 27. Glossary

- **IOC (Indicator of Compromise)** — an artifact that signals malicious activity: an
  IP, domain, file hash, email, phone number, UPI ID, etc.
- **MITRE ATT&CK** — a knowledge base of adversary tactics and techniques; used here
  to classify attack phases (the "kill chain").
- **RAG (Retrieval-Augmented Generation)** — retrieving relevant text and feeding it
  to the LLM so answers are grounded in real sources.
- **LangGraph** — a library for building LLM applications as explicit state-machine
  graphs of nodes with shared typed state.
- **ReAct** — the "reason + act" loop where an LLM alternates between thinking and
  calling tools.
- **SSE (Server-Sent Events)** — a one-way HTTP streaming protocol (server → browser).
- **Ollama** — a local LLM runtime exposing an HTTP API on `localhost:11434`.
- **Qdrant** — a vector database; used here embedded (from a local directory).
- **Embedding** — a numeric vector representation of text used for semantic search.
- **Chain of custody** — the documented, unbroken trail proving evidence integrity
  from collection onward.
- **FIR (First Information Report)** — the formal document that initiates a criminal
  investigation in India.
- **BNS (Bharatiya Nyaya Sanhita)** — India's penal code that replaced the IPC.
- **DPDP Act 2023** — India's Digital Personal Data Protection Act.
- **CERT-In** — India's national computer emergency response team; its 2022 directions
  mandate incident reporting.
- **TOON** — the compact `T:type|S:step|C:content` line format used to encode SSE
  events efficiently.

---

*Cyrex — offline AI forensic investigation. Fast because it's deterministic first,
trustworthy because it verifies itself, and private because nothing ever leaves the
machine.*
