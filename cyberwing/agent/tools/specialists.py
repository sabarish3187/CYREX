"""Specialist tools — the deep forensic toolkit, never bound to the main agent.

These are reached only through `dispatch_specialist` (core.py). They are grouped
into domains; the dispatcher binds only one domain's 2-4 tools at a time, in an
isolated context, so the main agent never pays the tool-selection tax for them.

`ASK_TOOLS` is the one exception: a small conversational subset bound directly in
ask mode, where there is no evidence pipeline and latency matters more than depth.
"""
import json
from typing import Any, Optional

from langchain_core.runnables.config import RunnableConfig
from langchain_core.tools import tool
from pydantic import BaseModel, Field

from agent.tools._shared import available_files_hint, resolve_manifest_file

# Deterministic forensic tools (pure Python)
from tools.geo_ip import get_geo_info as _get_geo_info
from tools.ioc_extractor import extract_iocs as _extract_iocs
from tools.law_matcher import match_laws as _match_laws
from tools.risk_scorer import score_risk as _score_risk
from tools.timeline_builder import build_timeline as _build_timeline


# ── Schemas ──────────────────────────────────────────────────
class FileArg(BaseModel):
    file_name: str = Field(description="Name of an uploaded evidence file (as shown by list_evidence_files).")

class TextArg(BaseModel):
    text: str = Field(description="A block of text to scan.")

class IpArg(BaseModel):
    ip: str = Field(description="A single IPv4/IPv6 address.")

class IocArg(BaseModel):
    ioc_value: str = Field(description="One indicator value (IP, phone, UPI ID, hash, domain, or email).")

class FindingsArg(BaseModel):
    findings: Any = Field(description="Findings dict to score or map to law.")

class EventsArg(BaseModel):
    events: Any = Field(description="List of timestamped events.")


# ── Network / email / malware specialists ────────────────────
@tool("analyze_email", args_schema=FileArg)
def analyze_email(file_name: str, config: RunnableConfig) -> str:
    """Forensic .eml analysis: headers, received chain, originating IPs, and SPF/DKIM/reply-to spoofing signals."""
    try:
        from tools.eml_reader import read_eml
        p = resolve_manifest_file(file_name, config)
        if not p:
            return f"File not found: {file_name}. Available: {available_files_hint(config)}"
        return json.dumps(read_eml(str(p)), indent=2, default=str)[:8000]
    except Exception as e:
        return f"Error analyzing email: {e}"

@tool("analyze_pcap", args_schema=FileArg)
def analyze_pcap(file_name: str, config: RunnableConfig) -> str:
    """Network capture (.pcap) analysis: conversations, protocols, ports, and volume anomalies."""
    try:
        from tools.pcap_analyzer import analyze_pcap as _pcap
        p = resolve_manifest_file(file_name, config)
        if not p:
            return f"File not found: {file_name}. Available: {available_files_hint(config)}"
        return json.dumps(_pcap(str(p)), indent=2, default=str)[:8000]
    except Exception as e:
        return f"Error analyzing PCAP: {e}"

@tool("scan_malware", args_schema=FileArg)
def scan_malware(file_name: str, config: RunnableConfig) -> str:
    """Binary/document threat scan: entropy, magic-byte mismatch, embedded patterns, Office macros, ClamAV/YARA."""
    try:
        from tools.malware_scanner import scan_file
        p = resolve_manifest_file(file_name, config)
        if not p:
            return f"File not found: {file_name}. Available: {available_files_hint(config)}"
        return json.dumps(scan_file(str(p)), indent=2, default=str)[:8000]
    except Exception as e:
        return f"Error scanning file: {e}"

@tool("geo_ip", args_schema=IpArg)
def geo_ip(ip: str) -> str:
    """Offline attribution for ONE IP address: country/ISP lead plus Tor-exit / bulletproof-host / nation-state flags."""
    try:
        return json.dumps(_get_geo_info(ip), indent=2, default=str)
    except Exception as e:
        return f"Error retrieving geo info: {e}"

@tool("threat_intel_lookup", args_schema=IocArg)
def threat_intel_lookup(ioc_value: str) -> str:
    """Check ONE indicator against the officer watchlist and all past cases — surfaces repeat offenders across investigations."""
    try:
        from tools.threat_intel import check_watchlist, find_related_cases
        val = str(ioc_value or "").strip()
        if not val:
            return "No IOC value provided."
        hits = check_watchlist([val])
        lines: list[str] = []
        if hits.get(val):
            h = hits[val]
            lines.append(f"WATCHLIST HIT: {val} — {h.get('label','flagged')} [{h.get('severity','HIGH')}] case={h.get('case_id','')}")
        else:
            lines.append(f"Not on officer watchlist: {val}")
        related = find_related_cases([{"value": val, "type": "unknown"}])
        if related:
            lines.append(f"Seen in {len(related)} past case(s):")
            for r in related[:5]:
                lines.append(f"  - session {str(r.get('session_id',''))[:8]}… matched {r.get('matched_ioc', val)}")
        else:
            lines.append("No prior cases contain this IOC.")
        return "\n".join(lines)
    except Exception as e:
        return f"Error in threat intel lookup: {e}"

@tool("extract_iocs", args_schema=TextArg)
def extract_iocs(text: str) -> str:
    """Extract indicators (IPs, hashes, emails, UPI IDs, Indian phone numbers) from a raw TEXT block you already have in hand."""
    try:
        return json.dumps(_extract_iocs(text), indent=2, default=str)
    except Exception as e:
        return f"Error extracting IOCs: {e}"


# ── Correlation / scoring specialists ────────────────────────
@tool("build_timeline", args_schema=EventsArg)
def build_timeline(events: Any) -> str:
    """Build a chronological attack timeline and classify MITRE ATT&CK phases from a list of events."""
    try:
        return json.dumps(_build_timeline(events), indent=2, default=str)
    except Exception as e:
        return f"Error building timeline: {e}"

@tool("score_risk", args_schema=FindingsArg)
def score_risk(findings: Any) -> str:
    """Compute the deterministic 0-100 risk score and severity from a findings dict."""
    try:
        r = _score_risk(findings)
        return f"Risk {r.get('score',0)}/100 — {r.get('severity','?')}\n" + "\n".join(f"• {b}" for b in r.get("breakdown", []))
    except Exception as e:
        return f"Error scoring risk: {e}"

@tool("match_laws", args_schema=FindingsArg)
def match_laws(findings: Any) -> str:
    """Map findings to applicable Indian cyber law (IT Act / BNS / DPDP / CERT-In) with sections and penalties."""
    try:
        r = _match_laws(findings)
        return "Applicable law:\n" + "\n".join(f"• {law.get('title','')}: {law.get('description','')}" for law in r.get("applicable_laws", []))
    except Exception as e:
        return f"Error matching laws: {e}"

@tool("parse_logs", args_schema=FileArg)
def parse_logs(file_name: str, config: RunnableConfig) -> str:
    """Parse a log file (syslog / apache / Windows events) into structured security events."""
    try:
        from tools.log_parser import get_summary_for_llm
        from tools.log_parser import parse_logs as _parse
        p = resolve_manifest_file(file_name, config)
        if not p:
            return f"File not found: {file_name}. Available: {available_files_hint(config)}"
        res = _parse(str(p))
        return get_summary_for_llm(res) if isinstance(res, dict) else str(res)
    except Exception as e:
        return f"Error parsing logs: {e}"

@tool("read_csv", args_schema=FileArg)
def read_csv(file_name: str, config: RunnableConfig) -> str:
    """Read + analyze a CSV of transactions or network traffic (rows, columns, anomalies)."""
    try:
        from tools.csv_reader import read_csv as _csv
        p = resolve_manifest_file(file_name, config)
        if not p:
            return f"File not found: {file_name}. Available: {available_files_hint(config)}"
        return json.dumps(_csv(str(p)), indent=2, default=str)[:8000]
    except Exception as e:
        return f"Error reading CSV: {e}"

@tool("read_pdf", args_schema=FileArg)
def read_pdf(file_name: str, config: RunnableConfig) -> str:
    """Extract text from a PDF document."""
    try:
        from tools.pdf_reader import read_pdf as _pdf
        p = resolve_manifest_file(file_name, config)
        if not p:
            return f"File not found: {file_name}. Available: {available_files_hint(config)}"
        return json.dumps(_pdf(str(p)), indent=2, default=str)[:8000]
    except Exception as e:
        return f"Error reading PDF: {e}"


class ReportArg(BaseModel):
    report_title: Optional[str] = Field(default="Cyber Investigation Report", description="Optional report title.")

@tool("generate_report", args_schema=ReportArg)
def generate_report(report_title: str, config: RunnableConfig) -> str:
    """Generate the PDF + DOCX forensic report from the current session context."""
    try:
        from agent.session_manager import get_session
        from agent.tools._shared import session_id as _sid
        from tools.report_generator import generate_report as _gen
        sid = _sid(config)
        ctx = get_session(sid)
        if not ctx:
            return "Error generating report: no active session context."
        r = _gen(ctx)
        return f"Report generated. PDF: {r.get('pdf_filename','N/A')} | DOCX: {r.get('docx_filename','N/A')} | ID: {r.get('report_id')}"
    except Exception as e:
        return f"Error generating report: {e}"


# ── Domain registry — dispatch binds only one domain's tools ──
# Each domain lists the 2-4 tools relevant to it. No domain exceeds 4.
SPECIALIST_DOMAINS: dict[str, list] = {
    "email":     [analyze_email, geo_ip, threat_intel_lookup],
    "network":   [analyze_pcap, geo_ip, threat_intel_lookup],
    "malware":   [scan_malware, extract_iocs],
    "logs":      [parse_logs, build_timeline, extract_iocs],
    "financial": [read_csv, extract_iocs, threat_intel_lookup],
    "document":  [read_pdf, extract_iocs],
    "attribution": [geo_ip, threat_intel_lookup],
    "scoring":   [score_risk, match_laws, build_timeline],
    "report":    [generate_report],
}

ALL_SPECIALISTS = [
    analyze_email, analyze_pcap, scan_malware, geo_ip, threat_intel_lookup,
    extract_iocs, build_timeline, score_risk, match_laws, parse_logs,
    read_csv, read_pdf, generate_report,
]

# Conversational subset bound directly in ask mode (no pipeline, latency-sensitive).
ASK_TOOLS = [threat_intel_lookup, geo_ip, extract_iocs]
