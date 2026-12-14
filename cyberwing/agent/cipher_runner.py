import os
import json
import datetime
from typing import Generator
from collections import defaultdict
from agent.cipher_agent import CIPHERAgent

def run_agent(
    user_message: str,
    session_context: dict,
    uploaded_files: list[dict]
) -> Generator[dict, None, None]:
    """
    Generator interface expected by the SSE streaming in `api/main.py`.
    Integrates the Live Dashboard streaming updates and exact Qwen 2.5 text streaming.
    """
    case_id = f"CW-{datetime.datetime.now().strftime('%Y%m%d-%H%M')}"
    agent = CIPHERAgent(case_id=case_id)

    yield {
        "type": "think",
        "content": "Initializing CIPHER v2 Engine. Checking evidence files...",
        "step": 0
    }

    if not uploaded_files:
        yield {
            "type": "final",
            "content": "No files uploaded to analyze.",
            "step": 1
        }
        return

    step_count = 1
    total_events = 0
    total_iocs_found = 0
    max_risk_score = 0
    max_risk_severity = "LOW"
    all_brute_ips = defaultdict(int)

    # 1. Python Data Ingestion
    for f in uploaded_files:
        yield {
            "type": "act",
            "content": f"Python → extract_text(path=\"{f['name']}\")",
            "step": step_count
        }
        step_count += 1

        path = f["path"].replace("\\", "/")
        try:
            log_findings, ip_rep = agent.ingest_file(path)
            
            # Aggregate stats for the exact string formats the UI expects
            events_in_file = sum(log_findings.get("ips", {}).values()) + log_findings.get("failed_logins", 0)
            total_events += events_in_file
            
            iocs = len(log_findings.get("suspicious_keywords", [])) + len(log_findings.get("ips", {}))
            total_iocs_found += iocs
            
            risk = log_findings.get("threat_score", 0)
            if risk > max_risk_score:
                max_risk_score = risk
                max_risk_severity = log_findings.get("threat_level", "LOW")
            
            # Extract brute force IPs for the UI format
            for ip, count in log_findings.get("ips", {}).items():
                if log_findings.get("failed_logins", 0) > 0: # Assume failed logins imply these IPs
                    all_brute_ips[ip] += count
            
            # Formatting the UI Dashboard observer output
            brute_str = "{" + ", ".join([f"'{ip}': {c}" for ip, c in sorted(all_brute_ips.items(), key=lambda x: -x[1])[:5]]) + "}"
            
            obs_msg = f"""
Extracted Entities & Stats from {f['name']}:
Total events: {total_events}
IOCs found: {total_iocs_found}
Risk Score: {max_risk_score}/100 — {max_risk_severity}
BRUTE FORCE IPs: {brute_str}
            """.strip()

            yield {
                "type": "observe",
                "content": obs_msg,
                "step": step_count
            }
            step_count += 1
        
        except Exception as e:
            import traceback
            traceback.print_exc()
            yield {
                "type": "observe",
                "content": f"Failed to parse {f['name']}: {e}",
                "step": step_count
            }
            step_count += 1

    # 2. Call Ollama with Streaming
    yield {
        "type": "think",
        "content": "Python engine complete. Handing clean brief to qwen2.5 for narrative generation...",
        "step": step_count
    }
    step_count += 1

    stream = agent.ask_stream(question=user_message, mode="report")
    
    full_response = ""
    chunk_buffer = ""
    # We yield 'think' chunks to simulate live typing so the UI updates natively,
    # before finishing with the 'final' type. Update UI less frequently to prevent freeze.
    for chunk in stream:
        content = chunk['message']['content']
        full_response += content
        chunk_buffer += content
        
        # As per user request, send every ~60 bytes to ensure smooth UI but low lag
        if len(chunk_buffer) >= 60:
            yield {
                "type": "stream_chunk",
                "content": full_response,
                "step": step_count
            }
            chunk_buffer = ""

    # AUTOMATIC REPORT GENERATION
    yield {
        "type": "act",
        "content": "Python → generate_report(current_findings)",
        "step": step_count + 1
    }
    
    try:
        from tools.report_generator import generate_report
        # Fake minimum report payload required by existing tool
        report_data = {
            "case_id": case_id,
            "iocs": [],
            "timeline": {},
            "risk_score": {"score": max_risk_score, "severity": max_risk_severity},
            "legal_refs": [],
            "summary": full_response,
            "files_analyzed": [f["name"] for f in uploaded_files],
            "session_context": session_context,
        }
        report_result = generate_report(report_data)
        session_context["report_paths"] = report_result
        yield {
            "type": "observe",
            "content": f"Report generated!\nPDF: {report_result.get('pdf_filename', 'N/A')}\nDOCX: {report_result.get('docx_filename', 'N/A')}",
            "step": step_count + 2
        }
    except Exception as e:
        import traceback
        traceback.print_exc()
        yield {"type": "observe", "content": f"Report generation skipped/error: {e}", "step": step_count + 2}

    # Ensure the final answer ALWAYS gets yielded even if report fails
    session_context["previous_findings"] = full_response
    yield {
        "type": "final",
        "content": full_response,
        "step": step_count + 3
    }
