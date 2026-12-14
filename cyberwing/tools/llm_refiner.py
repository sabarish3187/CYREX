"""
LLM Refinement Layer for Forensic Tools.
Uses fast local LLM (Qwen 2.5) to sanitize noisy tool outputs.
"""
import json
import asyncio
from typing import List, Dict, Any
from llm.ollama_client import achat

REFINER_PROMPT = """You are a forensic data refiner for Cyrex.
Your job is to take raw output from forensic tools (IOC extractors, timeline builders) and "smarten it up" by removing noise and creating human-readable narratives.

RULES:
1. SANITIZE IOCS: If a domain looks like a generic system domain (e.g., example.com, localhost) or a common false positive (e.g., version numbers that regex caught as IPs), mark them as IGNORE.
2. SMART HEADINGS: Convert generic MITRE phases (e.g., "Execution") into descriptive event titles (e.g., "Remote Command Execution via PHP Shell").
3. NARRATIVE: Turn a list of related events into a single, cohesive sentence.

Input data type: {data_type}
Raw data: {raw_data}

Return your result as a JSON object with these fields:
- "sanitized_iocs": List of only the REAL malicious/suspicious IOCs.
- "smart_heading": A better title for this set of events.
- "narrative": A 1-2 sentence description of what is happening.
"""

async def refine_ioc_list(iocs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Filter out common false positives from the IOC list using LLM reasoning."""
    if not iocs:
        return []
    
    # We only send HIGH/MEDIUM to avoid overloading local LLM with trash
    candidates = [i for i in iocs if i["severity"] in ("HIGH", "CRITICAL", "MEDIUM")]
    if not candidates:
        return iocs

    ioc_cand = candidates[:30]
    prompt = REFINER_PROMPT.format(
        data_type="IOC List",
        raw_data=json.dumps(ioc_cand) # Limit context to avoid lag
    )

    try:
        response = await achat(
            system_prompt="You are a forensic tool output refiner. Output ONLY raw JSON.",
            user_message=f"Refine this IOC list and return JSON:\n{prompt}",
            model_name="qwen2.5"
        )
        
        # Extract JSON from response
        res_json = _extract_json(response)
        if res_json and "sanitized_iocs" in res_json:
            sanitized_vals = [s["value"] for s in res_json["sanitized_iocs"] if isinstance(s, dict) and "value" in s]
            return [i for i in iocs if i["value"] in sanitized_vals or i["severity"] == "LOW"]
    except Exception as e:
        print(f"[REFINER_ERROR] IOC refinement failed: {e}")
    
    return iocs

async def refine_timeline_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Take a cluster of related events and generate a smart narrative/heading."""
    if not events:
        return {"smart_heading": "No Activity", "narrative": "No significant events detected."}

    # Samples for the LLM
    context = []
    ev_sample = events[:20]
    for e in ev_sample:
        m_body = str(e.get("message", ""))
        context.append({
            "ts": e.get("timestamp"),
            "msg": m_body[:200],
            "phase": e.get("mitre_phase"),
            "src": e.get("source_ip")
        })

    prompt = REFINER_PROMPT.format(
        data_type="Timeline Events Cluster",
        raw_data=json.dumps(context)
    )

    try:
        response = await achat(
            system_prompt="You are a forensic timeline refiner. Output ONLY raw JSON.",
            user_message=f"Analyze these events and return JSON with 'smart_heading' and 'narrative':\n{prompt}",
            model_name="qwen2.5"
        )
        
        res_json = _extract_json(response)
        if res_json:
            return {
                "smart_heading": res_json.get("smart_heading", "Suspicious Activity"),
                "narrative": res_json.get("narrative", "Multiple related events detected across the timeline.")
            }
    except Exception as e:
        print(f"[REFINER_ERROR] Timeline refinement failed: {e}")
    
    return {"smart_heading": "Generic Activity", "narrative": "Chronological events detected."}

def _extract_json(text: str) -> Dict[str, Any]:
    """Robustly extract JSON from LLM markdown response."""
    try:
        # Try finding code block
        match = re.search(r'```json\s*(.*?)\s*```', text, re.DOTALL)
        if match:
            return json.loads(match.group(1).strip())
        
        # Try finding bare braces
        match = re.search(r'(\{.*\})', text, re.DOTALL)
        if match:
            return json.loads(match.group(1).strip())
        
        return json.loads(text.strip())
    except (json.JSONDecodeError, AttributeError):
        return {}

import re # Need re for extraction
