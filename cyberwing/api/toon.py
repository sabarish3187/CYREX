import json
from typing import Any

def toon_encode(obj: Any) -> str:
    """
    TOON (Typed Object Notation) Encoder
    Compresses standard agent dicts into an ultra-lightweight pipe-separated format for SSE.
    """
    if isinstance(obj, dict) and "type" in obj:
        t = str(obj.get("type", ""))
        s = str(obj.get("step", ""))
        c = str(obj.get("content", ""))
        # Escape pipes and newlines so they don't break the format
        c_escaped = c.replace("|", r"\|").replace("\n", r"\n")
        
        return f"T:{t}|S:{s}|C:{c_escaped}"
        
    # Fallback for complex arrays or objects
    return json.dumps(obj)
