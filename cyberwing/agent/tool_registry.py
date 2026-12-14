"""Compatibility shim over the tiered tool layer (WP5).

The real tools now live in `agent/tools/` (core · specialists · dispatch). This
module keeps the historical import names working:

- `CORE_TOOLS`  — the 5 tools bound to the investigate agent (D1 fix: was 17).
- `ASK_TOOLS`   — the small conversational subset bound in ask mode.
- `MAIN_TOOLS`  — everything the main graph's ToolNode may need to execute.
- `NATIVE_TOOLS`— alias of CORE_TOOLS (legacy name; still ≤6, never 17 again).
- `ALL_SPECIALISTS` — the deep tools, reached only via dispatch_specialist.
"""
from agent.tools import ALL_SPECIALISTS, ASK_TOOLS, CORE_TOOLS, MAIN_TOOLS

# Legacy alias. Kept so older imports don't break, but it is now the CORE set —
# no LLM-calling node may ever bind more than 6 tools (Definition of Done).
NATIVE_TOOLS = CORE_TOOLS

__all__ = [
    "CORE_TOOLS",
    "ASK_TOOLS",
    "MAIN_TOOLS",
    "NATIVE_TOOLS",
    "ALL_SPECIALISTS",
]
