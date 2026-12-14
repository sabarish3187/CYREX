"""Tiered agent tool layer (WP5).

Local models select the wrong tool once the bound set exceeds ~5-6 options
(diagnosis D1). So the model is only ever bound to a small **core** toolset;
everything else is a **specialist** reached through `dispatch_specialist`, which
runs in an isolated context and returns a compact result.

- `core.py`        — the ≤6 tools bound to the planner/agent.
- `specialists.py` — the deep forensic tools, never bound directly.
- `dispatch.py`    — routes a task to the right specialist domain in isolation.
"""
from agent.tools.core import CORE_TOOLS
from agent.tools.specialists import ALL_SPECIALISTS, ASK_TOOLS

# Every tool the main graph's ToolNode may need to execute (core + ask-mode set).
_seen: set = set()
MAIN_TOOLS = []
for _t in [*CORE_TOOLS, *ASK_TOOLS]:
    if _t.name not in _seen:
        _seen.add(_t.name)
        MAIN_TOOLS.append(_t)

__all__ = ["CORE_TOOLS", "ASK_TOOLS", "ALL_SPECIALISTS", "MAIN_TOOLS"]
