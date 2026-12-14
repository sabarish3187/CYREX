"""WP0 smoke tests — the modules load and the deterministic core produces facts."""
import importlib

import pytest


@pytest.mark.parametrize("module", [
    "api.main",
    "agent.graph",
    "agent.graph_runner",
    "agent.tool_registry",
    "agent.fast_pipeline",
    "tools.ioc_extractor",
    "tools.risk_scorer",
    "tools.law_matcher",
    "api.rate_limit",
])
def test_module_imports(module):
    assert importlib.import_module(module) is not None


def test_ioc_extractor_finds_indian_patterns():
    from tools.ioc_extractor import extract_iocs
    r = extract_iocs("Pay 9876543210 or fraud@paytm from IP 45.12.34.56")
    types = {i["type"] for i in r["iocs"]}
    assert "phone_india" in types
    assert "upi_id" in types
    assert any(t in types for t in ("ipv4", "ip", "ip_address"))


def test_core_toolset_within_local_model_limit():
    """Invariant from D1/WP5: no LLM-calling node may bind more than 6 tools."""
    from agent import tool_registry
    core = getattr(tool_registry, "CORE_TOOLS", None) or tool_registry.ASK_TOOLS
    assert len(core) <= 6, f"core toolset has {len(core)} tools (max 6 for a local model)"
