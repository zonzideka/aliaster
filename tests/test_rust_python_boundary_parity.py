"""Guard: Python and Rust keep one agent-boundary contract.

The frozen catalog, forbidden payload fields, forbidden tool args, SimpleLogin
relay domains, and leak keywords were hand-copied across the Python package and
the Rust crates. Agents that edit only one side recreate the drift that the
internalization and MCP freezes already paid for (#12, #13, #73, #78 and the
Rust rewrite). This module parses the Rust sources and compares them to the
live Python constants so CI fails with the file that must be updated.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    MAIL_MCP_TOOLS,
    SIMPLELOGIN_RELAY_DOMAINS,
    _LEAK_NEEDLES,
)
from aliaster.mail_contract import FORBIDDEN_AGENT_ARGS

ROOT = Path(__file__).resolve().parents[1]
CORE_AGENT = ROOT / "crates" / "aliaster-core" / "src" / "agent.rs"
CORE_SCRUB = ROOT / "crates" / "aliaster-core" / "src" / "scrub.rs"
MCP_CONTRACT = ROOT / "crates" / "aliaster-mcp" / "src" / "contract.rs"
ENGINE_VERIFY = ROOT / "crates" / "aliaster-engine" / "src" / "verify.rs"


def _rust_string_array(path: Path, name: str) -> tuple[str, ...]:
    text = path.read_text(encoding="utf-8")
    match = re.search(
        rf"(?:pub\s+)?(?:const|static)\s+{name}\s*(?::[^=]+)?=\s*&?\[(.*?)\];",
        text,
        flags=re.S,
    )
    if match is None:
        match = re.search(
            rf"fn\s+{name}\s*\([^)]*\)\s*->\s*&'static\s*\[\s*&'static\s*str\s*\]\s*\{{\s*&?\[(.*?)\]",
            text,
            flags=re.S,
        )
    assert match is not None, (
        f"missing Rust array {name} in {path.relative_to(ROOT)}; "
        f"keep it next to the matching Python constant"
    )
    return tuple(re.findall(r'"([^"]+)"', match.group(1)))


def _rust_enabled_tools_literal(path: Path) -> tuple[str, ...]:
    text = path.read_text(encoding="utf-8")
    match = re.search(
        r'vec!\s*\[\s*"mail\.send_mail",\s*"mail\.reply_thread",\s*'
        r'"mail\.search_mail",\s*"mail\.get_thread",\s*\]',
        text,
        flags=re.S,
    )
    assert match is not None, (
        f"{path.relative_to(ROOT)} must write enabled_tools from the frozen "
        f"four-tool catalog (mail.send_mail, mail.reply_thread, mail.search_mail, "
        f"mail.get_thread), matching aliaster.agent.MAIL_MCP_TOOLS / "
        f"aliaster_mcp::CATALOG"
    )
    return tuple(re.findall(r'"([^"]+)"', match.group(0)))


def test_mail_mcp_catalog_matches_rust() -> None:
    rust_catalog = _rust_string_array(MCP_CONTRACT, "CATALOG")
    assert MAIL_MCP_TOOLS == rust_catalog, (
        "MAIL_MCP_TOOLS and crates/aliaster-mcp/src/contract.rs CATALOG drifted; "
        "update both to the same four tools in the same order"
    )
    assert _rust_enabled_tools_literal(ENGINE_VERIFY) == MAIL_MCP_TOOLS, (
        "crates/aliaster-engine/src/verify.rs enabled_tools drifted from "
        "MAIL_MCP_TOOLS / CATALOG; write the gate from the shared catalog"
    )


def test_agent_forbidden_fields_match_rust() -> None:
    rust_fields = _rust_string_array(CORE_AGENT, "AGENT_FORBIDDEN_FIELDS")
    assert frozenset(AGENT_FORBIDDEN_FIELDS) == frozenset(rust_fields), (
        "AGENT_FORBIDDEN_FIELDS drifted between src/aliaster/agent.py and "
        "crates/aliaster-core/src/agent.rs; sync both sets"
    )


def test_forbidden_agent_args_match_rust() -> None:
    rust_args = _rust_string_array(MCP_CONTRACT, "forbidden_agent_args")
    assert frozenset(FORBIDDEN_AGENT_ARGS) == frozenset(rust_args), (
        "FORBIDDEN_AGENT_ARGS drifted between src/aliaster/mail_contract.py and "
        "crates/aliaster-mcp/src/contract.rs forbidden_agent_args(); sync both sets"
    )


def test_simplelogin_relay_domains_match_rust() -> None:
    rust_domains = _rust_string_array(CORE_SCRUB, "SIMPLELOGIN_RELAY_DOMAINS")
    assert tuple(SIMPLELOGIN_RELAY_DOMAINS) == rust_domains, (
        "SIMPLELOGIN_RELAY_DOMAINS drifted between src/aliaster/agent.py and "
        "crates/aliaster-core/src/scrub.rs; sync both lists in the same order"
    )


def test_leak_keywords_match_rust() -> None:
    rust_keywords = _rust_string_array(CORE_SCRUB, "LEAK_KEYWORDS")
    py_keywords = tuple(
        item for item in _LEAK_NEEDLES if item not in SIMPLELOGIN_RELAY_DOMAINS
    )
    assert py_keywords == rust_keywords, (
        "LEAK_KEYWORDS drifted between src/aliaster/agent.py _LEAK_NEEDLES and "
        "crates/aliaster-core/src/scrub.rs; sync the non-domain needles"
    )


@pytest.mark.parametrize(
    "path",
    [CORE_AGENT, CORE_SCRUB, MCP_CONTRACT, ENGINE_VERIFY],
)
def test_boundary_sources_exist(path: Path) -> None:
    assert path.is_file(), path
