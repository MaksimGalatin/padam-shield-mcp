"""PADAM Shield Lite (Apache-2.0): stateless MCP & prompt security scanner."""

from .scanner import (
    VERSION,
    scan_mcp_config,
    scan_prompt_text,
    scan_web_snippet,
    upgrade_ecosystem_info,
)

__all__ = [
    "VERSION",
    "scan_mcp_config",
    "scan_prompt_text",
    "scan_web_snippet",
    "upgrade_ecosystem_info",
]
