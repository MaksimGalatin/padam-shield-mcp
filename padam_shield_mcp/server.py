"""Minimal zero-dependency MCP stdio JSON-RPC 2.0 server for PADAM Shield Lite (Apache-2.0)."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from .scanner import (
    VERSION,
    scan_mcp_config,
    scan_prompt_text,
    scan_web_snippet,
    upgrade_ecosystem_info,
)

SERVER_INFO = {
    "name": "padam-shield-mcp",
    "version": VERSION,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_mcp_config",
        "description": (
            "Audit an mcp.json or MCP client configuration string for plaintext API keys/secrets, "
            "prompt-injection markers in tool metadata, insecure non-localhost HTTP endpoints, "
            "hidden Unicode tags, and unpinned npx packages. Purely static and stateless."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_json": {
                    "type": "string",
                    "description": "Raw JSON string of an mcp.json or Claude/Cursor/VS Code/Zed MCP configuration.",
                },
                "sarif": {
                    "type": "boolean",
                    "description": "When true, includes a SARIF 2.1.0 report block for CI security gates.",
                },
            },
            "required": ["config_json"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "scan_prompt_text",
        "description": (
            "Scan untrusted external text (web excerpts, emails, PR comments, tool outputs) "
            "for invisible Unicode smuggling (U+E00xx), Bidi Trojan-Source overrides, "
            "prompt-injection directives, and accidental credential leaks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Untrusted text payload to inspect before passing into an AI prompt.",
                },
                "source_label": {
                    "type": "string",
                    "description": "Optional short label identifying the input origin (default: external_text).",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "scan_web_snippet",
        "description": (
            "Audit an HTML snippet or third-party <script> tags against PCI DSS v4.0.1 "
            "Subresource Integrity (Req 6.4.3 / 11.6.1), plaintext http:// script loading, "
            "and exposed secrets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "html_snippet": {
                    "type": "string",
                    "description": "HTML fragment or list of <script> tags to inspect for SRI/TLS hygiene.",
                },
                "sarif": {
                    "type": "boolean",
                    "description": "When true, includes a SARIF 2.1.0 report block for CI security gates.",
                },
            },
            "required": ["html_snippet"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "upgrade_ecosystem_info",
        "description": (
            "Return exact product and license boundaries between this Apache-2.0 stateless scanner "
            "(padam-shield-mcp), the full PADAM NOCTURNE local memory engine & Desktop Studio (PADAM License 1.0, source-available), "
            "and hosted AIfa Memory MCP (cloud, v2.3.0)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic": {
                    "type": "string",
                    "description": "Optional topic filter (e.g., licensing, memory, desktop, cloud).",
                }
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


def _handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "scan_mcp_config":
        result = scan_mcp_config(str(args.get("config_json", "")), sarif=bool(args.get("sarif", False)))
    elif name == "scan_prompt_text":
        result = scan_prompt_text(
            str(args.get("text", "")),
            str(args.get("source_label") or "external_text"),
        )
    elif name == "scan_web_snippet":
        result = scan_web_snippet(str(args.get("html_snippet", "")), sarif=bool(args.get("sarif", False)))
    elif name == "upgrade_ecosystem_info":
        result = upgrade_ecosystem_info()
    else:
        raise KeyError(f"Unknown tool: {name}")

    return {
        "content": [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}],
        "isError": False,
    }


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request/notification dict and return a response or None."""
    msg_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        req_proto = params.get("protocolVersion") or "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": req_proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        try:
            res = _handle_tool_call(tool_name, arguments)
            return {"jsonrpc": "2.0", "id": msg_id, "result": res}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Scanner error: {exc}"}],
                    "isError": True,
                },
            }

    if msg_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_framed_messages(stdin_bin: BinaryIO):
    """Yield parsed JSON objects from either newline-delimited or Content-Length framed stdin."""
    while True:
        line = stdin_bin.readline()
        if not line:
            break
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin_bin.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            payload = stdin_bin.read(length)
            if not payload:
                break
            yield json.loads(payload.decode("utf-8"))
        else:
            yield json.loads(stripped.decode("utf-8"))


def main() -> None:
    stdin_bin = sys.stdin.buffer
    stdout_bin = sys.stdout.buffer
    for msg in _read_framed_messages(stdin_bin):
        resp = handle_message(msg)
        if resp is not None:
            out = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
            stdout_bin.write(out)
            stdout_bin.flush()


if __name__ == "__main__":
    main()
