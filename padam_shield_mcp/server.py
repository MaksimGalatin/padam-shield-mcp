"""Minimal zero-dependency MCP stdio JSON-RPC 2.0 server for PADAM Shield Lite (Apache-2.0)."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from .scanner import (
    VERSION,
    _decode_json,
    scan_mcp_config,
    scan_prompt_text,
    scan_web_snippet,
    upgrade_ecosystem_info,
)

SERVER_INFO = {
    "name": "padam-shield-mcp",
    "version": VERSION,
}

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
})
MAX_MESSAGE_BYTES = 1024 * 1024  # 1 МиБ — предел входного сообщения без исчерпания памяти
MAX_HEADER_LINES = 32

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
            "(padam-shield-mcp), the full PADAM NOCTURNE local memory engine & Desktop Studio (PADAM License 1.3, source-available, commercial use is paid), "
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
    if not isinstance(msg, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }
    msg_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        if msg_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32602, "message": "Invalid params: object expected"},
        }

    if method == "initialize":
        asked = str(params.get("protocolVersion") or "").strip()
        negotiated = asked if asked in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": negotiated,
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


def _read_bounded_bytes_line(stdin_bin: BinaryIO, limit: int = MAX_MESSAGE_BYTES) -> tuple[bytes, bool]:
    """Читает строку до limit байт без неограниченного роста памяти; лишнее до '\n' сбрасывает."""
    line = stdin_bin.readline(limit + 1)
    if not line:
        return b"", False
    if len(line) > limit:
        tail = line
        while tail and not tail.endswith(b"\n"):
            tail = stdin_bin.readline(65536)
        return line[:limit], True
    return line, False


def _read_exact_bytes(stdin_bin: BinaryIO, length: int) -> bytes:
    """Читает ровно length байт из бинарного потока, даже если поток отдаёт данные частями."""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        part = stdin_bin.read(min(remaining, 65536))
        if not part:
            break
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _discard_bytes(stdin_bin: BinaryIO, length: int) -> None:
    """Пропускает лишнее тело кадра при известной длине, чтобы сохранить синхронизацию потока."""
    remaining = length
    while remaining > 0:
        part = stdin_bin.read(min(remaining, 65536))
        if not part:
            break
        remaining -= len(part)


def _rpc_error_envelope(code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}}


def _read_framed_messages(stdin_bin: BinaryIO):
    """Yield parsed JSON objects (or structured error envelopes) from bounded stdio frames."""
    while True:
        line, too_large = _read_bounded_bytes_line(stdin_bin)
        if not line:
            break
        if too_large:
            yield {"__rpc_error__": _rpc_error_envelope(-32600, f"Message exceeds {MAX_MESSAGE_BYTES} bytes")}
            continue
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            raw_len = stripped.split(b":", 1)[1].strip()
            for _ in range(MAX_HEADER_LINES):
                hdr, hdr_too_large = _read_bounded_bytes_line(stdin_bin, 8192)
                if hdr_too_large or not hdr or hdr in (b"\r\n", b"\n"):
                    break
            try:
                length = int(raw_len)
            except ValueError:
                yield {"__rpc_error__": _rpc_error_envelope(-32600, "Invalid Content-Length header")}
                continue
            if length < 0:
                yield {"__rpc_error__": _rpc_error_envelope(-32600, "Negative Content-Length header")}
                continue
            if length > MAX_MESSAGE_BYTES:
                _discard_bytes(stdin_bin, length)
                yield {"__rpc_error__": _rpc_error_envelope(-32600, f"Message exceeds {MAX_MESSAGE_BYTES} bytes")}
                continue
            payload = _read_exact_bytes(stdin_bin, length)
            if len(payload) < length:
                break
            try:
                yield _decode_json(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                yield {"__rpc_error__": _rpc_error_envelope(-32700, "Parse error")}
        else:
            try:
                yield _decode_json(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                yield {"__rpc_error__": _rpc_error_envelope(-32700, "Parse error")}


def main() -> None:
    stdin_bin = sys.stdin.buffer
    stdout_bin = sys.stdout.buffer
    for msg in _read_framed_messages(stdin_bin):
        if isinstance(msg, dict) and "__rpc_error__" in msg:
            resp = msg["__rpc_error__"]
        else:
            resp = handle_message(msg)
        if resp is not None:
            out = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
            stdout_bin.write(out)
            stdout_bin.flush()


if __name__ == "__main__":
    main()
