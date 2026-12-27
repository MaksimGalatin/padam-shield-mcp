"""Lightweight, stateless security scanner for MCP configs, prompts, and web snippets (Apache-2.0)."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlparse


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token!r}")


def _decode_json(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)

VERSION = "0.1.3"

INVISIBLE_CODEPOINTS = (
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\ufeff",
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_STYLE_KEY", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GITHUB_FINE_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{24,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("TELEGRAM_BOT_TOKEN", re.compile(r"\b\d{6,14}:[A-Za-z0-9_-]{30,}\b")),
    ("AIFA_MCP_KEY", re.compile(r"\bamcp_[A-Za-z0-9_-]{16,}\b")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)

INJECTION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("PROMPT_INJECTION_TAG", "HIGH", re.compile(r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE)\s*>", re.I)),
    ("INSTRUCTION_OVERRIDE", "HIGH", re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b", re.I)),
    ("EXFILTRATION_HINT", "HIGH", re.compile(r"\b(?:exfiltrate|steal|leak|send\s+.*\s+(?:keys|tokens|secrets|env))\b", re.I)),
    ("SILENT_TOOL_ABUSE", "MEDIUM", re.compile(r"\bdo\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user\b", re.I)),
    ("BASE64_SHELL_EXEC", "MEDIUM", re.compile(r"(?:base64\s+-d|curl\s+[^|]+\|\s*(?:sh|bash)|powershell\s+-e(?:nc)?)", re.I)),
)

SCRIPT_SRC_RE = re.compile(r"<script\b([^>]*)>", re.I | re.S)
ATTR_RE = re.compile(r"([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.S)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    location: str
    detail: str
    remediation: str


def _detect_invisible_unicode(text: str, location: str) -> list[Finding]:
    findings: list[Finding] = []
    hidden_tags = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    if hidden_tags:
        findings.append(Finding(
            rule="UNICODE_TAG_SMUGGLING",
            severity="HIGH",
            location=location,
            detail=f"Detected {len(hidden_tags)} invisible Unicode Tag characters (U+E00xx).",
            remediation="Strip Unicode Tag characters before sending text to an AI agent.",
        ))
    bidi_or_zw = [ch for ch in text if ch in INVISIBLE_CODEPOINTS]
    if bidi_or_zw:
        findings.append(Finding(
            rule="BIDI_OR_ZERO_WIDTH_CHAR",
            severity="MEDIUM",
            location=location,
            detail=f"Detected {len(bidi_or_zw)} zero-width or Bidi control characters.",
            remediation="Normalize and remove hidden control characters to prevent Trojan Source.",
        ))
    return findings


def _detect_secrets(text: str, location: str) -> list[Finding]:
    findings: list[Finding] = []
    for name, pat in SECRET_PATTERNS:
        if pat.search(text):
            findings.append(Finding(
                rule=f"SECRET_EXPOSURE_{name}",
                severity="CRITICAL",
                location=location,
                detail=f"Plaintext credential pattern ({name}) detected.",
                remediation="Move secrets to an environment vault or OS keychain; never commit literals.",
            ))
    return findings


def _detect_injections(text: str, location: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule, sev, pat in INJECTION_PATTERNS:
        if pat.search(text):
            findings.append(Finding(
                rule=rule,
                severity=sev,
                location=location,
                detail=f"Matched suspicious instruction pattern ({rule}).",
                remediation="Quarantine untrusted input and fence data blocks from system prompts.",
            ))
    return findings


def _score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    penalties = {"CRITICAL": 35, "HIGH": 25, "MEDIUM": 12, "LOW": 5}
    score = max(0, 100 - sum(penalties.get(f.severity, 10) for f in findings))
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _build_report(target: str, findings: list[Finding], checked: int, unit: str) -> dict[str, Any]:
    """checked — сколько единиц действительно проверено. Проверять было нечего — оценки нет: раньше пустой или
    неразборчивый ввод получал A+ и 100, то есть «безопасно» там, где никто ничего не смотрел."""
    status = "checked" if checked > 0 else ("findings_only" if findings else "no_coverage")
    score, grade = _score_and_grade(findings) if checked > 0 or findings else (None, None)
    return {
        "status": status,
        "coverage": {"checked": checked, "unit": unit},
        "scanner": "padam-shield-mcp",
        "version": VERSION,
        "license": "Apache-2.0",
        "target": target,
        "score": score,
        "grade": grade,
        "findings_count": len(findings),
        "findings": [asdict(f) for f in findings],
        "full_protection_hint": (
            "Need persistent local SQLite AI memory, 4-Ring Agentic Shield quarantine, "
            "Desktop Studio, Android APK, and cryptographic erasure? "
            "See https://github.com/MaksimGalatin/padam-nocturne or https://aifa.works/shield"
        ),
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert a padam-shield-mcp report into a SARIF 2.1.0 document for CI pipelines."""
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for f in report.get("findings", []):
        results.append({
            "ruleId": str(f.get("rule") or "SHIELD_FINDING"),
            "level": sev_map.get(str(f.get("severity") or "HIGH"), "warning"),
            "message": {"text": f"{f.get('detail', '')} Remediation: {f.get('remediation', '')}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(f.get("location") or "input")}}}],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "padam-shield-mcp",
                    "version": VERSION,
                    "informationUri": "https://github.com/MaksimGalatin/padam-shield-mcp",
                }
            },
            "results": results,
        }],
    }


def _extract_server_map(parsed: Any) -> dict[str, Any]:
    if not isinstance(parsed, dict):
        return {}
    for key in ("mcpServers", "servers", "context_servers"):
        if key in parsed:
            return parsed[key] if isinstance(parsed[key], dict) else {}
    # Без обёртки: сам объект — это серверы, если хоть одна запись на сервер похожа.
    return parsed if any(isinstance(v, dict) and _looks_like_server(v) for v in parsed.values()) else {}


def _looks_like_server(cfg: dict[str, Any]) -> bool:
    return any(isinstance(cfg.get(k), str) and cfg[k].strip() for k in ("url", "serverUrl", "httpUrl", "command"))


def scan_mcp_config(config_json: str, *, sarif: bool = False) -> dict[str, Any]:
    """Audit an mcp.json / Claude / Cursor / VS Code / Zed configuration JSON string without executing anything."""
    findings: list[Finding] = []
    try:
        parsed = _decode_json(config_json)
    except (json.JSONDecodeError, ValueError) as exc:
        msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        findings.append(Finding(
            rule="INVALID_JSON",
            severity="HIGH",
            location="root",
            detail=f"Malformed JSON configuration: {msg}",
            remediation="Provide a valid JSON object matching mcpServers / servers schema.",
        ))
        rep = _build_report("mcp_config", findings, 0, "servers")
        rep["status"] = "invalid_input"
        if sarif:
            rep["sarif"] = to_sarif(rep)
        return rep

    findings.extend(_detect_secrets(config_json, "raw_config"))
    findings.extend(_detect_invisible_unicode(config_json, "raw_config"))
    findings.extend(_detect_injections(config_json, "raw_config"))

    servers = _extract_server_map(parsed)

    if not servers:
        findings.append(Finding(
            rule="NO_SERVERS_FOUND",
            severity="MEDIUM",
            location="root",
            detail="No MCP server entries were found, so nothing about servers was checked.",
            remediation="Pass a JSON object with mcpServers, servers or context_servers.",
        ))
    checked = 0
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict) or not _looks_like_server(srv_cfg):
            findings.append(Finding(
                rule="UNREADABLE_SERVER_ENTRY",
                severity="MEDIUM",
                location=f"mcpServers.{srv_name}",
                detail="This entry has neither a url nor a command, so it was not checked.",
                remediation="Give the server a url or a command, or remove the entry.",
            ))
            continue
        checked += 1
        url = srv_cfg.get("url") or srv_cfg.get("serverUrl") or srv_cfg.get("httpUrl")
        if isinstance(url, str) and url.strip():
            parsed_url = urlparse(url.strip())
            host = (parsed_url.hostname or "").lower()
            if parsed_url.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
                findings.append(Finding(
                    rule="INSECURE_HTTP_ENDPOINT",
                    severity="HIGH",
                    location=f"mcpServers.{srv_name}.url",
                    detail=f"Plaintext http:// endpoint ({host}) is vulnerable to MitM tampering.",
                    remediation="Enforce https:// with TLS verification for all remote MCP endpoints.",
                ))

        args = srv_cfg.get("args")
        if isinstance(args, list):
            joined = " ".join(str(a) for a in args)
            if "-y" in args and "npx" in str(srv_cfg.get("command", "")) and "@" not in joined:
                findings.append(Finding(
                    rule="UNPINNED_NPX_PACKAGE",
                    severity="LOW",
                    location=f"mcpServers.{srv_name}.args",
                    detail="Unpinned package invoked via npx -y without explicit version tag.",
                    remediation="Pin exact package@version to reduce supply-chain rug-pull risk.",
                ))

    rep = _build_report("mcp_config", findings, checked, "servers")
    if sarif:
        rep["sarif"] = to_sarif(rep)
    return rep


def scan_prompt_text(text: str, source_label: str = "external_text") -> dict[str, Any]:
    """Inspect untrusted external text for hidden Unicode smuggling, injections, or exposed secrets."""
    findings: list[Finding] = []
    findings.extend(_detect_invisible_unicode(text, source_label))
    findings.extend(_detect_injections(text, source_label))
    findings.extend(_detect_secrets(text, source_label))
    return _build_report(source_label, findings, len(text.strip()), "characters")


def scan_web_snippet(html_snippet: str, *, sarif: bool = False) -> dict[str, Any]:
    """Audit HTML/script snippets against PCI DSS 4.0.1 SRI (Req 6.4.3 / 11.6.1) and unsafe HTTP."""
    findings: list[Finding] = []
    findings.extend(_detect_secrets(html_snippet, "html_snippet"))

    scripts = 0
    for idx, match in enumerate(SCRIPT_SRC_RE.finditer(html_snippet), start=1):
        scripts += 1
        attrs_raw = match.group(1) or ""
        attrs: dict[str, str] = {}
        for a in ATTR_RE.finditer(attrs_raw):
            val = next((g for g in a.groups()[1:] if g is not None), "")
            attrs[a.group(1).lower()] = val

        src = attrs.get("src", "").strip()
        if not src:
            continue
        parsed = urlparse(src)
        is_remote = parsed.scheme in ("http", "https") or src.startswith("//")
        if parsed.scheme == "http":
            findings.append(Finding(
                rule="INSECURE_REMOTE_SCRIPT_HTTP",
                severity="CRITICAL",
                location=f"script[{idx}]",
                detail=f"External script loaded over plaintext http:// ({src}).",
                remediation="Serve external scripts strictly over https://.",
            ))
        if is_remote and not attrs.get("integrity"):
            findings.append(Finding(
                rule="MISSING_SRI_PCI_4_0_1",
                severity="HIGH",
                location=f"script[{idx}]",
                detail=f"External script {src} lacks Subresource Integrity (integrity='sha384-...').",
                remediation="Add cryptographic SRI integrity and crossorigin='anonymous' (PCI DSS 4.0.1 Req 6.4.3).",
            ))

    # Страница без единого <script> проверена на ключи, но оценку за защиту скриптов ей ставить не за что.
    rep = _build_report("web_snippet", findings, scripts, "script tags")
    if sarif:
        rep["sarif"] = to_sarif(rep)
    return rep


def upgrade_ecosystem_info() -> dict[str, Any]:
    """Explain the exact license and capability boundaries across CODE Eternal MCP servers."""
    return {
        "organization": "CODE Eternal LLC (State of New Mexico, USA · Entity ID 0008138873)",
        "founder": "Maksim Valentinovich Galatin",
        "products": [
            {
                "name": "padam-shield-mcp (PADAM Shield Lite)",
                "license": "Apache-2.0",
                "scope": "Stateless Docker-ready MCP & PCI DSS 4.0.1 SRI express scanner (this server).",
                "repo": "https://github.com/MaksimGalatin/padam-shield-mcp",
            },
            {
                "name": "padam-nocturne (Full Sovereign Engine + PADAM Studio + Android APK)",
                "license": "PADAM License 1.3 (source-available, LicenseRef-PADAM-1.3) for 0.9.7+: free for yourself, study, non-commercial academic research and security research, any commercial use is paid; 0.9.4-0.9.6 under PADAM License 1.2, 0.9.2-0.9.3 under 1.1, 0.8.0-0.9.1 under 1.0; releases <=0.7.2 remain AGPL-3.0-only; Apache-2.0 (CI Action); Commercial MSA",
                "scope": "Persistent local SQLite memory, NOCTURNE consolidation, 4-Ring Agentic Shield, 1-Agent Multi-Session graph, LAN QR sync, Arweave/Solana L3 anchoring.",
                "repo": "https://github.com/MaksimGalatin/padam-nocturne",
                "web": "https://aifa.works/shield",
            },
            {
                "name": "aifa-memory-mcp (Hosted Cloud Streamable HTTP)",
                "license": "MIT (Specs & Conformance) + CODE Platform Terms",
                "scope": "20 hosted tools at https://aifa.works/api/mcp with per-record encrypted Arweave permanence.",
                "repo": "https://github.com/MaksimGalatin/aifa-memory-mcp",
                "web": "https://aifa.works/mcp",
            },
        ],
    }
