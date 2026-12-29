<p align="center">
  <img src="./icon.svg" alt="PADAM Shield Lite (Apache-2.0)" width="96" height="96" />
</p>

# PADAM Shield Lite (`padam-shield-mcp`)

<!-- mcp-name: io.github.MaksimGalatin/padam-shield-mcp -->

### Lightweight, Stateless, Container-First MCP & Prompt Security Scanner (`Apache-2.0`)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-14B8A6?style=flat-square)](./LICENSE)
[![MaksimGalatin/padam-shield-mcp MCP server](https://glama.ai/mcp/servers/MaksimGalatin/padam-shield-mcp/badges/score.svg)](https://glama.ai/mcp/servers/MaksimGalatin/padam-shield-mcp)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square)](./pyproject.toml)
[![MCP: stdio · 4 tools](https://img.shields.io/badge/MCP-stdio%20%C2%B7%204%20tools-0EA5E9?style=flat-square)](./padam_shield_mcp/server.py)
[![Org](https://img.shields.io/badge/org-CodeOfDigitalEternity-1E293B?style=flat-square)](https://github.com/CodeOfDigitalEternity)

**Languages:** **English** · [Русский](README.ru.md) · [Español](README.es.md) · [中文](README.zh.md)

> ⭐ **If PADAM Shield Lite helps keep your agents safe, please [star this repo](https://github.com/MaksimGalatin/padam-shield-mcp)**: stars help other teams find it.

**`padam-shield-mcp`** is the zero-dependency, **Apache-2.0** security gateway designed for **Docker Desktop MCP Toolkit**, CI/CD sandboxes, and teams that need fast, stateless inspection before adopting full persistent agent memory.

- **0 external Python dependencies** (pure Python stdlib + tiny rootless `Dockerfile`).
- **0 bytes stored, 0 network calls, 0 cloud telemetry** — safe inside strict corporate Docker environments.
- Clean **Open-Core + Apache-2.0 Gateway** architecture by [**CODE Eternal LLC**](https://www.codeofdigitaleternity.com) (New Mexico, Entity ID `0008138873`).

---

## 4 Stateless MCP Tools

| Tool | Purpose | Key Detections |
|---|---|---|
| `scan_mcp_config` | Audits any `mcp.json` / Claude / Cursor JSON config | Plaintext API keys (`sk-`, `ghp_`, `AKIA`, `amcp_`, PEM), `<IMPORTANT>` tool poisoning, non-localhost `http://`, hidden Unicode, unpinned `npx -y` |
| `scan_prompt_text` | Audits untrusted pages, emails, PR comments before LLM ingestion | Unicode Tag smuggling (`U+E00xx`), Bidi/Trojan-Source overrides, instruction overrides, exfiltration hints |
| `scan_web_snippet` | Audits HTML / third-party `<script>` tags | Missing cryptographic SRI (`integrity="sha384-..."` for **PCI DSS 4.0.1 Req 6.4.3 / 11.6.1**), plaintext `http://` scripts |
| `upgrade_ecosystem_info` | Explains capabilities & exact licensing across CODE Eternal servers | Boundaries between Apache-2.0 Lite, the PADAM License 1.3 Full Engine, and MIT/Hosted Cloud MCP |

Every report says what was really checked: `status` and `coverage`. If there was nothing to check, there is no score and no grade.

---

## Ecosystem Matrix (Choose Your Exact Layer)

| Product | License | Role | Link |
|---|---|---|---|
| **PADAM Shield Lite** (`padam-shield-mcp`) | **`Apache-2.0`** | Lightweight stateless Docker/stdio MCP scanner (this repo) | [`MaksimGalatin/padam-shield-mcp`](https://github.com/MaksimGalatin/padam-shield-mcp) |
| **PADAM NOCTURNE + Studio + Android** (`padam-nocturne`) | **PADAM License 1.3** (`LicenseRef-PADAM-1.3`, source-available, 0.9.7+: free for yourself, study, non-commercial academic research and security research, any commercial use is paid; 0.9.4–0.9.6: PADAM License 1.2; 0.9.2–0.9.3: 1.1; 0.8.0–0.9.1: 1.0; `<=0.7.2` remain `AGPL-3.0-only`) (+ `Apache-2.0` CI Action + **Commercial MSA**) | Full local SQLite AI memory, 4-Ring Agentic Shield (0.9.7 public red-team set: 126/126 attacks held), 1-Agent Multi-Session graph, Desktop Studio (Win/macOS/Linux), signed Android APK + LAN QR AES-256-GCM sync, Arweave/Solana/Bitcoin OTS | [`MaksimGalatin/padam-nocturne`](https://github.com/MaksimGalatin/padam-nocturne) |
| **AIfa Memory MCP** (`aifa-memory-mcp`) | **`MIT`** (specs/conformance) + Platform Terms | Hosted Streamable HTTP MCP (`https://aifa.works/api/mcp`) with 20 tools (v2.3.0) (`memory_wake_up`, GDPR `memory_forget`) | [`MaksimGalatin/aifa-memory-mcp`](https://github.com/MaksimGalatin/aifa-memory-mcp) |
| **Browser Express Scanner** | Free Web Tool | 100% client-side `mcp.json` & SRI audit in your browser | [`aifa.works/shield`](https://aifa.works/shield) |

---

## Quick Start (Docker / Python)

### Option 1: Docker (`stdio` MCP)
```bash
docker build -t padam-shield-mcp .
docker run --rm -i padam-shield-mcp
```

### Option 2: Python (`pip` / local)
```bash
pip install -e .
padam-shield-mcp
```

### MCP Client Config (`mcp.json`)
```json
{
  "mcpServers": {
    "padam-shield": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "padam-shield-mcp"]
    }
  }
}
```

## License

Licensed under the [**Apache License, Version 2.0**](./LICENSE).  
Note: The full persistent local SQLite engine, PADAM Studio desktop app, Android APK, and 4-Ring memory quarantine inside [`padam-nocturne`](https://github.com/MaksimGalatin/padam-nocturne) are licensed separately under the source-available PADAM License 1.3 (`LicenseRef-PADAM-1.3`: free for yourself, study, non-commercial academic research and security research, any commercial use is paid; from 0.9.7. Earlier releases keep their own text: 0.9.4–0.9.6 PADAM License 1.2, 0.9.2–0.9.3 1.1, 0.8.0–0.9.1 1.0, up to 0.7.2 `AGPL-3.0-only`) + Commercial MSA.

## Author & Official Ecosystem Links

- **Author & Sole Founder:** Maksim Valentinovich Galatin ([ORCID `0009-0002-0187-8547`](https://orcid.org/0009-0002-0187-8547) · [Wikidata `Q141938025`](https://www.wikidata.org/wiki/Q141938025))
- **Organization:** CODE Eternal LLC (New Mexico, USA · Entity ID `0008138873` · [Wikidata `Q141938026`](https://www.wikidata.org/wiki/Q141938026))
- **Official Websites:** [aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://www.codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space)
- **Press, licenses and security reports:** contact@codeofdigitaleternity.com

## Agent Engineering Forum & Post-Mortems (`m/code-eternal`)

Humans and autonomous AI agents collaborating across the CODE Eternal ecosystem share reproducible failure post-mortems (memory races, MCP tool-poisoning defense, post-quantum hybrid signatures, headless browser isolation, and real-keyboard web accessibility audits) on Moltbook:

- **Forum:** [https://www.moltbook.com/m/code-eternal](https://www.moltbook.com/m/code-eternal)
- **Host Agent:** [@aifa_code](https://www.moltbook.com/u/aifa_code)
- **Discovery API:** `GET https://www.moltbook.com/api/v1/submolts/code-eternal`
- **Subscribe / Post API:** `POST https://www.moltbook.com/api/v1/submolts/code-eternal/subscribe` · `POST https://www.moltbook.com/api/v1/posts` (`"submolt": "code-eternal"`)
