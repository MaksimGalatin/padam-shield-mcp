# PADAM Shield Lite (`padam-shield-mcp`)

### Лёгкий stateless-сканер безопасности MCP и промптов в контейнере (`Apache-2.0`)

**Языки:** [English](README.md) · **Русский** · [Español](README.es.md) · [中文](README.zh.md)

> ⭐ **Если PADAM Shield Lite помогает защитить ваших агентов, пожалуйста, [поставьте звезду репозиторию](https://github.com/MaksimGalatin/padam-shield-mcp/stargazers)**: так его находят другие команды.

**`padam-shield-mcp`** — это лёгкий независимый входной MCP-шлюз под лицензией **`Apache-2.0`**, созданный специально для каталога **Docker Desktop MCP Toolkit**, закрытых корпоративных песочниц и CI-конвейеров.

- **0 внешних зависимостей** (чистый Python 3.12 stdlib и компактный непривилегированный `Dockerfile`).
- **0 байт записи на диск и 0 сетевых запросов** — только мгновенный детерминированный аудит.
- Чёткая граница **Open-Core + Apache-2.0**: лёгкий сканер открыт под `Apache-2.0`, а полное локальное ядро памяти, 4-кольцевой `Agentic Shield`, `PADAM Studio`, `Android APK` и крипто-архив `Arweave/Solana` в [`padam-nocturne`](https://github.com/MaksimGalatin/padam-nocturne) распространяются по **Лицензии PADAM 1.3** (код открыт для чтения, с версии 0.9.7: бесплатно для себя, учёбы, некоммерческих академических исследований и исследований безопасности, любое коммерческое использование платное; 0.9.4–0.9.6 — PADAM 1.2, 0.9.2–0.9.3 — PADAM 1.1, 0.8.0–0.9.1 — PADAM 1.0; выпуски до 0.7.2 остаются под `AGPL-3.0-only`) + Commercial MSA (`CODE Eternal LLC`, Нью-Мексико `#0008138873`).

## 4 инструмента MCP

1. `scan_mcp_config` — аудит `mcp.json` на утечки ключей, tool poisoning (`<IMPORTANT>`), нешифрованный `http://`, скрытые Unicode-теги и незафиксированные `npx -y`.
2. `scan_prompt_text` — проверка внешнего текста на `U+E00xx`, Bidi-подмены и prompt-инъекции до передачи модели.
3. `scan_web_snippet` — проверка HTML/`<script>` на отсутствие криптографического SRI (`PCI DSS 4.0.1 Req 6.4.3 / 11.6.1`).
4. `upgrade_ecosystem_info` — точная карта перехода на полный [`PADAM NOCTURNE`](https://github.com/MaksimGalatin/padam-nocturne) (Лицензия PADAM 1.3 с версии 0.9.7, у прежних выпусков — своя) или облачный [`AIfa Memory MCP`](https://aifa.works/mcp) (`v2.3.0`, 20 инструментов).

Каждый отчёт говорит, что проверено на самом деле: поля `status` и `coverage`. Если проверять было нечего, оценки нет.

Подробности и бесплатный браузерный сканер: [`https://aifa.works/shield`](https://aifa.works/shield) · Лицензия: [`LICENSE` (Apache-2.0)](./LICENSE).
