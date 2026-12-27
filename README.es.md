# PADAM Shield Lite (`padam-shield-mcp`)

### Escáner ligero sin estado para configuraciones MCP, prompts y SRI web (`Apache-2.0`)

**Idiomas:** [English](README.md) · [Русский](README.ru.md) · **Español** · [中文](README.zh.md)

> ⭐ **Si PADAM Shield Lite ayuda a proteger a tus agentes, por favor [dale una estrella al repositorio](https://github.com/MaksimGalatin/padam-shield-mcp/stargazers)**: así otros equipos lo encuentran.

**`padam-shield-mcp`** es la puerta de entrada ligera bajo licencia **`Apache-2.0`** para **Docker Desktop MCP Toolkit** y pipelines corporativos de **CODE Eternal LLC** (Nuevo México, `#0008138873`):

- `scan_mcp_config`: auditoría estática de `mcp.json` (claves expuestas, `<IMPORTANT>`, `http://` inseguro, Unicode oculto).
- `scan_prompt_text`: detección de inyecciones y caracteres Bidi/`U+E00xx`.
- `scan_web_snippet`: comprobación **PCI DSS 4.0.1 SRI** en etiquetas `<script>`.
- `upgrade_ecosystem_info`: guía de transición hacia el motor completo [`padam-nocturne`](https://github.com/MaksimGalatin/padam-nocturne) (Licencia PADAM 1.3, código visible, desde 0.9.7: gratis para uso propio, estudio, investigación académica no comercial e investigación de seguridad; cualquier uso comercial es de pago; 0.9.4–0.9.6 bajo Licencia PADAM 1.2, 0.9.2–0.9.3 bajo 1.1, 0.8.0–0.9.1 bajo 1.0; hasta 0.7.2 `AGPL-3.0-only` + Commercial MSA) y [`aifa-memory-mcp`](https://aifa.works/mcp) (`MIT` / nube).

Cada informe indica qué se revisó de verdad: `status` y `coverage`. Si no había nada que revisar, no hay puntuación ni nota.

Licencia: [`LICENSE` (Apache-2.0)](./LICENSE) · Escáner web gratuito: [`https://aifa.works/shield`](https://aifa.works/shield).
