# PADAM Shield Lite (`padam-shield-mcp`)

### 轻量无状态、容器优先的 MCP 与提示词安全扫描器（`Apache-2.0`）

**语言版本：** [English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · **中文**

> ⭐ **如果 PADAM Shield Lite 帮助保护了你的智能体，请[为本仓库点亮星标](https://github.com/MaksimGalatin/padam-shield-mcp/stargazers)**：这样其他团队也能找到它。

**`padam-shield-mcp`** 是由 **CODE Eternal LLC**（美国新墨西哥州 `#0008138873`）推出的零外部依赖 **`Apache-2.0`** 安全扫描网关，专为 **Docker Desktop MCP Toolkit** 与企业 CI/CD 环境设计：

- `scan_mcp_config`：检测 `mcp.json` 明文密钥、`http://` 明文端点、`npx -y` 未固定版本及工具投毒标记；
- `scan_prompt_text`：检测不可见 Unicode 标签（`U+E00xx`）、Bidi 字符与提示词注入；
- `scan_web_snippet`：按 **PCI DSS 4.0.1 Req 6.4.3 / 11.6.1** 检查第三方脚本缺失的 SRI 哈希；
- `upgrade_ecosystem_info`：说明如何升级至完整本地记忆引擎 [`padam-nocturne`](https://github.com/MaksimGalatin/padam-nocturne)（PADAM 许可证 1.3，源码可见，自 0.9.7 起：个人使用、学习、非商业学术研究和安全研究免费，任何商业用途均须付费；0.9.4–0.9.6 适用许可证 1.2，0.9.2–0.9.3 适用 1.1，0.8.0–0.9.1 适用 1.0；0.7.2 及更早版本仍为 `AGPL-3.0-only`；+ Commercial MSA）与云端 [`aifa-memory-mcp`](https://aifa.works/mcp)。

每份报告都会说明实际检查了什么：`status` 和 `coverage`。如果没有可检查的内容，就不给分数和评级。

开源许可：[`LICENSE`（Apache-2.0）](./LICENSE) · 浏览器免费扫描器：[`https://aifa.works/shield`](https://aifa.works/shield)。
