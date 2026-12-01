# BreachSpider for ChatGPT and Codex

Plugin package for the OpenAI plugin directory (Agent Plugins format): `plugin.json` (listing, test cases, release
notes), `mcp.json` (hosted MCP server, OAuth discovered from server metadata), `skills/breachspider/SKILL.md` and
`assets/`. Build the upload ZIP from this folder:

```bash
zip -qrX breachspider-openai-plugin.zip plugin.json mcp.json skills assets
```

The MCP server is connected separately in the portal ("With MCP"): `https://mcp.breachspider.com/mcp`, OAuth (CIMD/DCR).
