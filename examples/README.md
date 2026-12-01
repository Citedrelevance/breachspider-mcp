# Examples

| File | Framework | How it connects |
|---|---|---|
| [langchain_agent.py](langchain_agent.py) | LangChain / LangGraph | local MCP server (stdio) via `langchain-mcp-adapters` |
| [openai_agents.py](openai_agents.py) | OpenAI Agents SDK | local MCP server (stdio) via `MCPServerStdio` |
| [google_adk_agent.py](google_adk_agent.py) | Google ADK | local MCP server (stdio) via `McpToolset` |
| [crewai_agent.py](crewai_agent.py) | CrewAI | local MCP server (stdio) via \`MCPServerAdapter\` |
| [n8n.md](n8n.md) | n8n | REST API with an HTTP Request node (or the [n8n node](https://github.com/Citedrelevance/n8n-nodes-breachspider)) |

Each Python example runs in demo mode (example devices only) without `BREACHSPIDER_API_KEY`; set the key to check
your own devices. Tool loading in each framework was tested on 2026-11-30 with the versions named in the file.
