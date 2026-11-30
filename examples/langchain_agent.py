"""BreachSpider tools in a LangChain / LangGraph agent through the local MCP server (stdio).

pip install breachspider-mcp langchain-mcp-adapters langgraph "langchain[anthropic]"
Without BREACHSPIDER_API_KEY the server runs in demo mode (example devices only).
Tested 2026-11-30 with langchain-mcp-adapters 0.3.2 (tool loading).
"""
import asyncio
import os

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent

KEY = {"BREACHSPIDER_API_KEY": os.environ["BREACHSPIDER_API_KEY"]} if os.environ.get("BREACHSPIDER_API_KEY") else {}


async def main():
    client = MultiServerMCPClient({"breachspider": {"command": "breachspider-mcp", "args": [], "transport": "stdio", "env": KEY}})
    tools = await client.get_tools()
    agent = create_react_agent("anthropic:claude-sonnet-5-5", tools)
    out = await agent.ainvoke({"messages": [("user", "Which CVEs affect a Moxa EDS-518A on firmware 3.5? Cite the sources.")]})
    print(out["messages"][-1].content)


asyncio.run(main())
