"""BreachSpider tools in the OpenAI Agents SDK through the local MCP server (stdio).

pip install breachspider-mcp openai-agents
Without BREACHSPIDER_API_KEY the server runs in demo mode (example devices only).
Tested 2026-11-30 with openai-agents 0.26.1 (tool loading).
"""
import asyncio
import os

from agents import Agent, Runner
from agents.mcp import MCPServerStdio

KEY = {"BREACHSPIDER_API_KEY": os.environ["BREACHSPIDER_API_KEY"]} if os.environ.get("BREACHSPIDER_API_KEY") else {}


async def main():
    async with MCPServerStdio(name="breachspider", params={"command": "breachspider-mcp", "args": [], "env": KEY}) as server:
        agent = Agent(name="OT analyst", mcp_servers=[server],
                      instructions="Check devices with BreachSpider. Repeat the assessment; never call a needs_review result clean.")
        result = await Runner.run(agent, "Which CVEs affect a Moxa EDS-518A on firmware 3.5?")
        print(result.final_output)


asyncio.run(main())
