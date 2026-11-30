"""BreachSpider tools in a Google ADK agent through the local MCP server (stdio).

pip install breachspider-mcp google-adk
Without BREACHSPIDER_API_KEY the server runs in demo mode (example devices only).
Tested 2026-11-30 with google-adk 2.15.1 (tool loading). Run it with `adk run` or `adk web` from the parent folder,
with this file saved as <agent_folder>/agent.py.
"""
import os

from google.adk.agents import LlmAgent
from google.adk.tools.mcp_tool import McpToolset, StdioConnectionParams
from mcp import StdioServerParameters

KEY = {"BREACHSPIDER_API_KEY": os.environ["BREACHSPIDER_API_KEY"]} if os.environ.get("BREACHSPIDER_API_KEY") else {}

root_agent = LlmAgent(
    model="gemini-2.5-flash",
    name="ot_analyst",
    instruction="Check devices with BreachSpider. Repeat the assessment; never call a needs_review result clean.",
    tools=[McpToolset(connection_params=StdioConnectionParams(
        server_params=StdioServerParameters(command="breachspider-mcp", args=[], env=KEY)))],
)
