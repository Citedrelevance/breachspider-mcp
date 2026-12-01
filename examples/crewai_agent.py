"""BreachSpider tools in a CrewAI agent through the local MCP server (stdio).

pip install breachspider-mcp "crewai-tools[mcp]"
Without BREACHSPIDER_API_KEY the server runs in demo mode (example devices only).
Tested 2026-12-01 with crewai 1.15.47 / crewai-tools 1.15.47 (tool loading and a live correlate_devices call).
"""
import os

from crewai import Agent, Crew, Task
from crewai_tools import MCPServerAdapter
from mcp import StdioServerParameters

KEY = {"BREACHSPIDER_API_KEY": os.environ["BREACHSPIDER_API_KEY"]} if os.environ.get("BREACHSPIDER_API_KEY") else {}

params = StdioServerParameters(command="breachspider-mcp", args=[], env=KEY or None)

with MCPServerAdapter(params) as tools:
    analyst = Agent(
        role="OT vulnerability analyst",
        goal="Find the CVEs that affect each device at its exact firmware version and give the vendor fix.",
        backstory="Never calls a needs_review result clean; always cites the source and the vendor advisory.",
        tools=tools,
    )
    task = Task(
        description="Check a Moxa EDS-518A on firmware V3.5 (asset id SWITCH-01) and summarise the findings.",
        expected_output="The assessment, each confirmed CVE with its fix and source, and anything that needs review.",
        agent=analyst,
    )
    print(Crew(agents=[analyst], tasks=[task]).kickoff())
