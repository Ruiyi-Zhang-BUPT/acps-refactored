"""ACPs-R wire 绑定适配器（v0.1：MCP；A2A 见 ticket 06）。"""

from .mcp import McpToolStub, capabilities_from_mcp_tools

__all__ = ["McpToolStub", "capabilities_from_mcp_tools"]
