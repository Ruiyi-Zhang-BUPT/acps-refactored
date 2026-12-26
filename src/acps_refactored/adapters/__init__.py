"""ACPs-R wire 绑定适配器：MCP 与 A2A 的公开入口。

- MCP：``McpToolStub``、``capabilities_from_mcp_tools``
- A2A：``A2AAgentStub``、``capabilities_from_agent_card``
"""

from .a2a import A2AAgentStub, capabilities_from_agent_card
from .mcp import McpToolStub, capabilities_from_mcp_tools

__all__ = [
    "McpToolStub",
    "capabilities_from_mcp_tools",
    "A2AAgentStub",
    "capabilities_from_agent_card",
]
