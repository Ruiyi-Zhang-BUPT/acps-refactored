"""ACPs-R v0.1 MCP Binding（``tools/list`` → ACS 能力；``tools/call`` 进程内 stub）。

MCP 工具描述字段对齐官方规范：每个 tool 有 ``name``，可选 ``title``、
``description``、``inputSchema``（JSON Schema 对象，字段位于 ``properties``）。
适配器忽略一切未知的额外键（如 ``annotations``、``outputSchema``、``_meta``），
向前兼容 MCP 后续修订。

公开 API
--------
``capabilities_from_mcp_tools(tools, *, allowed_purposes=(), max_data_class=DataClass.SENSITIVE_PERSONAL, allow_raw_sensitive=False, retention_days=30) -> list[Capability]``
    - ``id`` = ``tool["name"]``；``title`` = ``tool.get("title")``（缺失或空串时回退到 name）；
    - ``description`` = ``tool.get("description", "")``；
    - ``binding`` = ``"mcp"``；
    - ``input_fields`` = ``inputSchema.properties`` 的键元组；没有 ``inputSchema``、
      没有 ``properties`` 或它们不是对象时为 ``None``（不限制字段）；存在但为空的
      ``properties`` 映射得到空元组 ``()``（策略语义：不允许任何字段）。

``McpToolStub(tools, handlers=None)``
    - ``list_tools() -> list[dict]``：返回 tools 的深拷贝；
    - ``call_tool(name, arguments) -> Any``：记录 ``calls.append((name, dict))`` 后调用
      handler；未提供 handler 的已登记工具返回确定性的 ``{"echo": arguments}``；
      未知工具抛 ``KeyError``，非 dict 参数抛 ``TypeError``（均不记录调用）；
    - ``calls: list[tuple[str, dict]]`` 供断言——被网关拒绝时不会出现调用。
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from typing import Any

from ..models import Capability, DataClass

__all__ = ["capabilities_from_mcp_tools", "McpToolStub"]


def _input_fields(tool: Mapping[str, Any]) -> tuple[str, ...] | None:
    schema = tool.get("inputSchema")
    if not isinstance(schema, Mapping):
        return None
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return None
    return tuple(str(key) for key in properties.keys())


def _title(tool: Mapping[str, Any], name: str) -> str:
    title = tool.get("title")
    if isinstance(title, str) and title:
        return title
    return name


def capabilities_from_mcp_tools(
    tools: list[dict],
    *,
    allowed_purposes: tuple[str, ...] | list[str] = (),
    max_data_class: DataClass | str = DataClass.SENSITIVE_PERSONAL,
    allow_raw_sensitive: bool = False,
    retention_days: int = 30,
) -> list[Capability]:
    """把 MCP ``tools/list`` 结果映射为 ACS 能力声明列表（保持输入顺序）。"""
    capabilities: list[Capability] = []
    for tool in tools:
        if not isinstance(tool, Mapping):
            raise TypeError("each MCP tool must be a mapping")
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("each MCP tool requires a non-empty string 'name'")
        description = tool.get("description", "")
        capabilities.append(
            Capability(
                id=name,
                title=_title(tool, name),
                description=description if isinstance(description, str) else "",
                binding="mcp",
                input_fields=_input_fields(tool),
                allowed_purposes=tuple(allowed_purposes or ()),
                max_data_class=DataClass.from_value(max_data_class),
                allow_raw_sensitive=bool(allow_raw_sensitive),
                retention_days=int(retention_days),
            )
        )
    return capabilities


class McpToolStub:
    """无外网的进程内 MCP tools/call 下游，字段对齐 MCP 规范。"""

    def __init__(
        self,
        tools: list[dict],
        handlers: dict[str, Callable[[dict], Any]] | None = None,
    ) -> None:
        self._tools: list[dict] = deepcopy(list(tools))
        self._handlers: dict[str, Callable[[dict], Any]] = dict(handlers or {})
        self._names: set[str] = {
            tool["name"]
            for tool in self._tools
            if isinstance(tool, Mapping) and isinstance(tool.get("name"), str)
        }
        self.calls: list[tuple[str, dict]] = []

    def list_tools(self) -> list[dict]:
        """返回工具声明的深拷贝，调用方修改不影响 stub。"""
        return deepcopy(self._tools)

    def call_tool(self, name: str, arguments: dict) -> Any:
        """调用工具；先记录调用（含被调用参数），再分派 handler 或 echo。"""
        if name not in self._names:
            raise KeyError(f"unknown MCP tool: {name!r}")
        if not isinstance(arguments, dict):
            raise TypeError("MCP tool arguments must be a dict")
        self.calls.append((name, deepcopy(arguments)))
        handler = self._handlers.get(name)
        if handler is None:
            return {"echo": deepcopy(arguments)}
        return handler(arguments)
