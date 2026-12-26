# 05: MCP Binding 与网关端到端主链路

**What to build:** 给出本地能力登记表和 `ACPsGateway`：登记 MCP 工具（tools/list）→ 同意授权 →
`invoke_mcp_tool` 经策略 → 默认脱敏 → 调用 MCP stub → 返回结果 → 审计。
拒绝路径同样写审计且不调用下游。无需外网，进程内 MCP stub 字段对齐 MCP 规范。

**Blocked by:** 01, 02, 03, 04

**Status:** done

- [x] `capabilities_from_mcp_tools(...)` 把 name/description/inputSchema 映射为能力与字段白名单
- [x] `LocalRegistry` 可登记/查询/按目的与级别发现
- [x] `ACPsGateway.invoke_mcp_tool(...)` 正向：手机号被掩码后到达下游，返回 `allowed=True`
- [x] 负向：无同意 → 拒绝、下游未被调用、审计有拒绝记录
- [x] 调用结果含 `trace_id`、`audit_seq`、`forwarded_payload`、`result`
- [x] pytest 端到端覆盖正反两路与审计 verify 通过

## Comments

- 2026-12-26 lead: 已合并 integration/acps-r-v0.1，全量 pytest 通过（168）。
