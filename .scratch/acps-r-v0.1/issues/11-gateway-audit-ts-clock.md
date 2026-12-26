# 11: 网关审计事件 ts 采用注入时钟（评审修复）

**What to build:** 让 `ACPsGateway.invoke_mcp_tool` / `invoke_a2a_skill` 写入的
`interaction.decision` 审计事件带 `ts`，且 `ts` 由注入的 `clock` 决定（UTC ISO-Z）。
这样项目 demo 的固定时钟能同时固定策略判定时间与审计时间，消除评审发现的
「report 12:00:00Z / ledger 03:44Z」不一致，并使证据可复现。

**Blocked by:** 10

**Status:** done

- [x] 两个 invoke 的 `interaction.decision` 事件（allow/deny/error）都带 `"ts"`，值来自
      `self.clock()`（datetime 或可解析 ISO；准时区转换，格式 `YYYY-MM-DDTHH:MM:SSZ`）
- [x] 已有 `ts` 时 `AuditLedger.append` 保留调用方值（现状行为，加断言）；没有引入新的实时时间
- [x] 测试：固定 clock 的 gateway 产生 ledger 记录 `ts == 固定时刻`；两个绑定与 deny 都覆盖；
      默认 clock 的 ts 可被 UTC 解析
- [x] 全量 pytest 全绿；demo 仍 4 条、ledger verify 通过；`evidence/demo-out` 重生成
- [x] README 如有 ts 说明则同步（评审 W2/chatdev A1）

## Comments

- 2026-12-26 lead: 已合并；全量 305 passed；demo ledger ts == fixed_now；verify OK。
