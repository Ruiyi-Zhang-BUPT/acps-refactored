# 06: A2A Binding（Agent Card / message）与网关任务链路

**What to build:** 把 A2A Agent Card 的 skills 映射为 ACS 能力；`invoke_a2a_skill` 走同一策略与审计，
在进程内 A2A stub 上完成一条被允许的任务消息和一条被拒绝的调用。

**Blocked by:** 05

**Status:** done

- [x] `capabilities_from_agent_card(card, agent_aic, default_purpose, ...)` 保留 skill id/名称/描述
- [x] `A2AAgentStub.agent_card()` 与 `send_message()` 符合 A2A 公开字段（name/description/url/version/
      capabilities/skills、message 的 role/parts）
- [x] 网关返回 A2A 结果；无同意调用被拒且下游未调用
- [x] 审计按 trace_id 可查；verify 通过
- [x] pytest 覆盖 Agent Card 映射（含无 skills 的负数）与端到端

## Comments

- 2026-12-26 lead: 已合并 integration/acps-r-v0.1，全量 pytest 201 passed。
