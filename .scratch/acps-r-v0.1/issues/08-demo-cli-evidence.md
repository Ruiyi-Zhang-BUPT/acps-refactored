# 08: 可复跑 demo CLI 与证据文件

**What to build:** `python -m acps_refactored.cli demo --out DIR` 用固定合成数据跑通
MCP 被允许且脱敏、A2A 被允许、A2A 被拒绝三条路径，写出 audit-ledger.jsonl、trace.json、
report.json 与面向人读的 summary.md；`verify` 子命令核验账本。

**Blocked by:** 05, 06, 07

**Status:** done

- [x] 一条命令生成 report.json、audit-ledger.jsonl、trace.json、conformance-cases.json、summary.md；决策/计数/理由码/转发载荷确定（ts 可为实时），重复运行语义一致
- [x] report.json 含 allowed/denied 计数、脱敏次数、理由码、trace_ids 与 SM3 可用性
- [x] conformance-cases.json 用 acps_refactored.conformance 导出（MCP 允许/拒绝、A2A 允许/拒绝至少 4 条），可被 testtools 的 check-trace 使用
- [x] `verify <ledger>` 成功返回 0、篡改后返回非 0
- [x] 三项目可按同样方式复用 demo 结构（脚本/README 写清）
- [x] 用合成数据；不出现真实用户信息；README 补齐快速开始

## Comments

- 2026-12-26 lead: 已合并；全量 260 passed；demo 5 文件可复跑；oracle 4/4 case PASS。
