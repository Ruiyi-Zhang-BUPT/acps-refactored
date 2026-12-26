# 08: 可复跑 demo CLI 与证据文件

**What to build:** `python -m acps_refactored.cli demo --out DIR` 用固定合成数据跑通
MCP 被允许且脱敏、A2A 被允许、A2A 被拒绝三条路径，写出 audit-ledger.jsonl、trace.json、
report.json 与面向人读的 summary.md；`verify` 子命令核验账本。

**Blocked by:** 05, 06, 07

**Status:** ready-for-agent

- [ ] 一条命令生成四类证据，重复运行结果确定
- [ ] report.json 含 allowed/denied 计数、脱敏次数、理由码、trace_ids 与 SM3 可用性
- [ ] `verify <ledger>` 成功返回 0、篡改后返回非 0
- [ ] 三项目可按同样方式复用 demo 结构（脚本/README 写清）
- [ ] 用合成数据；不出现真实用户信息；README 补齐快速开始
