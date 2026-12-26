# acps-refactored — ACPs 重构版（ACPs-R）v0.1 共享核心

[![CI](https://github.com/Ruiyi-Zhang-BUPT/acps-refactored/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruiyi-Zhang-BUPT/acps-refactored/actions/workflows/ci.yml) [![CodeQL](https://github.com/Ruiyi-Zhang-BUPT/acps-refactored/actions/workflows/codeql.yml/badge.svg)](https://github.com/Ruiyi-Zhang-BUPT/acps-refactored/actions/workflows/codeql.yml) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Python 3.12+ 共享包：ACPs 治理语义 + MCP Binding + A2A Binding + 393 号文合规控制。
被 `zhangruiyi-felix-deerflow`、`zhangruiyi-felix-chatdev`、`zhangruiyi-felix-pilotdeck`
三个本地重构项目共同依赖；`zhangruiyi-felix-testtools` 用独立 oracle 验证它导出的交互轨迹。

- 规范：`../docs/architecture/acps-refactored.md`
- 术语：`../GLOSSARY.md`
- 决策：`../docs/adr/0001`..`0008`
- spec：`.scratch/acps-r-v0.1/spec.md`
- tickets：`.scratch/acps-r-v0.1/issues/NN-*.md`
- 标准来源：`../docs/standards/393-requirements.md`、`../docs/standards/protocol-gap-and-mapping.md`

## 快速开始

```bash
# 测试（pytest 配置了 pythonpath=src，无需安装）
.venv/bin/python -m pytest

# CLI 需要 PYTHONPATH=src（或先执行一次：.venv/bin/python -m pip install -e .）
# 一条命令生成可复跑 demo 证据（固定合成数据 + 固定时钟）
PYTHONPATH=src .venv/bin/python -m acps_refactored.cli demo --out evidence/demo-out

# 重新核验审计账本：通过返回 0；篡改 / 缺失 / 损坏返回 1
# 只读核验（不需要写权限，不创建/修改文件）；chmod 0444 的归档账本同样可核验
PYTHONPATH=src .venv/bin/python -m acps_refactored.cli verify evidence/demo-out/audit-ledger.jsonl
```

`verify` 走只读路径 `audit.verify_ledger_file(path)`，不要求账本可写；需要续写审计时
才构造 `AuditLedger`（其 `verify()` 语义保持不变）。`mask_payload` 在放行原值级别时
也返回深拷贝（`allow_raw_classes` 命中时返回值不是入参本身）。

`demo --out DIR` 写出五份证据文件；对同一 `DIR` 重复运行会先移除这五个同名文件再重建，
计数与 `report.json` 语义一致。决定/计数/理由码/转发载荷与账本 `ts` 均由固定时钟
`FIXED_NOW`（`2026-12-26T12:00:00Z`）和合成数据确定：`report.generated_at`、
`report.fixed_now` 以及 4 条 ledger 记录的 `ts` 都是同一个时刻，因此证据可复现：

| 文件 | 内容 |
| --- | --- |
| `audit-ledger.jsonl` | 4 条 `interaction.decision` 事件组成的 SM3 哈希链账本（只含摘要/分级/决定，无原始载荷） |
| `trace.json` | `{trace_id: [账本记录, ...]}`，覆盖四个固定 `trace_id` |
| `conformance-cases.json` | `acps-r-conformance/v0.1` 一致性用例 4 条，供独立 oracle 的 `check-trace` 复核 |
| `report.json` | `schema=acps-r-demo-report/v0.1`：计数（cases/allowed/denied/masked）、理由码统计、`trace_ids`、SM3 可用性、账本 `verify` 三元组 `[ok, count, first_bad_seq]`、每条路径的决定与转发载荷 |
| `summary.md` | 面向人读的摘要与边界声明 |

四条固定路径（合成数据）：

| trace_id | 路径 | 结果 |
| --- | --- | --- |
| `demo-mcp-allow` | MCP `lookup_customer`，有同意，`phone=13800138000` | 允许；MASK 后转发 `138****8000` |
| `demo-mcp-deny` | 同参数但不给同意 | 拒绝 `CONSENT_MISSING`，不调用 stub |
| `demo-a2a-allow` | A2A `research_brief`，有同意，`contact_phone=13800138000` | 允许；MASK 后转发 `138****8000` |
| `demo-a2a-deny` | 先 `revoke_consent("consent-a2a-001")` 再同 skill 调用 | 拒绝 `CONSENT_REVOKED`，不调用 stub |

期望的 report 摘要：`counts={"cases":4,"allowed":2,"denied":2,"masked":2}`，
`reason_codes={"CONSENT_MISSING":1,"CONSENT_REVOKED":1}`，
`ledger.verify=[true,4,null]`，`sm3_available=true`。账本每条 `interaction.decision`
事件的 `ts` 取自网关注入的时钟（UTC `YYYY-MM-DDTHH:MM:SSZ`），demo 中 4 条均为
`2026-12-26T12:00:00Z`。

### 一致性用例（独立 oracle）

`conformance-cases.json` 与 `zhangruiyi-felix-testtools` 的 `acps-r-conformance/v0.1`
schema 对齐：每条含 `capability` / `actor_state` / `consent` / `request` / `now` /
`observed`，`observed` 由 `acps_refactored.conformance.observed_from_result` 生成。
用该仓库独立环境的 `check-trace` 复核：

```bash
# 在 zhangruiyi-felix-testtools 目录下
.venv/bin/python -m acps_oracle.cli check-trace \
  ../acps-refactored/evidence/demo-out/conformance-cases.json
```

按 oracle 的输入 schema，`conformance-cases.json` 保留合成请求快照（含合成手机号
`13800138000`）；`audit-ledger.jsonl`、`trace.json`、`report.json`、`summary.md` 均不含原值。

### 三个项目如何复用 demo 结构

三个本地重构项目都通过同一公开 API 复用，不需要复制 demo 实现：

```python
from acps_refactored.demo import run_demo

report = run_demo("evidence/demo-out")   # 返回 report dict，并写五份证据文件
assert report["ledger"]["verify"][0] is True
```

- 命令行等价：`python -m acps_refactored.cli demo --out evidence/demo-out`
  （未 editable 安装时带 `PYTHONPATH=src`，或先 `pip install -e .`）；
  安装后也可用控制台脚本 `acps-refactored demo --out ...` /
  `acps-refactored verify ...`。
- 项目若要接自己的 MCP/A2A 下游，沿用 `ACPsGateway` 的
  `register_mcp_server` / `register_a2a_agent` → `grant_consent` → `invoke_*_tool` /
  `invoke_a2a_skill` 结构，并同样用 `AuditLedger`、`observed_from_result`、
  `case_from_observation`、`export_conformance_cases` 产出证据即可；demo 只使用
  进程内 stub 与合成数据。
- 复核命令与文件布局三个项目保持一致：`evidence/demo-out/` 下五份文件，
  `verify` 对账本返回 0 才算通过。

## 边界

> v0.1 是本地参考原型，是**演示级**实现，不是生产系统，也不构成合规认证。
> SM3 摘要为国产化默认；保管库加密与签名是演示级实现，不可当作生产密码系统。
> 原始个人数据只允许使用合成测试数据。`conformance-cases.json` 中的输入快照
> 也只使用合成数据。本地 SM3 哈希链不能独自发现整链重写或尾部截断；
> 账本 `verify` 只覆盖本地文件的一致性。

## 许可与上游

本仓库原创代码以 **Apache License 2.0** 发布（见 `LICENSE`、`NOTICE`、`CHANGELOG.md`）。
本仓库是研究原型，不包含上游源码；涉及的上游项目及其许可证（仅作事实说明）：
DeerFlow（MIT）、ChatDev（Apache-2.0）、PilotDeck（AGPL-3.0-only）。若复用上游代码/素材，请遵守其相应许可证。

安全披露：见 `SECURITY.md`（使用 GitHub 私密漏洞报告）；贡献指南：`CONTRIBUTING.md`。
