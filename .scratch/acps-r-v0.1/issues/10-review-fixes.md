# 10: 代码评审修复（核心两轴评审）

**What to build:** 修复 `evidence/code-review/core-standards.md` 与 `core-spec.md` 中可由代码解决的
findings；不改变既有公开契约语义之外的既定行为。评审报告路径：
`zhangruiyi-felix-acps-program/evidence/code-review/`。

**Blocked by:** 08（以及 09 已合入）

**Status:** done

- [x] A1: Vault 的理由码收编到 `reasons.py`（新增 `VAULT_*` 常量与 `VAULT_REASON_CODES`；
      `vault.py` 从 reasons 导入，不再自造未登记码）；补测试
- [x] A3: `AICError(ACPSError, ValueError)`、`CryptoUnavailableError(ACPSError, RuntimeError)`；
      加继承断言测试
- [x] A4: `mask_payload` 在 allow_raw 快路径返回 deepcopy（docstring 与行为一致）
- [x] B6: `adapters/__init__.py` 导出 A2A 公开符号与更新 docstring
- [x] B7: `ALL_REASON_CODES` 顺序与 policy 实际输出顺序对齐（REVOKED 在 EXPIRED 前）；
      或 docstring 明确「仅枚举，非顺序契约」并补测试防误用（推荐对齐并把注释写清）
- [x] B8: `.gitignore` 加 `*.egg-info/`，`git rm -r --cached src/acps_refactored.egg-info`（从版本库移除）
- [x] W1: 网关 `declared_classes` 接受单个 str/DataClass 或 iterable（str 不逐字符拆），
      传非法值报错且不裸拆；`invoke_mcp_tool` 与 `invoke_a2a_skill` 都测试
- [x] W2: `verify <ledger>` 对只读账本（chmod 0444）必须成功；不要把写权限作为校验前提
      （可加 `audit.verify_ledger_file(path)` 或等价只读路径，CLI 用它；保留 AuditLedger.verify）
- [x] W5: `Vault` 加载既有 state 时尽力收紧权限到 0600
- [x] B4/B5: `Vault.reveal` 重复审计调用收敛为一个 helper；vault 审计事件不要用
      不存在的 capability_id（用合适字段/事件类型，保持既有测试语义并更新之）
- [x] 回归：全量 pytest 全绿（原 260 + 新增）；`python -m acps_refactored.cli demo` 仍产出 5 文件且
      独立 oracle 4/4 通过（如 oracle CLI 已可用，用 `check-trace` 验证）
- [x] 文档（仓库 README/架构若需要）同步；程序级架构/spec 由 lead 另行更新

**已知不改（lead 裁决，写入最终报告）**

- W3（声明 sensitive 但无可识别 PII 时 MASK 为恒等）：v0.1 已知限制，写进架构 §8 与最终报告；
  不引入 fail-closed 新理由码（会改变 oracle 契约），建议下一轮做。
- W4 register_actor 默认 ACTIVE：登记是管理动作，v0.1 约定由适配层显式登记；文档注明。
- M1 gateway↔vault 未接线：v0.1 只提供独立 Vault；写进架构 §8。
- M2 spec 签名漂移：以实际公开 API 为准更新程序级 spec/架构（lead 做）。
- B1/B2/B3/B9：判断性建议，记入 retro/backlog，不在本轮重构。

## Comments

- 2026-12-26 lead: 已合并 integration/acps-r-v0.1；全量 292 passed；demo 重生成 5 文件；oracle check-trace 4/4 + verify-ledger OK。
