# 01: AIC 身份码编解码与 SM3 摘要

**What to build:** 按 ACPs-spec-AIC v02.02，调用方可以构造、解析并验证带校验码的 AIC；
摘要统一走 SM3，并有可复用的规范化 JSON 函数。以规范示例「数据码 1.2.156.3088.1.1.34C2.478BDF.3GF546
+ salt 0x1234 → 校验码 0JU4」作为黄金用例。

**Blocked by:** None (can start immediately)

**Status:** done

- [x] `build_aic(version, arsp, provider, agent, instance, salt)` 返回完整 AIC，示例与规范一致
- [x] `validate_aic(code, salt)` 接受大小写并校验失败时抛出明确异常；`parse_aic` 返回各段
- [x] `sm3_hex` 可用（Python 3.12 OpenSSL），不可用时显式失败而非静默换算法
- [x] `canonical_json` 稳定（sort_keys、无多余空白）
- [x] pytest 覆盖黄金用例、错误校验码、非法段数/字符

## Comments

- 2026-12-26 lead: 已合并至 integration/acps-r-v0.1 并通过全量 pytest；见 commit 0c91f93。
