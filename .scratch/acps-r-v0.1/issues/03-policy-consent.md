# 03: 合规策略引擎与同意凭据判定

**What to build:** 纯函数策略决定：给定交互请求、能力声明、主体状态、同意凭据与当前时间，
输出允许/拒绝、理由码、有效数据级别与义务。默认拒绝；判定顺序固定，结果可复现。

**Blocked by:** 02

**Status:** ready-for-agent

- [ ] 未登记能力 → `CAPABILITY_UNKNOWN`；主体非 ACTIVE → `ACTOR_NOT_ACTIVE`
- [ ] 无同意 → `CONSENT_MISSING`；过期/吊销/目的不符/能力不符/级别不符分别给出对应理由码
- [ ] 检测到的 PII 级别与声明取较高者；超过能力上限 → `CLASS_EXCEEDS_CAPABILITY`
- [ ] 字段不在能力 `input_fields`（未声明字段约束时不限制）→ `FIELD_NOT_REGISTERED`
- [ ] `allow_raw_sensitive=false` 或同意不含 `allow_raw` 时附 `MASK` 义务
- [ ] `important_core` 默认不可由普通能力处理原值
- [ ] pytest 对每个理由码至少一条断言，并断言拒绝时不产生下游调用（用 gateway 的后续票）
