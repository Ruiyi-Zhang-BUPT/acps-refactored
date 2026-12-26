# 09: 网关扩展：声明级别、有效级别与一致性用例导出

**What to build:** 让三个项目适配层能显式声明请求数据级别、从结果读到 effective_classes，
并导出与 `zhangruiyi-felix-testtools` 的 `check-trace` 对齐的 conformance cases（v0.1 schema）。

**Blocked by:** 06

**Status:** done

- [x] `invoke_mcp_tool` 与 `invoke_a2a_skill` 增加可选 `declared_classes: Iterable[DataClass|str] = ()`，
      原调用方式不变；传入后进入 `PolicyRequest.declared_classes`（与检测级别取高者）
- [x] `InvocationResult` 增加 `effective_classes: tuple[DataClass, ...]`（默认空），允许与拒绝结果均填入
      policy 决定的 effective_classes；既有测试不受影响
- [x] 新增 `acps_refactored.conformance`：
      - `case_from_observation(case_id, *, capability, actor_state, consent, request, now, observed)`
        或等价公开 API，产出 `{"schema":"acps-r-conformance/v0.1","cases":[...]}` 的 case 对象
      - `export_conformance_cases(cases, path)` 写 JSON
      - `observed_from_result(result)` → `{allowed, reason_codes, obligations, effective_classes}`
        （effective_classes 序列化为字符串值）
- [x] 序列化字段与 testtools spec 的 schema 一致：capability(id/allowed_purposes/max_data_class/
      allow_raw_sensitive/input_fields)、consent(consent_id/grantee/capability_ids/purposes/
      data_classes/allow_raw/expires_at/revoked)、request(actor/purpose/declared_classes/payload/consent_id)、
      now（ISO）、observed(...)
- [x] pytest：声明 `internal` 且 consent data_classes 只有 sensitive_personal → CONSENT_CLASS_MISMATCH；
      声明 internal 且同意含 internal、能力 max≥internal → allowed 且 effective_classes 含 internal；
      声明 `important_core` → 默认拒；导出 case JSON 可 round-trip

## Comments

- 2026-12-26 lead: 已合并 integration/acps-r-v0.1；全量 243 passed。
