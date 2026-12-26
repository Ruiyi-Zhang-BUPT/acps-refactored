# 02: 默认脱敏与 PII 分类检测

**What to build:** 对任意 JSON-like 载荷递归检测手机号、身份证号、银行卡号（Luhn）、邮箱，
返回检测到的最高数据级别与按字段的掩码结果；脱敏必须幂等（对掩码结果再掩码不变）。

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] `detect_pii(payload)` 返回 `{class: [json paths]}`（或等价公开结构）
- [ ] `mask_payload(payload, allow_raw_classes=())` 只对敏感类字段脱敏，保留结构与业务可用性
- [ ] 掩码规则：手机号 138****8000；身份证保留前 3 后 4；银行卡保留后 4；邮箱保留首字符+域名
- [ ] 非 Luhn 的 16–19 位数字不当作银行卡；普通文本不被误改
- [ ] `mask_payload(mask_payload(x)) == mask_payload(x)` 的固定用例
- [ ] pytest 覆盖嵌套 dict/list、多个 PII 同现、无 PII
