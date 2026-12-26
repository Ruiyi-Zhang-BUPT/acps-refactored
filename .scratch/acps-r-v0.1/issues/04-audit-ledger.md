# 04: 审计哈希链账本与溯源查询

**What to build:** 追加式 JSONL 审计账本：每条事件的摘要由前序摘要与规范化事件内容计算；
可以整链核验并在篡改时定位首个坏序号；可以按 trace_id 取回有序事件。
账本只记载荷摘要/分级/决定，不记原始个人数据。

**Blocked by:** 01

**Status:** done

- [x] `append(...)` 返回自增 seq 与记录摘要；创世 prev_hash 固定
- [x] `verify()` 返回 `(ok, count, first_bad_seq)`；改任一字段后校验失败并定位
- [x] `trace(trace_id)` 返回该轨迹有序事件
- [x] 文件重新打开后可继续追加并校验原链
- [x] 账本中没有原始手机号/身份证号等测试原值
- [x] pytest 覆盖空账本、追加多条、篡改、重开、trace

## Comments

- 2026-12-26 lead: 已合并至 integration/acps-r-v0.1 并以全量 pytest 验证；见 ticket/04 合并提交。
