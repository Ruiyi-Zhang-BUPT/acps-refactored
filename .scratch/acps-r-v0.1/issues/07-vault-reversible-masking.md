# 07: 受控保管库与可逆脱敏

**What to build:** 原始敏感值可存入 `Vault` 并得到无原值的 token；凭用途与授权 `reveal` 才还原；
每次还原写审计。底层密文存储（CryptoBox 接口）显式标注演示级，不宣称生产密码安全。

**Blocked by:** 02, 04

**Status:** done

- [x] `protect(value, purpose)` 返回 token，不包含原值
- [x] `reveal(token, purpose, actor)` 仅在授权目的下还原并写审计；越权被拒
- [x] 落盘文件不含原值明文；重新加载后可还原
- [x] `CryptoBox` 有可替换接口；默认实现明确标注
- [x] pytest 覆盖 protect/reveal/越权/审计/重开

## Comments

- 2026-12-26 lead: 已合并 integration/acps-r-v0.1，全量 pytest 189 passed。
