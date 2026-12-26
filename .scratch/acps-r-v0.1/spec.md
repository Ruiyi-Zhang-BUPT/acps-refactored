# ACPs 重构版（ACPs-R）v0.1 共享核心 spec

来源：主控 `grill-with-docs` 自答记录（用户已授权除 skill 明确要问外全部代决）——
`zhangruiyi-felix-acps-program/docs/grilling-decisions.md`；术语见程序根 `GLOSSARY.md`；
决策见程序根 `docs/adr/`。Tracker：Local Markdown（本目录）。

## Problem Statement

三个本地重构项目（deerflow / chatdev / pilotdeck）都需要把 MCP 工具调用与 A2A 智能体任务纳入
统一的个人数据安全治理：默认最小必要、目的限定、分类分级、应隐尽隐、可核验审计。
ACPs-community 给出了 AIC/ACS/AIP 等治理语义，却没有可执行的 wire 绑定与策略执行；MCP 与 A2A
各自解决工具互通和智能体互通，却不包含「谁在什么目的下可以用哪些数据」的控制。若每个项目各写一套，
策略会漂移，审计也无法串成一条线。

## Solution

提供可被三个项目直接依赖的 Python 共享核心 `acps_refactored`：

- ACPs-R 数据模型与 AIC 编解码（按 ACPs-spec-AIC v02.02 的 CRC-16/CCITT-FALSE + salt + Base36）；
- 本地能力登记表（ACS-R）与发现（ADP 子集）；
- 合规策略引擎：默认拒绝、同意凭据（目的/能力/级别/有效期）、级别随行、最小必要；
- 默认脱敏与 PII 检测（手机号、身份证号、银行卡号、邮箱）；
- SM3 优先的哈希链审计账本与按 trace_id 的溯源查询；
- 可逆脱敏保管库：密文存储、按目的还原、还原留痕；
- MCP Binding（`tools/list` → ACS，`tools/call` → AIP 信封）与 A2A Binding（Agent Card → ACS，
  message → AIP 信封）两个适配器，以及统一 `ACPsGateway` 端到端流程；
- 一个确定性 demo / CLI，产出交互轨迹与审计证据供独立测试工具项目复核。

## User Stories

1. 作为注册服务运营者，我要按 ACPs AIC v02.02 生成带校验码的 AIC，以便标识智能体。
2. 作为注册服务运营者，我要验证任意大小写 AIC 的校验码，错误时得到清晰异常。
3. 作为智能体开发者，我要把 MCP `tools/list` 结果转成 ACS 能力声明，以便在 ACPs 中登记。
4. 作为智能体开发者，我要把 A2A Agent Card 转成 ACS 能力声明，以便统一治理。
5. 作为网关运营者，我要对未登记能力默认拒绝（CAPABILITY_UNKNOWN）。
6. 作为网关运营者，我要对未生效/已吊销的智能体身份默认拒绝（ACTOR_NOT_ACTIVE）。
7. 作为数据保护官，我要缺少同意凭据即拒绝（CONSENT_MISSING）。
8. 作为数据保护官，我要过期、已吊销或目的不符的同意凭据被拒绝并给出不同理由码。
9. 作为数据保护官，我要请求数据级别超出该能力范围时被拒绝（CLASS_EXCEEDS_CAPABILITY）。
10. 作为数据保护官，我要声明的数据级别低于实际检测到的 PII 时，以检测结果为准。
11. 作为数据保护官，我要敏感数据在能力未允许原值（或未获 allow_raw）时默认脱敏后再放行。
12. 作为数据保护官，我要请求字段不在能力输入 schema 内时被拒绝（FIELD_NOT_REGISTERED）。
13. 作为审计员，我要每一次允许与拒绝都追加到哈希链账本，且可重新核验。
14. 作为审计员，我要篡改任一条记录后 `verify` 指出首个断链序号。
15. 作为调查员，我要按 trace_id 取回一次交互的全链路决定。
16. 作为数据保护官，我要原始敏感数据进入受控保管库后只能凭目的与授权还原，且还原本身被审计。
17. 作为测试者，我要无需外网即可跑通「MCP 工具调用被脱敏后放行」「A2A 代理任务被拒」两条端到端路径。
18. 作为运维，我要一个 `python -m acps_refactored.cli demo` 产生可复跑的 JSON 证据与报告摘要。
19. 作为安全评审者，我要 SM3 摘要可用性被显式检测；不得静默降级。
20. 作为三个项目的开发者，我要 `ACPsGateway` 暴露稳定的公开接口，不依赖私有内部函数。

## Implementation Decisions

- Python ≥3.12 包 `acps_refactored`，源码布局 `src/`；运行期仅用标准库（测试用 pytest）。
  加密依赖（`cryptography`）如用于保管库须显式声明并可替代，不静默依赖。
- 数据分级序：`public < internal < sensitive_personal < important_core`。级别以字符串序列化，
  比较用 `DataClass.rank`。`important_core` 仅允许走白名单能力，v0.1 默认无能力可处理原值。
- AIC 数据码 9 段：`1.2.156.3088.<version>.<arsp>.<provider>.<agent>.<instance>`；
  校验码=CRC-16/CCITT-FALSE(ASCII 大写数据码 + 盐值字节) → 4 位 Base36。
  salt 由 ARSP 维护，示例 `0x1234` 与 ACPs 规范示例一致：数据码
  `1.2.156.3088.1.1.34C2.478BDF.3GF546` → 校验码 `0JU4`。
- `Capability` 字段：`id`、`title`、`description`、`binding`（`mcp`/`a2a`/`acps`）、
  `input_fields`（允许字段白名单）、`allowed_purposes`、`max_data_class`、
  `allow_raw_sensitive`（默认 false）、`retention_days`。
- `ConsentGrant` 字段：`consent_id`、`subject`、`grantee`、`capability_ids`、`purposes`、
  `data_classes`、`allow_raw`、`expires_at`、`revoked`、`issuer`。
- 策略决定：纯函数 `evaluate(request, capability, actor_state, consent, now)` →
  `PolicyDecision{allowed, reason_codes, obligations, effective_classes, field_violations}`；
  判定顺序固定（能力→身份→同意→级别→字段→脱敏→义务），结果确定可复现。
  理由码集合在 `reasons.py` 枚举并作为公开契约。
- 检测到的 PII 级别与声明级别取较高者（`effective_classes = declared ∪ detected`）。
  能力 `max_data_class` 低于 effective 时拒绝；否则若 `allow_raw_sensitive` 为 false 或同意
  不含 `allow_raw`，加 `MASK` 义务并只转发脱敏后的载荷。
- 脱敏规则：手机号 `1[3-9]\d{9}` → `138****8000`；身份证保留前 3 后 4 或同类掩码；
  银行卡（Luhn 通过）保留后 4；邮箱保留首字符与域名。脱敏函数幂等。
- `AuditLedger`：JSONL，一条事件一行；`hash = SM3(prev_hash + "\n" + canonical_json(event_without_hash))`；
  创世 `prev_hash = "0"*64`。事件不含原始载荷，只含 SHA/SM3 摘要、级别与决定。
  `verify()` 全链核验并返回 `(ok, count, first_bad_seq)`；`trace(trace_id)` 返回有序事件。
- `Vault`：`protect(value, purpose) -> token`；`reveal(token, purpose, actor)` 检查授权后返回原值并
  写审计；底层加密采用 `CryptoBox` 接口（v0.1 提供 `FernetBox` 或等效，标识为演示级）。
- `LocalRegistry`：登记/更新 `CapabilityRecord`，`discover(query, purpose, max_class)` 过滤；
  查找不存在返回 None。
- 绑定：
  - MCP：`capabilities_from_mcp_tools(tools, agent_aic, default_purpose, max_data_class, allow_raw_sensitive)`；
    工具名即 capability id（如 `mcp:<tool>` 或原名，决策：保留原名并附 `binding=mcp`）。
    `McpToolStub` 提供 `list_tools()` 与 `call_tool(name, arguments)` 以便无外网端到端。
  - A2A：`capabilities_from_agent_card(card, agent_aic, default_purpose)` 将 `skills[]` 转为能力；
    `A2AAgentStub` 提供 `agent_card()` 与 `send_message(message)`。
- `ACPsGateway`：构造参数含 registry、ledger、vault、clock；公开方法：
  `register_mcp_server(agent_aic, tools, ...)`、`register_a2a_agent(agent_aic, card, ...)`、
  `register_actor(aic, state)`、`grant_consent(...)`、`invoke_mcp_tool(...)`、`invoke_a2a_skill(...)`。
  `invoke_*` 返回 `InvocationResult{allowed, reason_codes, forwarded_payload, result, trace_id, audit_seq}`。
  被拒绝时不调用下游，仍写审计。
- `reason_codes`（字符串枚举）：`CAPABILITY_UNKNOWN`、`ACTOR_NOT_ACTIVE`、`CONSENT_MISSING`、
  `CONSENT_EXPIRED`、`CONSENT_REVOKED`、`CONSENT_SCOPE_MISMATCH`、`CONSENT_PURPOSE_MISMATCH`、
  `CONSENT_CLASS_MISMATCH`、`PURPOSE_NOT_ALLOWED`、`CLASS_EXCEEDS_CAPABILITY`、
  `FIELD_NOT_REGISTERED`。
- CLI：`python -m acps_refactored.cli demo --out <dir>` 写 `report.json`、`audit-ledger.jsonl`、
  `trace.json`；`verify <ledger>` 重新核验。确定性：固定 seed 的合成数据，不用真实个人信息。

## Testing Decisions

- 只测公开接口：`build_aic`/`validate_aic`/`parse_aic`、`evaluate_request`、`mask_payload`、
  `AuditLedger`、`Vault`、`capabilities_from_mcp_tools`、`capabilities_from_agent_card`、`ACPsGateway`。
- 不 mock 内部函数；适配器用进程内的 stub 下游，行为与 MCP/A2A 文档字段一致（来源见 standards 文档）。
- 黄金用例来自 ACPs 规范：AIC `1.2.156.3088.1.1.34C2.478BDF.3GF546` + salt `0x1234` → `0JU4`；
  小写输入也应验证通过。
- 负例：缺同意、过期、吊销、目的不符、级别超限、字段越界、未登记能力、身份未激活；
  每条断言 reason code 与「下游未被调用」。
- 审计：追加→验证→篡改→验证失败定位；trace 查询按 trace_id 过滤排序。
- 端到端：注册 MCP 工具 → 同意 grant → 带手机号 payload → 放行且下游收到掩码值 → 审计链
  verify 通过；A2A 无同意 → 拒绝且下游未调用。
- 属性测试与 SMT 不变量属独立 `zhangruiyi-felix-testtools` 项，不在本包内重复实现。

## Out of Scope

- 真实 OID 注册、CA 签发、mTLS 握手、ATR/AIA 全流程；真实 SM2 证书与国密 TLS 集成。
- 永久化注册中心/数据库、分布式一致性、多租户配额、限流。
- 完整 JSON Schema 校验、流式（SSE）MCP、A2A push notification。
- 真实 DeerFlow/ChatDev/PilotDeck 业务代码（分别在三个项目仓库）。
- 任何对 393 号文符合性的法律判断。

## Further Notes

- 程序级 ADR：`docs/adr/0001`..`0008`（相对 `zhangruiyi-felix-acps-program/`）。
- 依赖方向：三个项目 → `acps_refactored`（通过路径可编辑安装或 PYTHONPATH）；核心不反向依赖项目。
- v0.1 用 `hashlib` 的 SM3（Python 3.12 + OpenSSL 支持时）。若运行环境无 SM3，必须显式报
  `CRYPTO_UNAVAILABLE` 并记录替代（SM3 是国产化默认，不静默降级）。

## 实现后校准（2026-12-26 两轴代码评审后）

- **公开 API 以源码与测试为准**：正文中的签名是设计示意；实际 keyword-only 与参数名以
  `src/acps_refactored/` 为准（如 `Vault.protect(value, *, purpose, actor)`、
  `capabilities_from_mcp_tools(tools, *, allowed_purposes, ...)`、`LocalRegistry.discover(query, *, purpose, max_data_class)`）。
- **网关与 Vault 未接线**：`ACPsGateway(ledger, *, registry=None, clock=None)` 无 `vault` 参数；
  可逆脱敏由应用显式调用独立 `Vault`。此前「构造参数含 vault」的句子作废；详见架构 §8-11。
- **声明敏感但无可识别模式（W3）**：v0.1 的已知限制，见架构 §8-12。生产需 fail-closed。
- **`register_actor(aic, state=ACTIVE)` 默认 ACTIVE**：登记是管理动作；未登记仍默认拒绝（架构 §8-13）。
- **新增公开面（经评审确认）**：`revoke_consent`、`observed_from_result`/`case_from_observation`/
  `export_conformance_cases`、`Vault.protect` 审计、`verify_ledger_file` 只读校验（ticket 10）。
- **未采纳的判断性建议**（延后到 backlog）：网关 MCP/A2A 两条链路公共调用抽取、`Binding` 枚举、
  未使用参数清理等。
- 评审报告：`../evidence/code-review/core-standards.md`、`../evidence/code-review/core-spec.md`；
  修复 ticket：`issues/10-review-fixes.md`。
