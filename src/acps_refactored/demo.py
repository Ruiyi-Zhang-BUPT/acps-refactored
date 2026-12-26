"""可复跑的 ACPs-R v0.1 demo（ticket 08）：固定合成数据 → 网关 → 证据文件。

公开 API
--------
``run_demo(out_dir) -> dict``
    在 ``out_dir`` 下写出五份证据文件，并返回 ``report`` 字典：

    - ``audit-ledger.jsonl``：4 条交互决定事件组成的 SM3 哈希链账本
      （只含摘要/分级/决定，不含原始载荷）；
    - ``trace.json``：``{trace_id: [该 trace 的账本记录, ...]}``；
    - ``conformance-cases.json``：``acps-r-conformance/v0.1`` 一致性用例
      （MCP 允许/拒绝、A2A 允许/拒绝共 4 条），可直接交给
      ``zhangruiyi-felix-testtools`` 的 ``check-trace``；
    - ``report.json``：计数、理由码、trace id、账本核验结果与每条路径的决定；
    - ``summary.md``：面向人读的摘要与边界声明。

四路径（固定 ``trace_id``）::

    demo-mcp-allow  lookup_customer 有同意 + 手机号 → 脱敏后允许
    demo-mcp-deny   lookup_customer 无同意 → CONSENT_MISSING，不调用下游
    demo-a2a-allow  research_brief 有同意 + 手机号 → 脱敏后允许
    demo-a2a-deny   research_brief 撤销同意后 → CONSENT_REVOKED，不调用下游

所有数据均为合成数据；时钟固定为 ``FIXED_NOW``：策略判定、一致性用例的
``now``、``report.generated_at`` 与每条账本记录的 ``ts`` 都取自它
（UTC ``YYYY-MM-DDTHH:MM:SSZ``）。对同一 ``out_dir`` 重复运行会先移除自己
写出的五份证据文件再重建，因此计数与 report.json 语义一致，证据可复现。

边界：v0.1 是演示级参考原型，不是生产系统，也不构成合规认证；下游均为进程内
stub；本地哈希链无法独自发现整链重写或尾部截断。``conformance-cases.json``
按 oracle 的输入 schema 保留合成请求快照（其中含合成手机号），其余证据文件
不含原始手机号。
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, reasons
from .adapters.a2a import A2AAgentStub
from .adapters.mcp import McpToolStub
from .aic import build_aic, validate_aic
from .audit import AuditLedger
from .conformance import (
    case_from_observation,
    export_conformance_cases,
    observed_from_result,
)
from .crypto import sm3_hex
from .gateway import ACPsGateway
from .models import ConsentGrant, DataClass, InvocationResult, PolicyRequest

__all__ = ["FIXED_NOW", "run_demo"]

FIXED_NOW = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
"""演示的固定时钟；``report.json`` 的 ``generated_at``、账本 ``ts`` 与一致性用例的 ``now``。"""

REPORT_SCHEMA = "acps-r-demo-report/v0.1"

# 规范（ACPs-spec-AIC v02.02）黄金示例的盐值；参与演示的两个 AIC 均由它校验。
AIC_SALT = "0x1234"
# 规范黄金 AIC：build_aic("1", "1", "34C2", "478BDF", "3GF546", "0x1234")。
DEMO_AGENT_AIC = "1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4"
# 运营者 AIC（同样是合成身份），由 validate_aic 校验后使用。
DEMO_OPERATOR_AIC = "1.2.156.3088.1.1.34C2.478BDF.3GF600.1BZJ"

SYNTHETIC_PHONE = "13800138000"  # 合成手机号，仅用于演示脱敏
MASKED_PHONE = "138****8000"

CONSENT_MCP_ID = "consent-mcp-001"
CONSENT_A2A_ID = "consent-a2a-001"
CONSENT_EXPIRES_AT = "2027-01-01T00:00:00Z"

TOOL_NAME = "lookup_customer"
SKILL_ID = "research_brief"

MCP_ALLOW_TRACE = "demo-mcp-allow"
MCP_DENY_TRACE = "demo-mcp-deny"
A2A_ALLOW_TRACE = "demo-a2a-allow"
A2A_DENY_TRACE = "demo-a2a-deny"
TRACE_IDS = (MCP_ALLOW_TRACE, MCP_DENY_TRACE, A2A_ALLOW_TRACE, A2A_DENY_TRACE)

MCP_TOOLS = [
    {
        "name": TOOL_NAME,
        "description": "查询客户联系信息",
        "inputSchema": {
            "type": "object",
            "properties": {
                "phone": {"type": "string"},
                "note": {"type": "string"},
            },
        },
    }
]

A2A_SKILLS = [
    {
        "id": SKILL_ID,
        "name": "研究简报",
        "description": "返回简报",
    }
]

ARTIFACT_FILES = (
    "audit-ledger.jsonl",
    "trace.json",
    "conformance-cases.json",
    "report.json",
    "summary.md",
)

BOUNDARIES = [
    "v0.1 为演示级参考原型，不是生产系统，也不构成合规认证。",
    "全部数据为合成数据，不含真实用户信息；合成手机号仅用于演示脱敏。",
    "下游为进程内 stub（MCP tools/call、A2A SendMessage），不访问外网。",
    "账本只写摘要/分级/决定，不含原始载荷；本地 SM3 哈希链无法独自发现整链重写或尾部截断。",
    "conformance-cases.json 为独立 oracle 复核保留合成请求快照（含合成手机号），其余证据文件不含原始手机号。",
]


def _utc_iso(value: datetime) -> str:
    """Render an aware datetime as UTC ISO-8601 with a ``Z`` suffix."""
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sm3_available() -> bool:
    """Probe the runtime's SM3 support explicitly (never silently degrade)."""
    try:
        sm3_hex(b"acps-refactored-demo-sm3-probe")
    except Exception:  # CryptoUnavailableError (or any runtime failure) = unavailable
        return False
    return True


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _a2a_handler(message: dict) -> dict:
    """Deterministic A2A reply: a ``message`` echoing the already-masked data."""
    parts: list[dict] = []
    for part in message.get("parts", []):
        if "data" in part:
            parts.append({"data": part["data"]})
        elif "text" in part:
            parts.append({"text": part["text"]})
    return {
        "kind": "message",
        "messageId": "m-demo-reply-1",
        "role": "ROLE_AGENT",
        "parts": parts or [{"text": "ack"}],
    }


def _case_for(
    *,
    trace_id: str,
    operator_aic: str,
    capability: Any,
    consent: Any,
    purpose: str,
    payload: Any,
    consent_id: str | None,
    result: InvocationResult,
) -> dict:
    """Build one oracle case from the exact inputs/consent used by the gateway."""
    request = PolicyRequest(
        actor=operator_aic,
        capability_id=capability.id,
        purpose=purpose,
        declared_classes=(),
        payload=payload,
        consent_id=consent_id,
        trace_id=trace_id,
    )
    return case_from_observation(
        trace_id,
        capability=capability,
        actor_state="active",
        consent=consent,
        request=request,
        now=FIXED_NOW,
        observed=observed_from_result(result),
    )


def _summary_markdown(report: dict) -> str:
    counts = report["counts"]
    verify = report["ledger"]["verify"]
    lines = [
        "# ACPs-R v0.1 demo 摘要",
        "",
        f"- 生成时间（固定时钟）：`{report['generated_at']}`",
        f"- 版本：`{report['version']}` · 引擎：`{report['engine']}` · "
        f"SM3 可用：{'是' if report['sm3_available'] else '否'}",
        "",
        "## 结果",
        "",
        "| 路径 | trace_id | 绑定 | 能力 | 决定 | 理由码 | 义务 | 转发载荷 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for path in report["paths"]:
        decision = "allow" if path["allowed"] else "deny"
        reason_text = ", ".join(path["reason_codes"]) or "—"
        obligation_text = ", ".join(path["obligations"]) or "—"
        if not path["allowed"]:
            forwarded = "不转发（下游未调用）"
        elif path["masked"]:
            forwarded = f"已脱敏（手机号 → {MASKED_PHONE}）"
        else:
            forwarded = "原样转发"
        lines.append(
            "| {name} | `{trace}` | {binding} | `{cap}` | {decision} | {reason} | "
            "{obligations} | {forwarded} |".format(
                name=path["name"],
                trace=path["trace_id"],
                binding=path["binding"],
                cap=path["capability_id"],
                decision=decision,
                reason=reason_text,
                obligations=obligation_text,
                forwarded=forwarded,
            )
        )
    reason_text = ", ".join(
        f"{code} ×{count}" for code, count in report["reason_codes"].items()
    ) or "—"
    lines.extend(
        [
            "",
            "## 计数",
            "",
            f"- 用例 {counts['cases']} 条：允许 {counts['allowed']}，拒绝 {counts['denied']}，"
            f"脱敏 {counts['masked']} 次。",
            f"- 理由码：{reason_text}。",
            f"- 审计账本：{verify[1]} 条记录，verify={str(verify[0]).lower()}"
            f"（first_bad_seq={verify[2]}）。",
            "- 一致性用例：`conformance-cases.json`（4 条，"
            "schema `acps-r-conformance/v0.1`），供独立 oracle 的 `check-trace` 复核。",
            "",
            "## 证据文件",
            "",
            "- `audit-ledger.jsonl` — SM3 哈希链账本（只含摘要/分级/决定）。",
            "- `trace.json` — 四个 trace_id 各自的账本事件。",
            "- `conformance-cases.json` — 4 条一致性用例（输入快照 + observed）。",
            "- `report.json` — 机器可读的计数、理由码与决定。",
            "- `summary.md` — 本摘要。",
            "",
            "## 边界",
            "",
        ]
    )
    lines.extend(f"- {item}" for item in report["boundaries"])
    lines.extend(
        [
            "",
            "复跑：`python -m acps_refactored.cli demo --out <DIR>`；"
            "核验账本：`python -m acps_refactored.cli verify <DIR>/audit-ledger.jsonl`。",
            "",
        ]
    )
    return "\n".join(lines)


def run_demo(out_dir: str | Path) -> dict:
    """Run the deterministic synthetic demo, write the five evidence files, return report."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    # Re-running into the same directory must not append to (or keep) stale evidence.
    for name in ARTIFACT_FILES:
        target = out / name
        if target.is_file() or target.is_symlink():
            target.unlink()

    ledger = AuditLedger(out / "audit-ledger.jsonl")
    gateway = ACPsGateway(ledger, clock=lambda: FIXED_NOW)

    agent_aic = build_aic("1", "1", "34C2", "478BDF", "3GF546", AIC_SALT)
    if agent_aic != DEMO_AGENT_AIC:  # the spec's golden AIC, per ACPs-spec-AIC v02.02
        raise RuntimeError("demo invariant violated: golden AIC drifted")
    operator_aic = validate_aic(DEMO_OPERATOR_AIC, AIC_SALT)
    gateway.register_actor(operator_aic)

    # --- MCP: lookup_customer ------------------------------------------------
    gateway.register_mcp_server(
        agent_aic,
        MCP_TOOLS,
        allowed_purposes=("customer-support",),
        max_data_class=DataClass.SENSITIVE_PERSONAL,
        allow_raw_sensitive=False,
        retention_days=30,
    )
    mcp_stub = McpToolStub(
        MCP_TOOLS,
        handlers={
            TOOL_NAME: lambda arguments: {
                "found": True,
                "note": arguments.get("note", ""),
            }
        },
    )

    # --- A2A: research_brief -------------------------------------------------
    a2a_stub = A2AAgentStub(
        agent_aic,
        "Demo Agent",
        "演示智能体",
        skills=A2A_SKILLS,
        handler=_a2a_handler,
    )
    gateway.register_a2a_agent(
        agent_aic,
        a2a_stub.agent_card(),
        allowed_purposes=("research",),
        max_data_class=DataClass.SENSITIVE_PERSONAL,
        allow_raw_sensitive=False,
        retention_days=30,
    )

    # --- 同意凭据（合成数据，数据主体/签发者只是演示占位） -------------------
    consent_mcp = ConsentGrant(
        consent_id=CONSENT_MCP_ID,
        subject="demo-data-subject",
        grantee=operator_aic,
        capability_ids=(TOOL_NAME,),
        purposes=("customer-support",),
        data_classes=(DataClass.SENSITIVE_PERSONAL,),
        allow_raw=False,
        expires_at=CONSENT_EXPIRES_AT,
        issuer="demo-issuer",
    )
    consent_a2a = replace(
        consent_mcp,
        consent_id=CONSENT_A2A_ID,
        capability_ids=(SKILL_ID,),
        purposes=("research",),
    )
    gateway.grant_consent(consent_mcp)
    gateway.grant_consent(consent_a2a)

    # --- 4 条路径（固定 trace_id） -------------------------------------------
    mcp_arguments = {"phone": SYNTHETIC_PHONE, "note": "回访"}
    a2a_message = {
        "messageId": "m-demo-1",
        "role": "ROLE_USER",
        "parts": [
            {"data": {"topic": "套餐咨询", "contact_phone": SYNTHETIC_PHONE}}
        ],
    }

    mcp_allow_result = gateway.invoke_mcp_tool(
        actor=operator_aic,
        tool_name=TOOL_NAME,
        arguments=mcp_arguments,
        purpose="customer-support",
        consent_id=CONSENT_MCP_ID,
        stub=mcp_stub,
        trace_id=MCP_ALLOW_TRACE,
    )
    mcp_deny_result = gateway.invoke_mcp_tool(
        actor=operator_aic,
        tool_name=TOOL_NAME,
        arguments=mcp_arguments,
        purpose="customer-support",
        consent_id=None,
        stub=mcp_stub,
        trace_id=MCP_DENY_TRACE,
    )
    a2a_allow_result = gateway.invoke_a2a_skill(
        actor=operator_aic,
        skill_id=SKILL_ID,
        message=a2a_message,
        purpose="research",
        consent_id=CONSENT_A2A_ID,
        agent=a2a_stub,
        trace_id=A2A_ALLOW_TRACE,
    )
    # 撤销只影响之后的调用：先让 A2A allow 通过，再吊销同一凭据做 deny。
    revoked_consent = gateway.revoke_consent(CONSENT_A2A_ID)
    a2a_deny_result = gateway.invoke_a2a_skill(
        actor=operator_aic,
        skill_id=SKILL_ID,
        message=a2a_message,
        purpose="research",
        consent_id=CONSENT_A2A_ID,
        agent=a2a_stub,
        trace_id=A2A_DENY_TRACE,
    )

    if (
        not mcp_allow_result.allowed
        or not a2a_allow_result.allowed
        or mcp_deny_result.allowed
        or a2a_deny_result.allowed
    ):
        raise RuntimeError("demo invariant violated: allow/deny outcomes are not as expected")

    lookup_capability = gateway.registry.get(TOOL_NAME).capability  # type: ignore[union-attr]
    research_capability = gateway.registry.get(SKILL_ID).capability  # type: ignore[union-attr]

    # (name, binding, capability, consent-for-case, consent_id-passed, purpose, payload, result)
    invocations: list[dict[str, Any]] = [
        {
            "name": "mcp-allow",
            "binding": "mcp",
            "capability": lookup_capability,
            "consent": consent_mcp,
            "consent_id": CONSENT_MCP_ID,
            "purpose": "customer-support",
            "payload": mcp_arguments,
            "result": mcp_allow_result,
        },
        {
            "name": "mcp-deny",
            "binding": "mcp",
            "capability": lookup_capability,
            "consent": None,
            "consent_id": None,
            "purpose": "customer-support",
            "payload": mcp_arguments,
            "result": mcp_deny_result,
        },
        {
            "name": "a2a-allow",
            "binding": "a2a",
            "capability": research_capability,
            "consent": consent_a2a,
            "consent_id": CONSENT_A2A_ID,
            "purpose": "research",
            "payload": a2a_message,
            "result": a2a_allow_result,
        },
        {
            "name": "a2a-deny",
            "binding": "a2a",
            "capability": research_capability,
            "consent": revoked_consent,
            "consent_id": CONSENT_A2A_ID,
            "purpose": "research",
            "payload": a2a_message,
            "result": a2a_deny_result,
        },
    ]

    cases: list[dict] = []
    paths: list[dict] = []
    for item in invocations:
        result: InvocationResult = item["result"]
        capability = item["capability"]
        trace_id = result.trace_id
        cases.append(
            _case_for(
                trace_id=trace_id,
                operator_aic=operator_aic,
                capability=capability,
                consent=item["consent"],
                purpose=item["purpose"],
                payload=item["payload"],
                consent_id=item["consent_id"],
                result=result,
            )
        )
        paths.append(
            {
                "name": item["name"],
                "trace_id": trace_id,
                "binding": capability.binding,
                "capability_id": capability.id,
                "purpose": item["purpose"],
                "consent_id": item["consent_id"],
                "allowed": bool(result.allowed),
                "masked": reasons.OBLIGATION_MASK in result.obligations,
                "obligations": list(result.obligations),
                "reason_codes": list(result.reason_codes),
                "effective_classes": [
                    DataClass.from_value(value).value
                    for value in result.effective_classes
                ],
                "audit_seq": result.audit_seq,
                "forwarded_payload": result.forwarded_payload,
                "result": result.result,
            }
        )

    # Defensive: never let the raw synthetic phone reach ledgers/reports/summary.
    for path in paths:
        forwarded_text = json.dumps(path["forwarded_payload"], ensure_ascii=False)
        if SYNTHETIC_PHONE in forwarded_text:
            raise RuntimeError("demo invariant violated: forwarded payload is not masked")

    export_conformance_cases(cases, out / "conformance-cases.json")

    traces = {trace_id: ledger.trace(trace_id) for trace_id in TRACE_IDS}
    _write_json(out / "trace.json", traces)

    ok, record_count, first_bad_seq = ledger.verify()

    reason_counts: dict[str, int] = {}
    for code in reasons.ALL_REASON_CODES:
        count = sum(1 for path in paths if code in path["reason_codes"])
        if count:
            reason_counts[code] = count
    for path in paths:
        for code in path["reason_codes"]:
            if code not in reason_counts:
                reason_counts[code] = sum(
                    1 for other in paths if code in other["reason_codes"]
                )

    allowed_count = sum(1 for path in paths if path["allowed"])
    masked_count = sum(1 for path in paths if path["masked"])
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "version": __version__,
        "generated_at": _utc_iso(FIXED_NOW),
        "engine": "in-process-stub",
        "sm3_available": _sm3_available(),
        "counts": {
            "cases": len(paths),
            "allowed": allowed_count,
            "denied": len(paths) - allowed_count,
            "masked": masked_count,
        },
        "reason_codes": reason_counts,
        "trace_ids": list(TRACE_IDS),
        "ledger": {"verify": [ok, record_count, first_bad_seq]},
        "ledger_file": "audit-ledger.jsonl",
        "trace_file": "trace.json",
        "cases_file": "conformance-cases.json",
        "summary_file": "summary.md",
        "actors": {
            "operator_aic": operator_aic,
            "agent_aic": agent_aic,
        },
        "fixed_now": _utc_iso(FIXED_NOW),
        "paths": paths,
        "boundaries": list(BOUNDARIES),
    }

    _write_json(out / "report.json", report)
    (out / "summary.md").write_text(_summary_markdown(report), encoding="utf-8")
    return report
