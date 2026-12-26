"""ACPs-R v0.1 统一网关：MCP / A2A 绑定端到端主链路（ticket 05 / 06）。

一次 ``invoke_mcp_tool`` 的顺序::

    能力登记表（record.capability.binding == "mcp"）
        → 参与者状态 + 同意凭据
        → evaluate_request（默认拒绝）
        → 允许且有 MASK 义务：mask_payload(arguments)（默认全脱敏）
        → 调用 McpToolStub.call_tool(forwarded_payload)
        → 追加一条审计事件（只写摘要/级别/决定，不写原始载荷）
        → InvocationResult

约定
----
* 未登记的能力，或同 id 但 ``binding != "mcp"`` 的能力，一律按 ``capability=None``
  处理（``CAPABILITY_UNKNOWN``）。
* 被拒绝时不调用下游，``forwarded_payload`` 与 ``result`` 均为 ``None``；仍写
  ``decision="deny"`` 审计并返回 ``audit_seq``。
* 允许但无 MASK 义务时 ``forwarded_payload`` 即传入的 ``arguments``（不改写入参）；
  有 MASK 义务时是 ``mask_payload(arguments)`` 的新对象（不传 allow_raw_classes）。
* 下游抛异常：追加 ``decision="error"`` 审计（只含异常类型名，不含异常消息文本），
  然后原样 re-raise。
* 审计事件字段：``event_type="interaction.decision"``、``trace_id``、``actor``、
  ``capability_id``、``binding``、``purpose``、``decision``（allow/deny/error）、
  ``reasons``、``obligations``、``data_classes``、``consent_id``、``request_digest``、
  ``forwarded_digest``（拒绝为 None）、``masked``、``ts``；``ts`` 与策略判定共用
  同一次注入的 ``clock()`` 读数，规整为秒精度 UTC ISO-8601（``YYYY-MM-DDTHH:MM:SSZ``）；
  ``seq`` 由账本赋值并作为 ``audit_seq`` 返回，事件内不含 ``audit_seq``。
* ``register_a2a_agent`` 把 Agent Card 的 skills 登记为 ``binding="a2a"`` 的能力；
  ``invoke_a2a_skill`` 复用本类的 registry/consents/ledger/clock 与同样的
  「评估 → 义务 → 转发 → 审计」结构：payload 是整条 A2A message，默认脱敏
  （含 ``parts[].data`` 嵌套），允许时才调用 ``agent.send_message(forwarded)``；
  审计另带 ``message_id=message.get("messageId")`` 与
  ``task_id=message.get("taskId")``。未登记、或同 id 但 ``binding != "a2a"``
  的能力同样按 ``capability=None``（``CAPABILITY_UNKNOWN``）处理。
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

from . import reasons
from .adapters.a2a import A2AAgentStub, capabilities_from_agent_card
from .adapters.mcp import McpToolStub, capabilities_from_mcp_tools
from .audit import AuditLedger
from .crypto import canonical_json, sm3_hex
from .masking import mask_payload
from .models import (
    ActorState,
    CapabilityRecord,
    ConsentGrant,
    DataClass,
    InvocationResult,
    PolicyRequest,
)
from .policy import evaluate_request
from .registry import LocalRegistry

__all__ = ["ACPsGateway"]


def _coerce_declared_classes(
    declared_classes: Iterable[DataClass | str] | DataClass | str | None,
) -> tuple[DataClass, ...]:
    """把 ``declared_classes`` 归一为 ``DataClass`` 元组。

    接受单个 ``str``/``DataClass``、它们的任意可迭代对象，或 ``None``（视为空）。
    单个字符串按一个级别处理（不逐字符拆分）；其余非可迭代或元素类型非法时抛
    清晰的 ``TypeError``。
    """
    if declared_classes is None:
        return ()
    if isinstance(declared_classes, (str, DataClass)):
        items: tuple[Any, ...] = (declared_classes,)
    elif isinstance(declared_classes, (bytes, bytearray, memoryview, Mapping)):
        raise TypeError(
            "declared_classes must be a DataClass, a str, "
            "or an iterable of DataClass/str values"
        )
    else:
        try:
            items = tuple(declared_classes)
        except TypeError:
            raise TypeError(
                "declared_classes must be a DataClass, a str, "
                "or an iterable of DataClass/str values"
            ) from None
    normalized: list[DataClass] = []
    for item in items:
        if not isinstance(item, (str, DataClass)):
            raise TypeError("declared_classes must contain only DataClass or str values")
        normalized.append(DataClass.from_value(item))
    return tuple(normalized)


def _iso_z(value: datetime | str) -> str:
    """把时钟读数规整为秒精度 UTC ISO-8601（``YYYY-MM-DDTHH:MM:SSZ``）。

    接受带时区/无时区的 ``datetime`` 或可解析的 ISO-8601 字符串；带偏移的值
    转换到 UTC，无时区值按 UTC 解释（与 ``policy.evaluate_request`` 的 ``now``
    语义一致）。不读取系统时钟。
    """
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"clock returned an invalid ISO-8601 timestamp: {value!r}") from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise TypeError("clock must return a datetime or an ISO-8601 string")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ACPsGateway:
    """ACPs 执行点：能力登记 + 同意凭据 + 策略 + 脱敏 + 审计。"""

    def __init__(
        self,
        ledger: AuditLedger,
        *,
        registry: LocalRegistry | None = None,
        clock: Callable[[], datetime | str] | None = None,
    ) -> None:
        self.ledger = ledger
        self.registry = registry if registry is not None else LocalRegistry()
        self.consents: dict[str, ConsentGrant] = {}
        self.clock: Callable[[], datetime | str] = (
            clock if clock is not None else (lambda: datetime.now(timezone.utc))
        )

    # ----------------------------------------------------------- 登记与授权

    def register_actor(self, aic: str, state: ActorState | str = ActorState.ACTIVE) -> ActorState:
        """代理登记表设置参与者状态（默认 ACTIVE）。"""
        return self.registry.set_actor_state(aic, state)

    def register_mcp_server(
        self,
        agent_aic: str,
        tools: list[dict],
        *,
        allowed_purposes: tuple[str, ...] | list[str] = ("research",),
        max_data_class: DataClass | str = DataClass.SENSITIVE_PERSONAL,
        allow_raw_sensitive: bool = False,
        retention_days: int = 30,
        endpoint: str = "",
    ) -> list[CapabilityRecord]:
        """把 MCP ``tools/list`` 登记为能力；不自动把 actor 置为 ACTIVE。"""
        capabilities = capabilities_from_mcp_tools(
            tools,
            allowed_purposes=tuple(allowed_purposes or ()),
            max_data_class=max_data_class,
            allow_raw_sensitive=allow_raw_sensitive,
            retention_days=retention_days,
        )
        return [
            self.registry.register(capability, agent_aic, endpoint=endpoint)
            for capability in capabilities
        ]

    def register_a2a_agent(
        self,
        agent_aic: str,
        card: dict,
        *,
        allowed_purposes: tuple[str, ...] | list[str] = ("research",),
        max_data_class: DataClass | str = DataClass.SENSITIVE_PERSONAL,
        allow_raw_sensitive: bool = False,
        retention_days: int = 30,
        endpoint: str = "",
    ) -> list[CapabilityRecord]:
        """把 A2A Agent Card 的 skills 登记为 ``binding="a2a"`` 的能力。

        不自动把 actor 置为 ACTIVE，也不写审计（与 ``register_mcp_server`` 一致）。
        """
        capabilities = capabilities_from_agent_card(
            card,
            agent_aic,
            allowed_purposes=tuple(allowed_purposes or ()),
            max_data_class=max_data_class,
            allow_raw_sensitive=allow_raw_sensitive,
            retention_days=retention_days,
        )
        return [
            self.registry.register(capability, agent_aic, endpoint=endpoint)
            for capability in capabilities
        ]

    def grant_consent(self, consent: ConsentGrant) -> ConsentGrant:
        """按 ``consent.consent_id`` 存入同意凭据（同 id 覆盖）并返回它。"""
        self.consents[consent.consent_id] = consent
        return consent

    def revoke_consent(self, consent_id: str) -> ConsentGrant:
        """把已存凭据替换为 ``revoked=True`` 的副本（其余字段不变）并返回新凭据。

        未知 ``consent_id`` 抛 ``KeyError``。
        """
        try:
            current = self.consents[consent_id]
        except KeyError:
            raise KeyError(f"unknown consent: {consent_id!r}") from None
        revoked = replace(current, revoked=True)
        self.consents[consent_id] = revoked
        return revoked

    # ----------------------------------------------------------- MCP 调用

    def invoke_mcp_tool(
        self,
        *,
        actor: str,
        tool_name: str,
        arguments: dict,
        purpose: str,
        consent_id: str | None,
        stub: McpToolStub,
        trace_id: str | None = None,
        declared_classes: Iterable[DataClass | str] | DataClass | str | None = (),
    ) -> InvocationResult:
        """经策略、默认脱敏、审计后调用 MCP stub（拒绝时不调用下游）。"""
        trace = trace_id if trace_id else uuid.uuid4().hex

        record = self.registry.get(tool_name)
        capability = None
        if record is not None and record.capability.binding == "mcp":
            capability = record.capability

        actor_state = self.registry.get_actor_state(actor)
        consent = self.consents.get(consent_id) if consent_id else None

        request = PolicyRequest(
            actor=actor,
            capability_id=tool_name,
            purpose=purpose,
            declared_classes=_coerce_declared_classes(declared_classes),
            payload=arguments,
            consent_id=consent_id,
            trace_id=trace,
        )
        now = self.clock()
        decision = evaluate_request(request, capability, actor_state, consent, now)

        allowed = decision.allowed
        obligations = list(decision.obligations)
        masked = reasons.OBLIGATION_MASK in obligations
        if allowed:
            forwarded_payload: Any = mask_payload(arguments) if masked else arguments
        else:
            forwarded_payload = None

        request_digest = sm3_hex(canonical_json(arguments))

        def audit(decision_label: str, forwarded_digest: str | None, error_type: str | None = None) -> int:
            event: dict[str, Any] = {
                "event_type": "interaction.decision",
                "trace_id": trace,
                "actor": actor,
                "ts": _iso_z(now),
                "capability_id": tool_name,
                "binding": "mcp",
                "purpose": purpose,
                "decision": decision_label,
                "reasons": list(decision.reason_codes),
                "obligations": obligations,
                "data_classes": [item.value for item in decision.effective_classes],
                "consent_id": consent_id,
                "request_digest": request_digest,
                "forwarded_digest": forwarded_digest,
                "masked": masked,
            }
            if error_type is not None:
                event["error_type"] = error_type
            return int(self.ledger.append(event)["seq"])

        if not allowed:
            seq = audit("deny", None)
            return InvocationResult(
                allowed=False,
                reason_codes=list(decision.reason_codes),
                obligations=obligations,
                forwarded_payload=None,
                result=None,
                trace_id=trace,
                audit_seq=seq,
                effective_classes=tuple(decision.effective_classes),
            )

        forwarded_digest = sm3_hex(canonical_json(forwarded_payload))
        try:
            result = stub.call_tool(tool_name, forwarded_payload)
        except Exception as exc:
            # only the exception type is recorded; the message may embed raw payload
            audit("error", forwarded_digest, type(exc).__name__)
            raise

        seq = audit("allow", forwarded_digest)
        return InvocationResult(
            allowed=True,
            reason_codes=list(decision.reason_codes),
            obligations=obligations,
            forwarded_payload=forwarded_payload,
            result=result,
            trace_id=trace,
            audit_seq=seq,
            effective_classes=tuple(decision.effective_classes),
        )

    # ----------------------------------------------------------- A2A 调用

    def invoke_a2a_skill(
        self,
        *,
        actor: str,
        skill_id: str,
        message: dict,
        purpose: str,
        consent_id: str | None,
        agent: A2AAgentStub,
        trace_id: str | None = None,
        declared_classes: Iterable[DataClass | str] | DataClass | str | None = (),
    ) -> InvocationResult:
        """经策略、默认脱敏、审计后调用 A2A stub（拒绝时不调用下游）。

        与 ``invoke_mcp_tool`` 的唯一语义差异：payload 是整条 A2A message，
        下游方法是 ``agent.send_message(forwarded)``，审计多出 ``message_id`` /
        ``task_id`` 两个定位字段（取自原始 message）。
        """
        trace = trace_id if trace_id else uuid.uuid4().hex

        record = self.registry.get(skill_id)
        capability = None
        if record is not None and record.capability.binding == "a2a":
            capability = record.capability

        actor_state = self.registry.get_actor_state(actor)
        consent = self.consents.get(consent_id) if consent_id else None

        request = PolicyRequest(
            actor=actor,
            capability_id=skill_id,
            purpose=purpose,
            declared_classes=_coerce_declared_classes(declared_classes),
            payload=message,
            consent_id=consent_id,
            trace_id=trace,
        )
        now = self.clock()
        decision = evaluate_request(request, capability, actor_state, consent, now)

        allowed = decision.allowed
        obligations = list(decision.obligations)
        masked = reasons.OBLIGATION_MASK in obligations
        if allowed:
            forwarded_payload: Any = mask_payload(message) if masked else message
        else:
            forwarded_payload = None

        request_digest = sm3_hex(canonical_json(message))
        message_id = message.get("messageId") if isinstance(message, Mapping) else None
        task_id = message.get("taskId") if isinstance(message, Mapping) else None

        def audit(decision_label: str, forwarded_digest: str | None, error_type: str | None = None) -> int:
            event: dict[str, Any] = {
                "event_type": "interaction.decision",
                "trace_id": trace,
                "actor": actor,
                "ts": _iso_z(now),
                "capability_id": skill_id,
                "binding": "a2a",
                "purpose": purpose,
                "decision": decision_label,
                "reasons": list(decision.reason_codes),
                "obligations": obligations,
                "data_classes": [item.value for item in decision.effective_classes],
                "consent_id": consent_id,
                "message_id": message_id,
                "task_id": task_id,
                "request_digest": request_digest,
                "forwarded_digest": forwarded_digest,
                "masked": masked,
            }
            if error_type is not None:
                event["error_type"] = error_type
            return int(self.ledger.append(event)["seq"])

        if not allowed:
            seq = audit("deny", None)
            return InvocationResult(
                allowed=False,
                reason_codes=list(decision.reason_codes),
                obligations=obligations,
                forwarded_payload=None,
                result=None,
                trace_id=trace,
                audit_seq=seq,
                effective_classes=tuple(decision.effective_classes),
            )

        forwarded_digest = sm3_hex(canonical_json(forwarded_payload))
        try:
            result = agent.send_message(forwarded_payload)
        except Exception as exc:
            # only the exception type is recorded; the message may embed raw payload
            audit("error", forwarded_digest, type(exc).__name__)
            raise

        seq = audit("allow", forwarded_digest)
        return InvocationResult(
            allowed=True,
            reason_codes=list(decision.reason_codes),
            obligations=obligations,
            forwarded_payload=forwarded_payload,
            result=result,
            trace_id=trace,
            audit_seq=seq,
            effective_classes=tuple(decision.effective_classes),
        )
