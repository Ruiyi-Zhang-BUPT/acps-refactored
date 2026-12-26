"""End-to-end tests for ACPsGateway + A2A binding (ticket 06).

Synthetic data only. The ledger is a real on-disk JSONL hash chain; the A2A
downstream is the in-process ``A2AAgentStub``.
"""

import json
import re
from datetime import datetime, timezone

import pytest

from acps_refactored.adapters.a2a import A2AAgentStub
from acps_refactored.audit import AuditLedger
from acps_refactored.crypto import canonical_json, sm3_hex
from acps_refactored.gateway import ACPsGateway
from acps_refactored.models import ActorState, Capability, ConsentGrant, DataClass
from acps_refactored.registry import LocalRegistry

NOW = datetime(2026, 6, 1, 9, 0, 0, tzinfo=timezone.utc)
AUDIT_TS = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
ACTOR = "aic-actor-0001"
AGENT_AIC = "aic-agent-0002"
SKILL = "summarize_research"
RAW_PHONE = "13800138000"
MASKED_PHONE = "138****8000"
TRACE = "trace-a2a-fixed-001"

SKILLS = [
    {
        "id": SKILL,
        "name": "Research Summary",
        "description": "Summarise research notes.",
        "tags": ["research"],
    },
    {"id": "translate_note", "name": "Translate Note", "description": "Translate a note."},
]


def make_agent():
    return A2AAgentStub(
        AGENT_AIC,
        "Research Agent",
        "Summarises public research material.",
        SKILLS,
    )


def make_ledger(tmp_path):
    return AuditLedger(tmp_path / "audit-ledger.jsonl")


def make_gateway(tmp_path, *, allow_raw=False, agent=None):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    card = (agent or make_agent()).agent_card()
    records = gateway.register_a2a_agent(
        AGENT_AIC,
        card,
        allowed_purposes=("research",),
        allow_raw_sensitive=allow_raw,
        endpoint="local://a2a",
    )
    return gateway, ledger, records


def consent(**overrides):
    fields = {
        "consent_id": "consent-a2a-001",
        "subject": "data-subject-001",
        "grantee": ACTOR,
        "capability_ids": (SKILL,),
        "purposes": ("research",),
        "data_classes": (DataClass.INTERNAL, DataClass.SENSITIVE_PERSONAL),
        "allow_raw": False,
        "expires_at": "2027-01-01T00:00:00Z",
        "revoked": False,
        "issuer": "dpo-demo",
    }
    fields.update(overrides)
    return ConsentGrant(**fields)


def a2a_message():
    return {
        "messageId": "m1",
        "role": "ROLE_USER",
        "parts": [{"data": {"phone": RAW_PHONE}}],
    }


def test_register_a2a_agent_registers_capabilities_without_activating_actor(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    records = gateway.register_a2a_agent(
        AGENT_AIC,
        make_agent().agent_card(),
        allowed_purposes=("research", "support"),
        endpoint="local://a2a",
    )
    assert [record.capability.id for record in records] == [SKILL, "translate_note"]
    assert all(record.agent_aic == AGENT_AIC for record in records)
    assert all(record.endpoint == "local://a2a" for record in records)
    assert all(record.capability.binding == "a2a" for record in records)
    assert all(record.capability.input_fields is None for record in records)
    assert all(
        record.capability.allowed_purposes == ("research", "support") for record in records
    )
    assert all(record.capability.max_data_class is DataClass.SENSITIVE_PERSONAL for record in records)
    assert gateway.registry.get(SKILL) == records[0]
    # registration alone never activates the actor and never writes audit
    assert gateway.registry.get_actor_state(AGENT_AIC) is None
    assert ledger.verify() == (True, 0, None)


def test_register_a2a_agent_passes_policy_knobs_and_tolerates_empty_card(tmp_path):
    gateway = ACPsGateway(make_ledger(tmp_path), clock=lambda: NOW)
    assert gateway.register_a2a_agent(AGENT_AIC, {"name": "no skills"}) == []
    records = gateway.register_a2a_agent(
        AGENT_AIC,
        {"skills": [{"id": "only"}]},
        allowed_purposes=(),
        max_data_class="internal",
        allow_raw_sensitive=True,
        retention_days=7,
    )
    assert len(records) == 1
    capability = records[0].capability
    assert capability.allowed_purposes == ()
    assert capability.max_data_class is DataClass.INTERNAL
    assert capability.allow_raw_sensitive is True
    assert capability.retention_days == 7
    assert records[0].endpoint == ""


def test_positive_end_to_end_masks_nested_phone_before_agent_and_audits(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    agent = make_agent()
    message = a2a_message()
    message["taskId"] = "task-1"

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=message,
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
        trace_id=TRACE,
    )

    expected_forwarded = {
        "messageId": "m1",
        "role": "ROLE_USER",
        "parts": [{"data": {"phone": MASKED_PHONE}}],
        "taskId": "task-1",
    }
    assert result.allowed is True
    assert result.reason_codes == []
    assert "MASK" in result.obligations
    assert result.forwarded_payload == expected_forwarded
    assert agent.calls == [expected_forwarded]
    assert result.result["kind"] == "message"
    assert result.result["role"] == "ROLE_AGENT"
    assert result.result["parts"] == [{"text": "ack"}]
    assert isinstance(result.result["messageId"], str) and result.result["messageId"]
    assert result.trace_id == TRACE
    assert isinstance(result.audit_seq, int) and result.audit_seq > 0
    # the caller's message is not mutated
    assert message == {
        "messageId": "m1",
        "role": "ROLE_USER",
        "parts": [{"data": {"phone": RAW_PHONE}}],
        "taskId": "task-1",
    }

    assert ledger.verify() == (True, 1, None)
    events = ledger.trace(TRACE)
    assert len(events) == 1
    event = events[0]
    assert event["seq"] == result.audit_seq
    assert event["event_type"] == "interaction.decision"
    assert event["binding"] == "a2a"
    assert event["capability_id"] == SKILL
    assert event["actor"] == ACTOR
    assert event["purpose"] == "research"
    assert event["decision"] == "allow"
    assert event["reasons"] == []
    assert event["obligations"] == result.obligations
    assert event["data_classes"] == ["sensitive_personal"]
    assert event["consent_id"] == "consent-a2a-001"
    assert event["masked"] is True
    assert event["message_id"] == "m1"
    assert event["task_id"] == "task-1"
    assert event["request_digest"] == sm3_hex(canonical_json(message))
    assert event["request_digest"] == sm3_hex(canonical_json(a2a_message() | {"taskId": "task-1"}))
    assert event["forwarded_digest"] == sm3_hex(canonical_json(expected_forwarded))
    assert event["forwarded_digest"] != event["request_digest"]
    assert "audit_seq" not in event
    assert "forwarded_payload" not in event
    assert "message" not in event

    # the ledger file is a JSONL chain whose full text never contains the raw phone
    text = ledger.path.read_text(encoding="utf-8")
    assert json.loads(text.strip())["decision"] == "allow"
    assert RAW_PHONE not in text


def test_allow_audit_records_missing_optional_ids_as_none(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    agent = make_agent()
    message = {"messageId": "m-only", "role": "ROLE_USER", "parts": [{"text": "plain"}]}

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=message,
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
    )
    assert result.allowed is True
    assert result.forwarded_payload == message
    assert agent.calls == [message]
    assert isinstance(result.trace_id, str) and len(result.trace_id) == 32
    int(result.trace_id, 16)
    events = ledger.trace(result.trace_id)
    assert len(events) == 1
    assert events[0]["message_id"] == "m-only"
    assert events[0]["task_id"] is None
    assert events[0]["masked"] is False
    assert ledger.verify() == (True, 1, None)


def test_negative_missing_consent_denies_without_agent_call_and_audits(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    agent = make_agent()
    message = a2a_message()
    message["taskId"] = "task-1"

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=message,
        purpose="research",
        consent_id=None,
        agent=agent,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "CONSENT_MISSING" in result.reason_codes
    assert result.result is None
    assert result.forwarded_payload is None
    assert agent.calls == []
    assert isinstance(result.audit_seq, int) and result.audit_seq > 0
    events = ledger.trace(TRACE)
    assert len(events) == 1
    event = events[0]
    assert event["decision"] == "deny"
    assert "CONSENT_MISSING" in event["reasons"]
    assert event["binding"] == "a2a"
    assert event["capability_id"] == SKILL
    assert event["message_id"] == "m1"
    assert event["task_id"] == "task-1"
    assert event["forwarded_digest"] is None
    assert event["masked"] is False
    assert event["seq"] == result.audit_seq
    assert ledger.verify() == (True, 1, None)
    assert RAW_PHONE not in ledger.path.read_text(encoding="utf-8")


def test_negative_unknown_skill_denies_capability_unknown_without_agent_call(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent(capability_ids=("ghost_skill",)))
    agent = A2AAgentStub(
        AGENT_AIC,
        "Ghost Agent",
        "Not registered.",
        [{"id": "ghost_skill", "name": "Ghost"}],
    )

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id="ghost_skill",
        message=a2a_message(),
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "CAPABILITY_UNKNOWN" in result.reason_codes
    assert result.result is None
    assert result.forwarded_payload is None
    assert agent.calls == []
    event = ledger.trace(TRACE)[0]
    assert event["decision"] == "deny"
    assert "CAPABILITY_UNKNOWN" in event["reasons"]
    assert event["capability_id"] == "ghost_skill"
    assert ledger.verify() == (True, 1, None)


def test_same_id_with_non_a2a_binding_is_treated_as_unknown(tmp_path):
    registry = LocalRegistry()
    registry.set_actor_state(ACTOR, ActorState.ACTIVE)
    registry.register(
        Capability(id=SKILL, title="Not A2A", binding="mcp", allowed_purposes=("research",)),
        ACTOR,
    )
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, registry=registry, clock=lambda: NOW)
    gateway.grant_consent(consent())
    agent = make_agent()

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "CAPABILITY_UNKNOWN" in result.reason_codes
    assert agent.calls == []
    assert result.result is None
    assert result.forwarded_payload is None
    event = ledger.trace(TRACE)[0]
    assert event["decision"] == "deny"
    assert event["binding"] == "a2a"
    assert ledger.verify() == (True, 1, None)


def test_downstream_exception_writes_error_audit_then_reraises(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())

    def boom(message):
        phone = message["parts"][0]["data"]["phone"]
        raise RuntimeError(f"agent exploded on {phone}")

    agent = A2AAgentStub(
        AGENT_AIC,
        "Research Agent",
        "Summarises public research material.",
        SKILLS,
        handler=boom,
    )

    with pytest.raises(RuntimeError, match="agent exploded"):
        gateway.invoke_a2a_skill(
            actor=ACTOR,
            skill_id=SKILL,
            message=a2a_message(),
            purpose="research",
            consent_id="consent-a2a-001",
            agent=agent,
            trace_id=TRACE,
        )

    assert len(agent.calls) == 1
    assert agent.calls[0]["parts"][0]["data"]["phone"] == MASKED_PHONE
    events = ledger.trace(TRACE)
    assert len(events) == 1
    event = events[0]
    assert event["decision"] == "error"
    assert event["error_type"] == "RuntimeError"
    assert event["masked"] is True
    assert event["message_id"] == "m1"
    assert event["forwarded_digest"] == sm3_hex(
        canonical_json(
            {"messageId": "m1", "role": "ROLE_USER", "parts": [{"data": {"phone": MASKED_PHONE}}]}
        )
    )
    assert ledger.verify() == (True, 1, None)
    text = ledger.path.read_text(encoding="utf-8")
    assert RAW_PHONE not in text
    # the exception message embedded the raw phone; it must not be audited either
    assert "agent exploded" not in text


def test_raw_capability_without_raw_consent_still_masks(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path, allow_raw=True)
    gateway.grant_consent(consent(allow_raw=False))
    agent = make_agent()
    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
        trace_id=TRACE,
    )
    assert result.allowed is True
    assert "MASK" in result.obligations
    assert result.forwarded_payload["parts"][0]["data"]["phone"] == MASKED_PHONE
    assert agent.calls[0]["parts"][0]["data"]["phone"] == MASKED_PHONE
    assert ledger.trace(TRACE)[0]["masked"] is True


def test_trace_returns_only_matching_events_and_verify_passes(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    agent = make_agent()

    allowed = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
        trace_id="trace-allow",
    )
    denied = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id=None,
        agent=agent,
        trace_id="trace-deny",
    )

    allow_events = ledger.trace("trace-allow")
    deny_events = ledger.trace("trace-deny")
    assert [event["decision"] for event in allow_events] == ["allow"]
    assert [event["decision"] for event in deny_events] == ["deny"]
    assert allow_events[0]["seq"] == allowed.audit_seq
    assert deny_events[0]["seq"] == denied.audit_seq
    assert ledger.trace("trace-unknown") == []
    assert ledger.verify() == (True, 2, None)
    assert len(agent.calls) == 1


def test_revoked_consent_denies_without_agent_call(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    gateway.revoke_consent("consent-a2a-001")
    agent = make_agent()

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
        trace_id=TRACE,
    )
    assert result.allowed is False
    assert "CONSENT_REVOKED" in result.reason_codes
    assert agent.calls == []
    assert ledger.trace(TRACE)[0]["decision"] == "deny"
    assert ledger.verify() == (True, 1, None)


# ------------------------------------------------- audit ts from injected clock


def test_audit_ts_uses_injected_clock_for_a2a_allow_and_deny(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: AUDIT_TS)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    gateway.register_a2a_agent(
        AGENT_AIC,
        make_agent().agent_card(),
        allowed_purposes=("research",),
        endpoint="local://a2a",
    )
    gateway.grant_consent(consent())
    agent = make_agent()

    allowed = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id="consent-a2a-001",
        agent=agent,
        trace_id="trace-ts-a2a-allow",
    )
    denied = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id=None,
        agent=agent,
        trace_id="trace-ts-a2a-deny",
    )

    assert allowed.allowed is True
    assert denied.allowed is False
    records = list(ledger.records())
    assert [(record["decision"], record["ts"]) for record in records] == [
        ("allow", "2026-12-26T12:00:00Z"),
        ("deny", "2026-12-26T12:00:00Z"),
    ]
    assert ledger.verify() == (True, 2, None)


def test_audit_ts_error_path_also_uses_injected_clock(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: AUDIT_TS)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    gateway.register_a2a_agent(
        AGENT_AIC,
        make_agent().agent_card(),
        allowed_purposes=("research",),
    )
    gateway.grant_consent(consent())

    def boom(message):
        raise RuntimeError("agent exploded")

    agent = A2AAgentStub(
        AGENT_AIC,
        "Research Agent",
        "Summarises public research material.",
        SKILLS,
        handler=boom,
    )
    with pytest.raises(RuntimeError, match="agent exploded"):
        gateway.invoke_a2a_skill(
            actor=ACTOR,
            skill_id=SKILL,
            message=a2a_message(),
            purpose="research",
            consent_id="consent-a2a-001",
            agent=agent,
            trace_id=TRACE,
        )

    events = ledger.trace(TRACE)
    assert len(events) == 1
    assert events[0]["decision"] == "error"
    assert events[0]["ts"] == "2026-12-26T12:00:00Z"
    assert ledger.verify() == (True, 1, None)


def test_audit_ts_default_clock_is_parseable_utc(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    gateway.register_a2a_agent(
        AGENT_AIC,
        make_agent().agent_card(),
        allowed_purposes=("research",),
    )
    gateway.grant_consent(consent())
    before = datetime.now(timezone.utc).replace(microsecond=0)

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id="consent-a2a-001",
        agent=make_agent(),
        trace_id=TRACE,
    )

    after = datetime.now(timezone.utc)
    assert result.allowed is True
    ts = ledger.trace(TRACE)[0]["ts"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ts)
    written = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert before <= written <= after
