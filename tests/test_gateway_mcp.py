"""End-to-end tests for ACPsGateway + MCP binding (ticket 05).

Synthetic data only. The ledger is a real on-disk JSONL hash chain; the MCP
downstream is the in-process ``McpToolStub``.
"""

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from acps_refactored.adapters.mcp import McpToolStub
from acps_refactored.audit import AuditLedger
from acps_refactored.crypto import canonical_json, sm3_hex
from acps_refactored.gateway import ACPsGateway
from acps_refactored.models import ActorState, Capability, ConsentGrant, DataClass
from acps_refactored.registry import LocalRegistry

NOW = datetime(2026, 6, 1, 9, 0, 0, tzinfo=timezone.utc)
AUDIT_TS = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
ACTOR = "aic-actor-0001"
TOOL = "lookup_customer"
RAW_PHONE = "13800138000"
MASKED_PHONE = "138****8000"
TRACE = "trace-fixed-001"

TOOLS = [
    {
        "name": TOOL,
        "title": "Customer Lookup",
        "description": "Look up a customer by phone number.",
        "inputSchema": {
            "type": "object",
            "properties": {"phone": {"type": "string", "description": "mobile"}},
            "required": ["phone"],
        },
    },
    {
        "name": "ping",
        "description": "Health check",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def make_ledger(tmp_path):
    return AuditLedger(tmp_path / "audit-ledger.jsonl")


def make_gateway(tmp_path, *, allow_raw=False):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    records = gateway.register_mcp_server(
        ACTOR,
        TOOLS,
        allowed_purposes=("research",),
        allow_raw_sensitive=allow_raw,
    )
    return gateway, ledger, records


def consent(**overrides):
    fields = {
        "consent_id": "consent-001",
        "subject": "data-subject-001",
        "grantee": ACTOR,
        "capability_ids": (TOOL,),
        "purposes": ("research",),
        "data_classes": (DataClass.INTERNAL, DataClass.SENSITIVE_PERSONAL),
        "allow_raw": False,
        "expires_at": "2027-01-01T00:00:00Z",
        "revoked": False,
        "issuer": "dpo-demo",
    }
    fields.update(overrides)
    return ConsentGrant(**fields)


def test_gateway_public_state_and_constructor_defaults(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger)
    assert gateway.ledger is ledger
    assert isinstance(gateway.registry, LocalRegistry)
    assert gateway.consents == {}

    registry = LocalRegistry()
    other = ACPsGateway(ledger, registry=registry)
    assert other.registry is registry


def test_register_mcp_server_registers_capabilities_without_activating_actor(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    records = gateway.register_mcp_server(ACTOR, TOOLS, allowed_purposes=("research",), endpoint="local://mcp")
    assert [record.capability.id for record in records] == [TOOL, "ping"]
    assert all(record.agent_aic == ACTOR for record in records)
    assert all(record.endpoint == "local://mcp" for record in records)
    assert all(record.capability.binding == "mcp" for record in records)
    assert all(record.capability.allowed_purposes == ("research",) for record in records)
    assert gateway.registry.get(TOOL) == records[0]
    # registration alone never activates the actor
    assert gateway.registry.get_actor_state(ACTOR) is None
    # and audit is untouched by registration
    assert ledger.verify() == (True, 0, None)


def test_register_actor_proxies_registry(tmp_path):
    gateway = ACPsGateway(make_ledger(tmp_path), clock=lambda: NOW)
    gateway.register_actor(ACTOR)
    assert gateway.registry.get_actor_state(ACTOR) is ActorState.ACTIVE
    gateway.register_actor(ACTOR, ActorState.SUSPENDED)
    assert gateway.registry.get_actor_state(ACTOR) is ActorState.SUSPENDED


def test_grant_and_revoke_consent_replace_with_revoked_copy(tmp_path):
    gateway = ACPsGateway(make_ledger(tmp_path), clock=lambda: NOW)
    original = consent()
    assert gateway.grant_consent(original) == original
    assert gateway.consents["consent-001"] == original

    revoked = gateway.revoke_consent("consent-001")
    assert revoked.revoked is True
    assert gateway.consents["consent-001"] == revoked
    assert gateway.consents["consent-001"] is not original
    # all other fields preserved; the caller's original object is untouched
    assert original.revoked is False
    assert revoked.consent_id == original.consent_id
    assert revoked.subject == original.subject
    assert revoked.grantee == original.grantee
    assert revoked.capability_ids == original.capability_ids
    assert revoked.purposes == original.purposes
    assert revoked.data_classes == original.data_classes
    assert revoked.allow_raw == original.allow_raw
    assert revoked.expires_at == original.expires_at
    assert revoked.issuer == original.issuer

    with pytest.raises(KeyError):
        gateway.revoke_consent("does-not-exist")


def test_positive_end_to_end_masks_phone_before_downstream_and_audits(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    stub = McpToolStub(TOOLS)
    arguments = {"phone": RAW_PHONE}

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments=arguments,
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
    )

    assert result.allowed is True
    assert result.reason_codes == []
    assert "MASK" in result.obligations
    assert result.forwarded_payload == {"phone": MASKED_PHONE}
    assert result.result == {"echo": {"phone": MASKED_PHONE}}
    assert result.trace_id == TRACE
    assert isinstance(result.audit_seq, int) and result.audit_seq > 0
    # downstream got only the masked value, and the caller's dict was not mutated
    assert stub.calls == [(TOOL, {"phone": MASKED_PHONE})]
    assert arguments == {"phone": RAW_PHONE}

    assert ledger.verify() == (True, 1, None)
    events = ledger.trace(TRACE)
    assert len(events) == 1
    event = events[0]
    assert event["seq"] == result.audit_seq
    assert event["event_type"] == "interaction.decision"
    assert event["actor"] == ACTOR
    assert event["capability_id"] == TOOL
    assert event["binding"] == "mcp"
    assert event["purpose"] == "research"
    assert event["decision"] == "allow"
    assert event["reasons"] == []
    assert event["data_classes"] == ["sensitive_personal"]
    assert event["consent_id"] == "consent-001"
    assert event["masked"] is True
    assert event["forwarded_digest"] and len(event["forwarded_digest"]) == 64
    assert event["request_digest"] == sm3_hex(canonical_json({"phone": RAW_PHONE}))
    assert event["forwarded_digest"] == sm3_hex(canonical_json({"phone": MASKED_PHONE}))
    assert event["forwarded_digest"] != event["request_digest"]
    assert "audit_seq" not in event
    # the ledger file is a JSONL chain whose full text never contains the raw phone
    text = ledger.path.read_text(encoding="utf-8")
    assert json.loads(text.strip())["decision"] == "allow"
    assert RAW_PHONE not in text
    assert "forwarded_payload" not in event
    assert "arguments" not in event


def test_trace_id_is_generated_when_omitted(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    stub = McpToolStub(TOOLS)
    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
    )
    assert result.allowed is True
    assert isinstance(result.trace_id, str) and len(result.trace_id) == 32
    int(result.trace_id, 16)  # hex
    assert len(ledger.trace(result.trace_id)) == 1
    assert ledger.verify() == (True, 1, None)


def test_negative_missing_consent_denies_without_downstream_call_and_audits(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    stub = McpToolStub(TOOLS)

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id=None,
        stub=stub,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "CONSENT_MISSING" in result.reason_codes
    assert result.result is None
    assert result.forwarded_payload is None
    assert stub.calls == []
    assert isinstance(result.audit_seq, int) and result.audit_seq > 0
    events = ledger.trace(TRACE)
    assert len(events) == 1
    event = events[0]
    assert event["decision"] == "deny"
    assert "CONSENT_MISSING" in event["reasons"]
    assert event["forwarded_digest"] is None
    assert event["seq"] == result.audit_seq
    assert ledger.verify() == (True, 1, None)
    assert RAW_PHONE not in ledger.path.read_text(encoding="utf-8")


def test_negative_unregistered_actor_denies_actor_not_active(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    # the MCP server is registered and a consent exists, but no actor registration
    gateway.register_mcp_server(ACTOR, TOOLS, allowed_purposes=("research",))
    gateway.grant_consent(consent())
    assert gateway.registry.get_actor_state(ACTOR) is None
    stub = McpToolStub(TOOLS)

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "ACTOR_NOT_ACTIVE" in result.reason_codes
    assert stub.calls == []
    assert result.result is None
    assert ledger.trace(TRACE)[0]["decision"] == "deny"
    assert "ACTOR_NOT_ACTIVE" in ledger.trace(TRACE)[0]["reasons"]
    assert ledger.verify() == (True, 1, None)


def test_negative_unknown_tool_denies_capability_unknown_without_downstream_call(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent(capability_ids=("ghost_tool",)))
    stub = McpToolStub(TOOLS + [{"name": "ghost_tool"}])

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name="ghost_tool",
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "CAPABILITY_UNKNOWN" in result.reason_codes
    assert stub.calls == []
    assert result.result is None
    assert result.forwarded_payload is None
    assert ledger.trace(TRACE)[0]["decision"] == "deny"
    assert ledger.verify() == (True, 1, None)


def test_non_mcp_capability_with_same_id_is_treated_as_unknown(tmp_path):
    registry = LocalRegistry()
    registry.set_actor_state(ACTOR, ActorState.ACTIVE)
    registry.register(
        Capability(id=TOOL, title="Not MCP", binding="a2a", allowed_purposes=("research",)),
        ACTOR,
    )
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, registry=registry, clock=lambda: NOW)
    gateway.grant_consent(consent())
    stub = McpToolStub(TOOLS)

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
    )
    assert result.allowed is False
    assert "CAPABILITY_UNKNOWN" in result.reason_codes
    assert stub.calls == []
    assert ledger.verify() == (True, 1, None)


def test_allow_raw_requires_both_capability_and_consent(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path, allow_raw=True)
    gateway.grant_consent(consent(allow_raw=True))
    stub = McpToolStub(TOOLS)
    arguments = {"phone": RAW_PHONE}

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments=arguments,
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
    )

    assert result.allowed is True
    assert "MASK" not in result.obligations
    assert result.forwarded_payload == {"phone": RAW_PHONE}
    assert stub.calls == [(TOOL, {"phone": RAW_PHONE})]
    event = ledger.trace(TRACE)[0]
    assert event["masked"] is False
    assert event["decision"] == "allow"
    assert ledger.verify() == (True, 1, None)
    # raw value is represented only by a digest in the ledger
    assert RAW_PHONE not in ledger.path.read_text(encoding="utf-8")


def test_raw_capability_without_raw_consent_still_masks(tmp_path):
    gateway, _, _ = make_gateway(tmp_path, allow_raw=True)
    gateway.grant_consent(consent(allow_raw=False))
    stub = McpToolStub(TOOLS)
    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
    )
    assert result.allowed is True
    assert "MASK" in result.obligations
    assert result.forwarded_payload == {"phone": MASKED_PHONE}
    assert stub.calls == [(TOOL, {"phone": MASKED_PHONE})]


def test_revoked_consent_denies_and_preserves_audit(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    gateway.revoke_consent("consent-001")
    stub = McpToolStub(TOOLS)

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "CONSENT_REVOKED" in result.reason_codes
    assert stub.calls == []
    assert ledger.verify() == (True, 1, None)
    assert ledger.trace(TRACE)[0]["decision"] == "deny"


def test_field_not_registered_denies_without_call(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())
    stub = McpToolStub(TOOLS)

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE, "address": "synthetic street 1"},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
    )

    assert result.allowed is False
    assert "FIELD_NOT_REGISTERED" in result.reason_codes
    assert stub.calls == []
    assert ledger.trace(TRACE)[0]["decision"] == "deny"
    assert ledger.verify() == (True, 1, None)


def test_downstream_exception_writes_error_audit_then_reraises(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    gateway.grant_consent(consent())

    def boom(arguments):
        raise RuntimeError(f"downstream exploded on {arguments['phone']}")

    stub = McpToolStub(TOOLS, handlers={TOOL: boom})

    with pytest.raises(RuntimeError, match="downstream exploded"):
        gateway.invoke_mcp_tool(
            actor=ACTOR,
            tool_name=TOOL,
            arguments={"phone": RAW_PHONE},
            purpose="research",
            consent_id="consent-001",
            stub=stub,
            trace_id=TRACE,
        )

    assert stub.calls == [(TOOL, {"phone": MASKED_PHONE})]
    events = ledger.trace(TRACE)
    assert len(events) == 1
    assert events[0]["decision"] == "error"
    assert events[0]["masked"] is True
    assert events[0]["forwarded_digest"] is not None
    assert ledger.verify() == (True, 1, None)
    text = ledger.path.read_text(encoding="utf-8")
    assert RAW_PHONE not in text
    # the exception message carried the raw phone; it must not have been audited either
    assert "downstream exploded" not in text


def test_denied_invocation_does_not_append_forwarded_payload_or_echo(tmp_path):
    gateway, ledger, _ = make_gateway(tmp_path)
    stub = McpToolStub(TOOLS)
    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id=None,
        stub=stub,
    )
    assert result.allowed is False
    assert result.forwarded_payload is None
    assert len(ledger.trace(result.trace_id)) == 1
    assert stub.calls == []


# ------------------------------------------------- audit ts from injected clock


def test_audit_ts_uses_injected_clock_for_mcp_allow_and_deny(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: AUDIT_TS)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    gateway.register_mcp_server(ACTOR, TOOLS, allowed_purposes=("research",))
    gateway.grant_consent(consent())
    stub = McpToolStub(TOOLS)

    allowed = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id="trace-ts-allow",
    )
    denied = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id=None,
        stub=stub,
        trace_id="trace-ts-deny",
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
    gateway.register_mcp_server(ACTOR, TOOLS, allowed_purposes=("research",))
    gateway.grant_consent(consent())

    def boom(arguments):
        raise RuntimeError("downstream exploded")

    stub = McpToolStub(TOOLS, handlers={TOOL: boom})
    with pytest.raises(RuntimeError, match="downstream exploded"):
        gateway.invoke_mcp_tool(
            actor=ACTOR,
            tool_name=TOOL,
            arguments={"phone": RAW_PHONE},
            purpose="research",
            consent_id="consent-001",
            stub=stub,
            trace_id=TRACE,
        )

    events = ledger.trace(TRACE)
    assert len(events) == 1
    assert events[0]["decision"] == "error"
    assert events[0]["ts"] == "2026-12-26T12:00:00Z"
    assert ledger.verify() == (True, 1, None)


@pytest.mark.parametrize(
    "clock_value",
    [
        datetime(2026, 12, 26, 20, 0, 0, tzinfo=timezone(timedelta(hours=8))),
        datetime(2026, 12, 26, 12, 0, 0),
        "2026-12-26T20:00:00+08:00",
        "2026-12-26T12:00:00Z",
        "2026-12-26T12:00:00",
    ],
)
def test_audit_ts_normalizes_datetime_and_iso_clock_values_to_utc(tmp_path, clock_value):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger, clock=lambda: clock_value)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    gateway.register_mcp_server(ACTOR, TOOLS, allowed_purposes=("research",))
    gateway.grant_consent(consent())

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=McpToolStub(TOOLS),
        trace_id=TRACE,
    )

    assert result.allowed is True
    assert ledger.trace(TRACE)[0]["ts"] == "2026-12-26T12:00:00Z"


def test_audit_ts_default_clock_is_parseable_utc(tmp_path):
    ledger = make_ledger(tmp_path)
    gateway = ACPsGateway(ledger)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    gateway.register_mcp_server(ACTOR, TOOLS, allowed_purposes=("research",))
    gateway.grant_consent(consent())
    before = datetime.now(timezone.utc).replace(microsecond=0)

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"phone": RAW_PHONE},
        purpose="research",
        consent_id="consent-001",
        stub=McpToolStub(TOOLS),
        trace_id=TRACE,
    )

    after = datetime.now(timezone.utc)
    assert result.allowed is True
    ts = ledger.trace(TRACE)[0]["ts"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ts)
    written = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert before <= written <= after
