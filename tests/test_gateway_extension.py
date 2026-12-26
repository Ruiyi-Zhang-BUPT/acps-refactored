"""Tests for ticket 09: gateway declared_classes / effective_classes extension.

Synthetic data only. Both bindings (MCP and A2A) must accept the optional
``declared_classes`` keyword and report the policy decision's effective classes
on both allow and deny results, without changing legacy call sites.
"""

from datetime import datetime, timezone

import pytest

from acps_refactored.adapters.a2a import A2AAgentStub
from acps_refactored.adapters.mcp import McpToolStub
from acps_refactored.audit import AuditLedger
from acps_refactored.gateway import ACPsGateway
from acps_refactored.models import ActorState, ConsentGrant, DataClass, InvocationResult

NOW = datetime(2026, 6, 1, 9, 0, 0, tzinfo=timezone.utc)
ACTOR = "aic-actor-0001"
AGENT_AIC = "aic-agent-0002"
TOOL = "search_notes"
SKILL = "summarize_notes"
TRACE = "trace-ext-fixed-001"

TOOLS = [
    {
        "name": TOOL,
        "title": "Search Notes",
        "description": "Search internal notes.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
        },
    }
]
SKILLS = [
    {"id": SKILL, "name": "Summarise Notes", "description": "Summarise internal notes."}
]


def make_mcp(tmp_path, *, max_data_class="sensitive_personal"):
    ledger = AuditLedger(tmp_path / "audit-mcp.jsonl")
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    records = gateway.register_mcp_server(
        ACTOR,
        TOOLS,
        allowed_purposes=("research",),
        max_data_class=max_data_class,
    )
    return gateway, records[0].capability, McpToolStub(TOOLS)


def make_a2a(tmp_path, *, max_data_class="sensitive_personal"):
    ledger = AuditLedger(tmp_path / "audit-a2a.jsonl")
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    agent = A2AAgentStub(
        AGENT_AIC,
        "Notes Agent",
        "Summarises internal notes.",
        SKILLS,
    )
    records = gateway.register_a2a_agent(
        AGENT_AIC,
        agent.agent_card(),
        allowed_purposes=("research",),
        max_data_class=max_data_class,
    )
    return gateway, records[0].capability, agent


def consent(capability_id, *, data_classes, consent_id="consent-001"):
    return ConsentGrant(
        consent_id=consent_id,
        subject="data-subject-001",
        grantee=ACTOR,
        capability_ids=(capability_id,),
        purposes=("research",),
        data_classes=tuple(data_classes),
        allow_raw=False,
        expires_at="2027-01-01T00:00:00Z",
        revoked=False,
        issuer="dpo-demo",
    )


def invoke_mcp(gateway, stub, *, declared_classes=None, arguments=None, consent_id="consent-001"):
    kwargs = {}
    if arguments is None:
        arguments = {"query": "quarterly notes"}
    if declared_classes is not None:
        kwargs["declared_classes"] = declared_classes
    return gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments=arguments,
        purpose="research",
        consent_id=consent_id,
        stub=stub,
        trace_id=TRACE,
        **kwargs,
    )


def a2a_message():
    return {
        "messageId": "m1",
        "role": "ROLE_USER",
        "parts": [{"text": "summarise the quarterly notes"}],
    }


def invoke_a2a(gateway, agent, *, declared_classes=None, consent_id="consent-001"):
    kwargs = {}
    if declared_classes is not None:
        kwargs["declared_classes"] = declared_classes
    return gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id=consent_id,
        agent=agent,
        trace_id=TRACE,
        **kwargs,
    )


# --------------------------------------------------------------------- MCP


def test_mcp_declared_internal_missing_from_consent_is_class_mismatch(tmp_path):
    gateway, _, stub = make_mcp(tmp_path)
    gateway.grant_consent(
        consent(TOOL, data_classes=(DataClass.SENSITIVE_PERSONAL,))
    )

    result = invoke_mcp(gateway, stub, declared_classes=["internal"])

    assert result.allowed is False
    assert result.reason_codes == ["CONSENT_CLASS_MISMATCH"]
    # effective classes are reported on denied results too
    assert result.effective_classes == (DataClass.INTERNAL,)
    assert result.forwarded_payload is None
    assert result.result is None
    assert stub.calls == []


@pytest.mark.parametrize(
    "declared",
    [["internal"], ("internal",), [DataClass.INTERNAL], (DataClass.INTERNAL,)],
)
def test_mcp_declared_internal_allowed_when_consent_and_capability_allow_it(tmp_path, declared):
    gateway, _, stub = make_mcp(tmp_path, max_data_class="internal")
    gateway.grant_consent(consent(TOOL, data_classes=(DataClass.INTERNAL,)))
    arguments = {"query": "quarterly notes"}

    result = invoke_mcp(gateway, stub, declared_classes=declared, arguments=arguments)

    assert result.allowed is True
    assert result.reason_codes == []
    assert result.obligations == ["AUDIT", "RETENTION"]
    assert result.effective_classes == (DataClass.INTERNAL,)
    assert result.forwarded_payload == arguments
    assert stub.calls == [(TOOL, arguments)]
    assert result.result == {"echo": arguments}


def test_mcp_declared_important_core_is_denied_by_default(tmp_path):
    gateway, _, stub = make_mcp(tmp_path)
    gateway.grant_consent(consent(TOOL, data_classes=(DataClass.IMPORTANT_CORE,)))

    result = invoke_mcp(gateway, stub, declared_classes=["important_core"])

    assert result.allowed is False
    assert result.reason_codes == ["CLASS_EXCEEDS_CAPABILITY"]
    assert result.effective_classes == (DataClass.IMPORTANT_CORE,)
    assert result.forwarded_payload is None
    assert stub.calls == []


def test_mcp_declared_classes_union_with_detected_pii(tmp_path):
    gateway, _, stub = make_mcp(tmp_path)
    gateway.grant_consent(
        consent(TOOL, data_classes=(DataClass.PUBLIC, DataClass.SENSITIVE_PERSONAL))
    )

    result = invoke_mcp(
        gateway,
        stub,
        declared_classes=["public"],
        arguments={"query": "13800138000"},
    )

    assert result.allowed is True
    # declared union detected, de-duplicated and sorted by rank
    assert result.effective_classes == (DataClass.PUBLIC, DataClass.SENSITIVE_PERSONAL)
    assert "MASK" in result.obligations
    assert result.forwarded_payload == {"query": "138****8000"}


def test_mcp_legacy_call_without_declared_classes_still_works(tmp_path):
    gateway, _, stub = make_mcp(tmp_path)
    gateway.grant_consent(consent(TOOL, data_classes=(DataClass.SENSITIVE_PERSONAL,)))

    result = invoke_mcp(gateway, stub)

    assert result.allowed is True
    assert result.effective_classes == ()
    assert result.forwarded_payload == {"query": "quarterly notes"}
    assert stub.calls == [(TOOL, {"query": "quarterly notes"})]


def test_invocation_result_defaults_effective_classes_to_empty_tuple():
    assert InvocationResult(allowed=False).effective_classes == ()
    assert InvocationResult(True, [], []).effective_classes == ()
    assert InvocationResult(allowed=True).effective_classes == ()


# --------------------------------------------------------------------- A2A


def test_a2a_declared_internal_allowed_and_reported(tmp_path):
    gateway, _, agent = make_a2a(tmp_path, max_data_class="internal")
    gateway.grant_consent(consent(SKILL, data_classes=(DataClass.INTERNAL,)))
    message = a2a_message()

    result = invoke_a2a(gateway, agent, declared_classes=["internal"])

    assert result.allowed is True
    assert result.reason_codes == []
    assert result.obligations == ["AUDIT", "RETENTION"]
    assert result.effective_classes == (DataClass.INTERNAL,)
    assert result.forwarded_payload == message
    assert agent.calls == [message]


def test_a2a_declared_important_core_denied_reports_effective_classes(tmp_path):
    gateway, _, agent = make_a2a(tmp_path)
    gateway.grant_consent(consent(SKILL, data_classes=(DataClass.IMPORTANT_CORE,)))

    result = invoke_a2a(gateway, agent, declared_classes=["important_core"])

    assert result.allowed is False
    assert result.reason_codes == ["CLASS_EXCEEDS_CAPABILITY"]
    assert result.effective_classes == (DataClass.IMPORTANT_CORE,)
    assert result.forwarded_payload is None
    assert agent.calls == []


def test_a2a_declared_internal_missing_from_consent_is_class_mismatch(tmp_path):
    gateway, _, agent = make_a2a(tmp_path)
    gateway.grant_consent(
        consent(SKILL, data_classes=(DataClass.SENSITIVE_PERSONAL,))
    )

    result = invoke_a2a(gateway, agent, declared_classes=["internal"])

    assert result.allowed is False
    assert result.reason_codes == ["CONSENT_CLASS_MISMATCH"]
    assert result.effective_classes == (DataClass.INTERNAL,)
    assert agent.calls == []


def test_a2a_legacy_call_without_declared_classes_still_works(tmp_path):
    gateway, _, agent = make_a2a(tmp_path)
    gateway.grant_consent(consent(SKILL, data_classes=(DataClass.SENSITIVE_PERSONAL,)))

    result = invoke_a2a(gateway, agent)

    assert result.allowed is True
    assert result.effective_classes == ()
    assert agent.calls == [a2a_message()]


# --------------------------------------------------- declared_classes input normalization


@pytest.mark.parametrize("declared", ["internal", DataClass.INTERNAL])
def test_mcp_declared_classes_accepts_a_single_value(tmp_path, declared):
    gateway, _, stub = make_mcp(tmp_path, max_data_class="internal")
    gateway.grant_consent(consent(TOOL, data_classes=(DataClass.INTERNAL,)))

    result = invoke_mcp(gateway, stub, declared_classes=declared)

    assert result.allowed is True
    assert result.effective_classes == (DataClass.INTERNAL,)
    assert stub.calls == [(TOOL, {"query": "quarterly notes"})]


@pytest.mark.parametrize("declared", ["internal", DataClass.INTERNAL])
def test_a2a_declared_classes_accepts_a_single_value(tmp_path, declared):
    gateway, _, agent = make_a2a(tmp_path, max_data_class="internal")
    gateway.grant_consent(consent(SKILL, data_classes=(DataClass.INTERNAL,)))

    result = invoke_a2a(gateway, agent, declared_classes=declared)

    assert result.allowed is True
    assert result.effective_classes == (DataClass.INTERNAL,)
    assert agent.calls == [a2a_message()]


def test_mcp_explicit_none_declared_classes_is_treated_as_empty(tmp_path):
    gateway, _, stub = make_mcp(tmp_path)
    gateway.grant_consent(consent(TOOL, data_classes=(DataClass.SENSITIVE_PERSONAL,)))

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments={"query": "quarterly notes"},
        purpose="research",
        consent_id="consent-001",
        stub=stub,
        trace_id=TRACE,
        declared_classes=None,
    )

    assert result.allowed is True
    assert result.effective_classes == ()
    assert stub.calls == [(TOOL, {"query": "quarterly notes"})]


def test_a2a_explicit_none_declared_classes_is_treated_as_empty(tmp_path):
    gateway, _, agent = make_a2a(tmp_path)
    gateway.grant_consent(consent(SKILL, data_classes=(DataClass.SENSITIVE_PERSONAL,)))

    result = gateway.invoke_a2a_skill(
        actor=ACTOR,
        skill_id=SKILL,
        message=a2a_message(),
        purpose="research",
        consent_id="consent-001",
        agent=agent,
        trace_id=TRACE,
        declared_classes=None,
    )

    assert result.allowed is True
    assert result.effective_classes == ()
    assert agent.calls == [a2a_message()]


@pytest.mark.parametrize(
    "bad",
    [123, object(), b"internal", {"internal": True}, [123], ["internal", None]],
)
def test_mcp_invalid_declared_classes_raise_type_error_without_audit(tmp_path, bad):
    gateway, _, stub = make_mcp(tmp_path)
    gateway.grant_consent(consent(TOOL, data_classes=(DataClass.SENSITIVE_PERSONAL,)))

    with pytest.raises(TypeError):
        invoke_mcp(gateway, stub, declared_classes=bad)

    assert stub.calls == []
    assert list(gateway.ledger.records()) == []


@pytest.mark.parametrize("bad", [123, object(), [object()], ["internal", 3.5]])
def test_a2a_invalid_declared_classes_raise_type_error_without_audit(tmp_path, bad):
    gateway, _, agent = make_a2a(tmp_path)
    gateway.grant_consent(consent(SKILL, data_classes=(DataClass.SENSITIVE_PERSONAL,)))

    with pytest.raises(TypeError):
        invoke_a2a(gateway, agent, declared_classes=bad)

    assert agent.calls == []
    assert list(gateway.ledger.records()) == []
