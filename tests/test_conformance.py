"""Tests for ticket 09: conformance case export (``acps-r-conformance/v0.1``)."""

import json
from datetime import datetime, timezone

from acps_refactored.adapters.mcp import McpToolStub
from acps_refactored.audit import AuditLedger
from acps_refactored.conformance import (
    case_from_observation,
    export_conformance_cases,
    observed_from_result,
)
from acps_refactored.gateway import ACPsGateway
from acps_refactored.models import (
    ActorState,
    Capability,
    ConsentGrant,
    DataClass,
    InvocationResult,
    PolicyRequest,
)

NOW = datetime(2026, 6, 1, 9, 0, 0, tzinfo=timezone.utc)
NOW_ISO = "2026-06-01T09:00:00Z"
ACTOR = "aic-actor-0001"
TOOL = "search_notes"
TRACE = "trace-fixed-001"
CONSENT_ID = "consent-001"
PAYLOAD = {"query": "quarterly notes"}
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

CAPABILITY = Capability(
    id=TOOL,
    title="Search Notes",
    description="Search internal notes.",
    binding="mcp",
    input_fields=("query",),
    allowed_purposes=("research",),
    max_data_class=DataClass.INTERNAL,
    allow_raw_sensitive=False,
    retention_days=30,
)
CONSENT = ConsentGrant(
    consent_id=CONSENT_ID,
    subject="data-subject-001",
    grantee=ACTOR,
    capability_ids=(TOOL,),
    purposes=("research",),
    data_classes=(DataClass.INTERNAL,),
    allow_raw=False,
    expires_at="2027-01-01T00:00:00Z",
    revoked=False,
    issuer="dpo-demo",
)
REQUEST = PolicyRequest(
    actor=ACTOR,
    capability_id=TOOL,
    purpose="research",
    declared_classes=(DataClass.INTERNAL,),
    payload=PAYLOAD,
    consent_id=CONSENT_ID,
    trace_id=TRACE,
)
OBSERVED_ALLOW = {
    "allowed": True,
    "reason_codes": [],
    "obligations": ["AUDIT", "RETENTION"],
    "effective_classes": ["internal"],
}
OBSERVED_DENY = {
    "allowed": False,
    "reason_codes": ["CONSENT_CLASS_MISMATCH"],
    "obligations": [],
    "effective_classes": ["internal"],
}


def sample_case(case_id, observed=OBSERVED_ALLOW):
    return case_from_observation(
        case_id,
        capability=CAPABILITY,
        actor_state=ActorState.ACTIVE,
        consent=CONSENT,
        request=REQUEST,
        now=NOW,
        observed=observed,
    )


# ------------------------------------------------------- observed_from_result


def test_observed_from_result_serializes_effective_classes_and_json_dumps():
    result = InvocationResult(
        allowed=True,
        reason_codes=[],
        obligations=["AUDIT", "RETENTION", "MASK"],
        effective_classes=(DataClass.INTERNAL, DataClass.SENSITIVE_PERSONAL),
    )

    observed = observed_from_result(result)

    assert observed == {
        "allowed": True,
        "reason_codes": [],
        "obligations": ["AUDIT", "RETENTION", "MASK"],
        "effective_classes": ["internal", "sensitive_personal"],
    }
    assert json.loads(json.dumps(observed)) == observed


def test_observed_from_result_keeps_denied_decision_and_empty_defaults():
    denied = InvocationResult(
        allowed=False,
        reason_codes=["CONSENT_CLASS_MISMATCH"],
        obligations=[],
        effective_classes=(DataClass.INTERNAL,),
    )
    assert observed_from_result(denied) == OBSERVED_DENY

    empty = InvocationResult(allowed=False, reason_codes=["CAPABILITY_UNKNOWN"])
    assert observed_from_result(empty) == {
        "allowed": False,
        "reason_codes": ["CAPABILITY_UNKNOWN"],
        "obligations": [],
        "effective_classes": [],
    }


# ------------------------------------------------------- case_from_observation


def test_case_from_observation_dataclasses_match_oracle_schema_and_json_dumps():
    case = sample_case("case-001")

    assert list(case) == [
        "case_id",
        "capability",
        "actor_state",
        "consent",
        "request",
        "now",
        "observed",
    ]
    assert case["case_id"] == "case-001"
    assert case["actor_state"] == "active"
    assert case["now"] == NOW_ISO
    assert case["observed"] == OBSERVED_ALLOW

    # dataclass inputs are exported via asdict with Enums/tuples serialized
    assert case["capability"] == {
        "id": TOOL,
        "title": "Search Notes",
        "description": "Search internal notes.",
        "binding": "mcp",
        "input_fields": ["query"],
        "allowed_purposes": ["research"],
        "max_data_class": "internal",
        "allow_raw_sensitive": False,
        "retention_days": 30,
    }
    assert case["consent"] == {
        "consent_id": CONSENT_ID,
        "subject": "data-subject-001",
        "grantee": ACTOR,
        "capability_ids": [TOOL],
        "purposes": ["research"],
        "data_classes": ["internal"],
        "allow_raw": False,
        "expires_at": "2027-01-01T00:00:00Z",
        "revoked": False,
        "issuer": "dpo-demo",
    }
    assert case["request"]["actor"] == ACTOR
    assert case["request"]["purpose"] == "research"
    assert case["request"]["declared_classes"] == ["internal"]
    assert case["request"]["payload"] == PAYLOAD
    assert case["request"]["consent_id"] == CONSENT_ID
    assert case["request"]["capability_id"] == TOOL

    # the oracle schema keys are all present
    assert {
        "id",
        "allowed_purposes",
        "max_data_class",
        "allow_raw_sensitive",
        "input_fields",
    } <= set(case["capability"])
    assert {
        "consent_id",
        "grantee",
        "capability_ids",
        "purposes",
        "data_classes",
        "allow_raw",
        "expires_at",
        "revoked",
    } <= set(case["consent"])
    assert {"actor", "purpose", "declared_classes", "payload", "consent_id"} <= set(
        case["request"]
    )
    assert set(case["observed"]) == {
        "allowed",
        "reason_codes",
        "obligations",
        "effective_classes",
    }

    assert json.loads(json.dumps(case)) == case


def test_case_from_observation_accepts_dict_inputs_and_preserves_fields():
    capability = {
        "id": TOOL,
        "allowed_purposes": ("research",),
        "max_data_class": DataClass.INTERNAL,
        "allow_raw_sensitive": False,
        "input_fields": ("query",),
        "custom_note": "kept",
    }
    consent = {
        "consent_id": CONSENT_ID,
        "grantee": ACTOR,
        "capability_ids": (TOOL,),
        "purposes": ("research",),
        "data_classes": (DataClass.INTERNAL,),
        "allow_raw": False,
        "expires_at": None,
        "revoked": False,
    }
    request = {
        "actor": ACTOR,
        "purpose": "research",
        "declared_classes": (DataClass.INTERNAL,),
        "payload": PAYLOAD,
        "consent_id": CONSENT_ID,
        "custom_note": "kept",
    }

    case = case_from_observation(
        "case-dict",
        capability=capability,
        actor_state="active",
        consent=consent,
        request=request,
        now="2026-12-26T12:00:00Z",
        observed=OBSERVED_DENY,
    )

    assert case["case_id"] == "case-dict"
    assert case["capability"]["max_data_class"] == "internal"
    assert case["capability"]["allowed_purposes"] == ["research"]
    assert case["capability"]["input_fields"] == ["query"]
    assert case["capability"]["custom_note"] == "kept"
    assert case["consent"]["data_classes"] == ["internal"]
    assert case["consent"]["capability_ids"] == [TOOL]
    assert case["request"]["declared_classes"] == ["internal"]
    assert case["request"]["custom_note"] == "kept"
    assert case["request"]["payload"] == PAYLOAD
    assert case["now"] == "2026-12-26T12:00:00Z"
    assert case["observed"] == OBSERVED_DENY
    assert json.loads(json.dumps(case)) == case


def test_case_from_observation_keeps_null_capability_and_consent():
    case = case_from_observation(
        "case-unknown",
        capability=None,
        actor_state="suspended",
        consent=None,
        request={
            "actor": ACTOR,
            "purpose": "research",
            "declared_classes": ["internal"],
            "payload": {},
            "consent_id": None,
        },
        now=NOW,
        observed={
            "allowed": False,
            "reason_codes": ["CAPABILITY_UNKNOWN"],
            "obligations": [],
            "effective_classes": ["internal"],
        },
    )

    assert case["capability"] is None
    assert case["consent"] is None
    assert case["actor_state"] == "suspended"
    assert case["request"]["consent_id"] is None
    assert case["observed"]["reason_codes"] == ["CAPABILITY_UNKNOWN"]
    assert json.loads(json.dumps(case)) == case


def test_case_from_observation_accepts_now_as_iso_string():
    case = sample_case("case-str-now")
    string_now_case = case_from_observation(
        "case-str-now",
        capability=CAPABILITY,
        actor_state=ActorState.ACTIVE,
        consent=CONSENT,
        request=REQUEST,
        now=NOW_ISO,
        observed=OBSERVED_ALLOW,
    )
    assert string_now_case == case
    assert string_now_case["now"] == NOW_ISO


# --------------------------------------------------------------- gateway flow


def test_gateway_result_flows_into_serializable_conformance_case(tmp_path):
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    gateway = ACPsGateway(ledger, clock=lambda: NOW)
    gateway.register_actor(ACTOR, ActorState.ACTIVE)
    records = gateway.register_mcp_server(
        ACTOR,
        TOOLS,
        allowed_purposes=("research",),
        max_data_class="internal",
    )
    gateway.grant_consent(CONSENT)
    stub = McpToolStub(TOOLS)

    result = gateway.invoke_mcp_tool(
        actor=ACTOR,
        tool_name=TOOL,
        arguments=PAYLOAD,
        purpose="research",
        consent_id=CONSENT_ID,
        stub=stub,
        trace_id=TRACE,
        declared_classes=["internal"],
    )

    assert result.allowed is True
    case = case_from_observation(
        "case-gateway-allow",
        capability=records[0].capability,
        actor_state=gateway.registry.get_actor_state(ACTOR),
        consent=CONSENT,
        request=REQUEST,
        now=NOW,
        observed=observed_from_result(result),
    )
    assert case["observed"] == OBSERVED_ALLOW
    assert case["observed"]["effective_classes"] == ["internal"]
    assert json.loads(json.dumps(case)) == case


# --------------------------------------------------------------- export


def test_export_conformance_cases_round_trip(tmp_path):
    cases = [sample_case("case-001"), sample_case("case-002", OBSERVED_DENY)]
    path = tmp_path / "nested" / "deeper" / "conformance-cases.json"

    assert export_conformance_cases(iter(cases), path) is None

    assert path.is_file()
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded == {"schema": "acps-r-conformance/v0.1", "cases": cases}
    assert loaded["schema"] == "acps-r-conformance/v0.1"
    assert [case["case_id"] for case in loaded["cases"]] == ["case-001", "case-002"]
    # writing is idempotent / overwrites with the same content
    export_conformance_cases(cases, str(path))
    assert json.loads(path.read_text(encoding="utf-8")) == loaded
