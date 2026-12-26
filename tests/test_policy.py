"""Public-interface tests for the compliance policy engine (ticket 03).

Only ``evaluate_request`` plus the public models and reason/obligation
constants are used; no private helpers are imported or mocked.
"""

from datetime import datetime, timezone

import pytest

from acps_refactored import reasons
from acps_refactored.models import (
    ActorState,
    Capability,
    ConsentGrant,
    DataClass,
    PolicyRequest,
)
from acps_refactored.policy import evaluate_request

NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
_UNSET = object()


def capability(**overrides):
    fields = {
        "id": "cap.lookup",
        "title": "Lookup",
        "binding": "acps",
        "input_fields": ("name",),
        "allowed_purposes": ("support",),
        "max_data_class": DataClass.SENSITIVE_PERSONAL,
        "allow_raw_sensitive": False,
        "retention_days": 30,
    }
    fields.update(overrides)
    return Capability(**fields)


def request(**overrides):
    fields = {
        "actor": "actor-1",
        "capability_id": "cap.lookup",
        "purpose": "support",
        "declared_classes": (DataClass.INTERNAL,),
        "payload": {"name": "Zhang San"},
        "consent_id": "consent-1",
        "trace_id": "trace-1",
    }
    fields.update(overrides)
    return PolicyRequest(**fields)


def consent(**overrides):
    fields = {
        "consent_id": "consent-1",
        "subject": "subject-1",
        "grantee": "actor-1",
        "capability_ids": ("cap.lookup",),
        "purposes": ("support",),
        "data_classes": (DataClass.INTERNAL, DataClass.SENSITIVE_PERSONAL),
        "allow_raw": False,
        "expires_at": "2027-01-01T00:00:00Z",
        "revoked": False,
        "issuer": "issuer-1",
    }
    fields.update(overrides)
    return ConsentGrant(**fields)


def decide(*, req=_UNSET, cap=_UNSET, state=_UNSET, grant=_UNSET, now=_UNSET):
    return evaluate_request(
        request() if req is _UNSET else req,
        capability=capability() if cap is _UNSET else cap,
        actor_state=ActorState.ACTIVE if state is _UNSET else state,
        consent=consent() if grant is _UNSET else grant,
        now=NOW if now is _UNSET else now,
    )


# ---------------------------------------------------------------------------
# Allowed path and obligations
# ---------------------------------------------------------------------------


def test_valid_request_is_allowed_with_audit_and_retention():
    decision = decide()

    assert decision.allowed is True
    assert decision.reason_codes == ()
    assert decision.obligations == (
        reasons.OBLIGATION_AUDIT,
        reasons.OBLIGATION_RETENTION,
    )
    assert decision.effective_classes == (DataClass.INTERNAL,)
    assert decision.field_violations == ()


@pytest.mark.parametrize("state", [ActorState.ACTIVE, "active"])
def test_active_actor_state_is_accepted_as_enum_or_string(state):
    assert decide(state=state).allowed is True


def test_declared_sensitive_personal_without_raw_permission_gets_mask():
    decision = decide(
        req=request(declared_classes=(DataClass.SENSITIVE_PERSONAL,)),
        grant=consent(allow_raw=True),
    )

    assert decision.allowed is True
    assert decision.obligations == (
        reasons.OBLIGATION_AUDIT,
        reasons.OBLIGATION_RETENTION,
        reasons.OBLIGATION_MASK,
    )


def test_detected_pii_gets_mask_obligation_even_when_not_declared():
    decision = decide(req=request(declared_classes=(), payload={"name": "13800138000"}))

    assert decision.allowed is True
    assert decision.effective_classes == (DataClass.SENSITIVE_PERSONAL,)
    assert decision.obligations == (
        reasons.OBLIGATION_AUDIT,
        reasons.OBLIGATION_RETENTION,
        reasons.OBLIGATION_MASK,
    )


@pytest.mark.parametrize(
    "capability_allows_raw, consent_allows_raw, expect_mask",
    [
        (False, False, True),
        (False, True, True),
        (True, False, True),
        (True, True, False),
    ],
)
def test_raw_sensitive_requires_both_capability_and_consent_permission(
    capability_allows_raw, consent_allows_raw, expect_mask
):
    decision = decide(
        req=request(declared_classes=(DataClass.SENSITIVE_PERSONAL,)),
        cap=capability(allow_raw_sensitive=capability_allows_raw),
        grant=consent(allow_raw=consent_allows_raw),
    )

    assert decision.allowed is True
    expected = [reasons.OBLIGATION_AUDIT, reasons.OBLIGATION_RETENTION]
    if expect_mask:
        expected.append(reasons.OBLIGATION_MASK)
    assert decision.obligations == tuple(expected)


# ---------------------------------------------------------------------------
# Effective data classes: declared union detected, max rank wins
# ---------------------------------------------------------------------------


def test_effective_classes_union_declared_and_detected_sorted_by_rank():
    decision = decide(
        req=request(
            declared_classes=(DataClass.SENSITIVE_PERSONAL, DataClass.PUBLIC),
            payload={"name": "13800138000"},
        ),
        cap=capability(allow_raw_sensitive=True),
        grant=consent(
            data_classes=(DataClass.PUBLIC, DataClass.SENSITIVE_PERSONAL),
            allow_raw=True,
        ),
    )

    assert decision.allowed is True
    assert decision.effective_classes == (DataClass.PUBLIC, DataClass.SENSITIVE_PERSONAL)


def test_detected_pii_above_capability_max_is_rejected_even_if_undeclared():
    decision = decide(
        req=request(declared_classes=(DataClass.INTERNAL,), payload={"name": "13800138000"}),
        cap=capability(max_data_class=DataClass.INTERNAL),
    )

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CLASS_EXCEEDS_CAPABILITY,)
    assert decision.obligations == ()
    assert decision.effective_classes == (DataClass.INTERNAL, DataClass.SENSITIVE_PERSONAL)


def test_detected_pii_above_consent_classes_is_rejected_even_if_undeclared():
    decision = decide(
        req=request(declared_classes=(), payload={"name": "13800138000"}),
        grant=consent(data_classes=(DataClass.INTERNAL,)),
    )

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_CLASS_MISMATCH,)
    assert decision.effective_classes == (DataClass.SENSITIVE_PERSONAL,)


# ---------------------------------------------------------------------------
# CAPABILITY_UNKNOWN
# ---------------------------------------------------------------------------


def test_capability_none_is_rejected_as_unknown():
    decision = decide(cap=None)

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CAPABILITY_UNKNOWN,)
    assert decision.obligations == ()
    assert decision.effective_classes == (DataClass.INTERNAL,)
    assert decision.field_violations == ()


def test_capability_none_short_circuits_other_checks():
    decision = decide(cap=None, state=ActorState.REVOKED, grant=None)

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CAPABILITY_UNKNOWN,)


# ---------------------------------------------------------------------------
# ACTOR_NOT_ACTIVE
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "state",
    [ActorState.SUSPENDED, ActorState.REVOKED, ActorState.PENDING, "suspended", "unknown", None],
)
def test_non_active_actor_is_rejected(state):
    decision = decide(state=state)

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.ACTOR_NOT_ACTIVE,)
    assert decision.obligations == ()


# ---------------------------------------------------------------------------
# CONSENT_MISSING
# ---------------------------------------------------------------------------


def test_missing_consent_id_is_rejected():
    decision = decide(req=request(consent_id=None), grant=None)

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_MISSING,)
    assert decision.obligations == ()


@pytest.mark.parametrize("consent_id", ["", "   "])
def test_blank_consent_id_is_rejected_as_missing(consent_id):
    decision = decide(req=request(consent_id=consent_id), grant=consent())

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_MISSING,)


def test_referenced_consent_not_present_is_rejected_as_missing():
    decision = decide(req=request(consent_id="consent-1"), grant=None)

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_MISSING,)
    assert decision.obligations == ()


def test_missing_consent_id_short_circuits_consent_body_checks():
    decision = decide(
        req=request(consent_id=None),
        grant=consent(grantee="someone-else", revoked=True),
    )

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_MISSING,)


# ---------------------------------------------------------------------------
# Consent credential reasons
# ---------------------------------------------------------------------------


def test_revoked_consent_is_rejected():
    decision = decide(grant=consent(revoked=True))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_REVOKED,)
    assert decision.obligations == ()


def test_expired_consent_is_rejected():
    decision = decide(grant=consent(expires_at="2025-12-31T23:59:59Z"))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_EXPIRED,)
    assert decision.obligations == ()


@pytest.mark.parametrize(
    "grant",
    [
        consent(grantee="another-actor"),
        consent(capability_ids=("other.capability",)),
    ],
)
def test_consent_scope_mismatch_is_rejected(grant):
    decision = decide(grant=grant)

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_SCOPE_MISMATCH,)


def test_consent_purpose_mismatch_is_rejected():
    decision = decide(grant=consent(purposes=("marketing",)))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_PURPOSE_MISMATCH,)


def test_consent_class_mismatch_is_rejected():
    decision = decide(
        req=request(declared_classes=(DataClass.SENSITIVE_PERSONAL,)),
        grant=consent(data_classes=(DataClass.INTERNAL,)),
    )

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_CLASS_MISMATCH,)


# ---------------------------------------------------------------------------
# PURPOSE_NOT_ALLOWED
# ---------------------------------------------------------------------------


def test_purpose_not_allowed_by_capability_is_rejected():
    decision = decide(cap=capability(allowed_purposes=("analytics",)))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.PURPOSE_NOT_ALLOWED,)
    assert decision.obligations == ()


def test_empty_allowed_purposes_does_not_restrict_purpose():
    assert decide(cap=capability(allowed_purposes=())).allowed is True


# ---------------------------------------------------------------------------
# CLASS_EXCEEDS_CAPABILITY / important_core default deny
# ---------------------------------------------------------------------------


def test_declared_class_above_capability_max_is_rejected():
    decision = decide(cap=capability(max_data_class=DataClass.PUBLIC))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CLASS_EXCEEDS_CAPABILITY,)
    assert decision.obligations == ()


def test_important_core_is_rejected_by_default_even_with_max_class_and_raw_consent():
    decision = decide(
        req=request(declared_classes=(DataClass.IMPORTANT_CORE,)),
        cap=capability(max_data_class=DataClass.IMPORTANT_CORE),
        grant=consent(
            data_classes=(DataClass.INTERNAL, DataClass.IMPORTANT_CORE),
            allow_raw=True,
        ),
    )

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CLASS_EXCEEDS_CAPABILITY,)
    assert decision.obligations == ()
    assert decision.effective_classes == (DataClass.IMPORTANT_CORE,)


def test_whitelisted_capability_can_process_important_core_raw_with_full_consent():
    decision = decide(
        req=request(declared_classes=(DataClass.IMPORTANT_CORE,)),
        cap=capability(max_data_class=DataClass.IMPORTANT_CORE, allow_raw_sensitive=True),
        grant=consent(
            data_classes=(DataClass.INTERNAL, DataClass.IMPORTANT_CORE),
            allow_raw=True,
        ),
    )

    assert decision.allowed is True
    assert decision.obligations == (
        reasons.OBLIGATION_AUDIT,
        reasons.OBLIGATION_RETENTION,
    )


# ---------------------------------------------------------------------------
# FIELD_NOT_REGISTERED
# ---------------------------------------------------------------------------


def test_unregistered_top_level_field_is_rejected_and_reported():
    decision = decide(req=request(payload={"name": "Zhang San", "nickname": "San"}))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.FIELD_NOT_REGISTERED,)
    assert decision.obligations == ()
    assert decision.field_violations == ("nickname",)


def test_multiple_field_violations_are_sorted():
    decision = decide(req=request(payload={"zeta": 1, "name": "Zhang San", "alpha": 2}))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.FIELD_NOT_REGISTERED,)
    assert decision.field_violations == ("alpha", "zeta")


def test_empty_input_fields_rejects_every_top_level_key():
    decision = decide(cap=capability(input_fields=()), req=request(payload={"name": "Zhang San"}))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.FIELD_NOT_REGISTERED,)
    assert decision.field_violations == ("name",)


def test_field_check_is_skipped_when_capability_does_not_declare_input_fields():
    decision = decide(cap=capability(input_fields=None), req=request(payload={"anything": 1}))

    assert decision.allowed is True
    assert decision.field_violations == ()


def test_field_check_only_inspects_top_level_keys_of_dict_payloads():
    nested_ok = decide(req=request(payload={"name": {"nested": "value"}}))
    assert nested_ok.allowed is True
    assert nested_ok.field_violations == ()

    non_dict = decide(req=request(payload=["name", "anything"]))
    assert non_dict.allowed is True
    assert non_dict.field_violations == ()


# ---------------------------------------------------------------------------
# Time handling and expiry boundary
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "now",
    [
        NOW,
        "2026-01-01T12:00:00Z",
        "2026-01-01T20:00:00+08:00",
    ],
)
def test_consent_expires_exactly_at_now(now):
    decision = decide(grant=consent(expires_at="2026-01-01T12:00:00Z"), now=now)

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_EXPIRED,)


def test_consent_expires_one_microsecond_after_now_is_still_valid():
    decision = decide(
        grant=consent(expires_at="2026-01-01T12:00:00.000001Z"),
        now=NOW,
    )

    assert decision.allowed is True


def test_consent_without_expiry_or_empty_expiry_never_expires():
    assert decide(grant=consent(expires_at=None)).allowed is True
    assert decide(grant=consent(expires_at="")).allowed is True


def test_unparseable_expires_at_fails_closed_as_expired():
    decision = decide(grant=consent(expires_at="not-a-timestamp"))

    assert decision.allowed is False
    assert decision.reason_codes == (reasons.CONSENT_EXPIRED,)


def test_naive_timestamps_are_interpreted_as_utc():
    equal = decide(grant=consent(expires_at="2026-01-01T12:00:00"), now=NOW)
    assert equal.reason_codes == (reasons.CONSENT_EXPIRED,)

    later = decide(
        grant=consent(expires_at="2026-01-01T12:00:01Z"),
        now=datetime(2026, 1, 1, 12, 0, 0),
    )
    assert later.allowed is True


def test_missing_now_uses_current_utc_time():
    long_ago = decide(grant=consent(expires_at="2000-01-01T00:00:00Z"), now=None)
    assert long_ago.reason_codes == (reasons.CONSENT_EXPIRED,)

    far_future = decide(grant=consent(expires_at="2999-01-01T00:00:00Z"), now=None)
    assert far_future.allowed is True


# ---------------------------------------------------------------------------
# Deterministic collection of every applicable reason in fixed order
# ---------------------------------------------------------------------------


def test_all_applicable_reasons_are_collected_in_fixed_order():
    decision = decide(
        req=request(
            declared_classes=(DataClass.IMPORTANT_CORE,),
            payload={"name": "13800138000", "secret": "leak"},
        ),
        cap=capability(
            allowed_purposes=("analytics",),
            max_data_class=DataClass.INTERNAL,
            allow_raw_sensitive=False,
        ),
        state=ActorState.SUSPENDED,
        grant=consent(
            grantee="another-actor",
            capability_ids=("other.capability",),
            purposes=("marketing",),
            data_classes=(DataClass.PUBLIC,),
            revoked=True,
            expires_at="2025-12-31T23:59:59Z",
        ),
    )

    assert decision.allowed is False
    assert decision.obligations == ()
    assert decision.effective_classes == (DataClass.SENSITIVE_PERSONAL, DataClass.IMPORTANT_CORE)
    assert decision.field_violations == ("secret",)
    assert decision.reason_codes == (
        reasons.ACTOR_NOT_ACTIVE,
        reasons.CONSENT_REVOKED,
        reasons.CONSENT_EXPIRED,
        reasons.CONSENT_SCOPE_MISMATCH,
        reasons.CONSENT_PURPOSE_MISMATCH,
        reasons.CONSENT_CLASS_MISMATCH,
        reasons.PURPOSE_NOT_ALLOWED,
        reasons.CLASS_EXCEEDS_CAPABILITY,
        reasons.FIELD_NOT_REGISTERED,
    )
