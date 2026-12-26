"""Public reason-code contract tests (ticket 10 / A1, B7)."""

from acps_refactored import reasons
from acps_refactored.models import (
    ActorState,
    Capability,
    ConsentGrant,
    DataClass,
    PolicyRequest,
)
from acps_refactored.policy import evaluate_request


def test_all_reason_codes_match_policy_emission_order():
    assert reasons.ALL_REASON_CODES == (
        reasons.CAPABILITY_UNKNOWN,
        reasons.ACTOR_NOT_ACTIVE,
        reasons.CONSENT_MISSING,
        reasons.CONSENT_REVOKED,
        reasons.CONSENT_EXPIRED,
        reasons.CONSENT_SCOPE_MISMATCH,
        reasons.CONSENT_PURPOSE_MISMATCH,
        reasons.CONSENT_CLASS_MISMATCH,
        reasons.PURPOSE_NOT_ALLOWED,
        reasons.CLASS_EXCEEDS_CAPABILITY,
        reasons.FIELD_NOT_REGISTERED,
    )
    assert reasons.ALL_REASON_CODES.index(
        reasons.CONSENT_REVOKED
    ) < reasons.ALL_REASON_CODES.index(reasons.CONSENT_EXPIRED)
    assert len(set(reasons.ALL_REASON_CODES)) == len(reasons.ALL_REASON_CODES)


def test_policy_emits_revoked_before_expired_like_all_reason_codes():
    capability = Capability(
        id="cap.lookup",
        title="Lookup",
        allowed_purposes=("research",),
        max_data_class=DataClass.SENSITIVE_PERSONAL,
    )
    consent = ConsentGrant(
        consent_id="consent-1",
        subject="subject-1",
        grantee="actor-1",
        capability_ids=("cap.lookup",),
        purposes=("research",),
        data_classes=(DataClass.SENSITIVE_PERSONAL,),
        revoked=True,
        expires_at="2020-01-01T00:00:00Z",
    )
    request = PolicyRequest(
        actor="actor-1",
        capability_id="cap.lookup",
        purpose="research",
        declared_classes=(),
        payload={},
        consent_id="consent-1",
        trace_id="trace-reasons",
    )

    decision = evaluate_request(
        request, capability, ActorState.ACTIVE, consent, "2026-01-01T00:00:00Z"
    )

    assert decision.reason_codes == (
        reasons.CONSENT_REVOKED,
        reasons.CONSENT_EXPIRED,
    )
    positions = [reasons.ALL_REASON_CODES.index(code) for code in decision.reason_codes]
    assert positions == sorted(positions)


def test_vault_reason_codes_are_registered_separately_from_policy_codes():
    assert reasons.VAULT_REASON_CODES == (
        reasons.VAULT_PURPOSE_NOT_ALLOWED,
        reasons.VAULT_UNKNOWN_TOKEN,
        reasons.VAULT_DECRYPT_FAILED,
    )
    assert len(set(reasons.VAULT_REASON_CODES)) == 3
    assert not set(reasons.VAULT_REASON_CODES) & set(reasons.ALL_REASON_CODES)
