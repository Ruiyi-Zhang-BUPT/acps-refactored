"""ACPs-R v0.1 compliance policy engine: pure, deterministic, default-deny.

Public interface
----------------
``evaluate_request(request, capability, actor_state, consent, now=None)``
returns a :class:`~acps_refactored.models.PolicyDecision`.

Semantics
---------
* The function is pure: for the same inputs it returns the same decision.
  ``now=None`` reads the current UTC clock once; otherwise ``now`` accepts a
  ``datetime`` or an ISO-8601 string (``Z`` suffix supported). Naive
  timestamps are interpreted as UTC.
* ``allowed`` is True exactly when no reason applies. Every applicable reason
  is collected in the fixed order below (codes are unique). Denied decisions
  never carry obligations.
* ``effective_classes`` is the union of the request's declared classes and
  the classes reported by :func:`acps_refactored.masking.detect_pii`,
  de-duplicated and sorted by ``DataClass.rank`` (ascending).
* ``field_violations`` lists the offending top-level payload keys, sorted.
  The field check only applies to ``dict`` payloads and only when
  ``capability.input_fields`` is not ``None``; an empty tuple allows no keys.
* Consent rules apply only when a consent credential is present: a missing or
  blank ``request.consent_id`` short-circuits the remaining consent checks as
  ``CONSENT_MISSING`` (likewise when ``consent`` is None). Otherwise all
  applicable consent reasons (revoked, expired, scope, purpose, class) are
  collected.
* ``capability is None`` short-circuits to ``CAPABILITY_UNKNOWN`` before any
  other check, while still reporting ``effective_classes``.
* Expiry is inclusive: ``expires_at <= now`` is expired. An unparseable
  ``expires_at`` is treated as expired (fail-closed); ``None`` or a blank
  string means "never expires".
* Obligations on an allowed decision, in order: ``AUDIT``, ``RETENTION``, plus
  ``MASK`` when the effective classes include ``SENSITIVE_PERSONAL`` or
  ``IMPORTANT_CORE`` and raw handling is not permitted by *both* the
  capability (``allow_raw_sensitive``) and the consent (``allow_raw``).

Order of checks (and of ``reason_codes``)
-----------------------------------------
1. ``CAPABILITY_UNKNOWN``
2. ``ACTOR_NOT_ACTIVE``
3. ``CONSENT_MISSING`` / ``CONSENT_REVOKED`` / ``CONSENT_EXPIRED`` /
   ``CONSENT_SCOPE_MISMATCH`` / ``CONSENT_PURPOSE_MISMATCH`` /
   ``CONSENT_CLASS_MISMATCH``
4. ``PURPOSE_NOT_ALLOWED``
5. ``CLASS_EXCEEDS_CAPABILITY`` (rank above ``max_data_class``, or
   ``IMPORTANT_CORE`` without ``allow_raw_sensitive``)
6. ``FIELD_NOT_REGISTERED``
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone

from . import reasons
from .masking import detect_pii
from .models import (
    ActorState,
    Capability,
    ConsentGrant,
    DataClass,
    PolicyDecision,
    PolicyRequest,
)

__all__ = ["evaluate_request"]

_SENSITIVE_CLASSES = frozenset(
    {DataClass.SENSITIVE_PERSONAL, DataClass.IMPORTANT_CORE}
)


def _add_reason(found: list[str], code: str) -> None:
    """Append ``code`` once, preserving first-seen (fixed) order."""
    if code not in found:
        found.append(code)


def _as_classes(values: Iterable[DataClass | str] | DataClass | str | None) -> set[DataClass]:
    if values is None:
        return set()
    if isinstance(values, (str, DataClass)):
        return {DataClass.from_value(values)}
    return {DataClass.from_value(value) for value in values}


def _effective_classes(request: PolicyRequest) -> tuple[DataClass, ...]:
    classes = _as_classes(request.declared_classes)
    for detected_class in detect_pii(request.payload):
        classes.add(DataClass.from_value(detected_class))
    return tuple(sorted(classes, key=lambda item: (item.rank, item.value)))


def _is_active(actor_state: ActorState | str | None) -> bool:
    if isinstance(actor_state, ActorState):
        return actor_state is ActorState.ACTIVE
    if isinstance(actor_state, str):
        try:
            return ActorState(actor_state.strip().lower()) is ActorState.ACTIVE
        except ValueError:
            return False
    return False


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse_timestamp(value: datetime | str) -> datetime:
    """Parse a datetime or ISO-8601 string into an aware UTC datetime."""
    if isinstance(value, datetime):
        return _to_utc(value)
    if not isinstance(value, str):
        raise TypeError("timestamp must be a datetime or an ISO-8601 string")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    return _to_utc(datetime.fromisoformat(text))


def _resolve_now(now: datetime | str | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return _to_utc(now)
    if isinstance(now, str):
        try:
            return _parse_timestamp(now)
        except ValueError as exc:
            raise ValueError(f"invalid now timestamp: {now!r}") from exc
    raise TypeError("now must be a datetime, an ISO-8601 string, or None")


def _is_expired(expires_at: datetime | str | None, now: datetime) -> bool:
    """Return True when the credential is expired; fail closed on bad values."""
    if expires_at is None:
        return False
    if isinstance(expires_at, str):
        if not expires_at.strip():
            return False
        try:
            expires = _parse_timestamp(expires_at)
        except ValueError:
            return True
        return expires <= now
    if isinstance(expires_at, datetime):
        return _to_utc(expires_at) <= now
    return True


def _field_violations(request: PolicyRequest, capability: Capability) -> tuple[str, ...]:
    allowed_fields = capability.input_fields
    payload = request.payload
    if allowed_fields is None or not isinstance(payload, dict):
        return ()
    offending = {str(key) for key in payload if key not in allowed_fields}
    return tuple(sorted(offending))


def evaluate_request(
    request: PolicyRequest,
    capability: Capability | None,
    actor_state: ActorState | str | None,
    consent: ConsentGrant | None,
    now: datetime | str | None = None,
) -> PolicyDecision:
    """Evaluate one request against capability, actor state and consent.

    Parameters may be passed positionally or by keyword; only ``now`` has a
    default. See the module docstring for the fixed rule order and semantics.
    """
    effective = _effective_classes(request)

    if capability is None:
        return PolicyDecision(
            allowed=False,
            reason_codes=(reasons.CAPABILITY_UNKNOWN,),
            obligations=(),
            effective_classes=effective,
            field_violations=(),
        )

    current = _resolve_now(now)
    found: list[str] = []

    if not _is_active(actor_state):
        _add_reason(found, reasons.ACTOR_NOT_ACTIVE)

    consent_id = request.consent_id
    consent_id_missing = consent_id is None or (
        isinstance(consent_id, str) and not consent_id.strip()
    )
    if consent_id_missing or consent is None:
        _add_reason(found, reasons.CONSENT_MISSING)
    else:
        if consent.revoked:
            _add_reason(found, reasons.CONSENT_REVOKED)
        if _is_expired(consent.expires_at, current):
            _add_reason(found, reasons.CONSENT_EXPIRED)
        granted_capabilities = tuple(consent.capability_ids or ())
        if consent.grantee != request.actor or capability.id not in granted_capabilities:
            _add_reason(found, reasons.CONSENT_SCOPE_MISMATCH)
        granted_purposes = tuple(consent.purposes or ())
        if request.purpose not in granted_purposes:
            _add_reason(found, reasons.CONSENT_PURPOSE_MISMATCH)
        if not set(effective).issubset(_as_classes(consent.data_classes)):
            _add_reason(found, reasons.CONSENT_CLASS_MISMATCH)

    allowed_purposes = tuple(capability.allowed_purposes or ())
    if allowed_purposes and request.purpose not in allowed_purposes:
        _add_reason(found, reasons.PURPOSE_NOT_ALLOWED)

    max_class = DataClass.from_value(capability.max_data_class)
    highest_rank = max((item.rank for item in effective), default=-1)
    if highest_rank > max_class.rank:
        _add_reason(found, reasons.CLASS_EXCEEDS_CAPABILITY)
    if DataClass.IMPORTANT_CORE in effective and not capability.allow_raw_sensitive:
        _add_reason(found, reasons.CLASS_EXCEEDS_CAPABILITY)

    field_violations = _field_violations(request, capability)
    if field_violations:
        _add_reason(found, reasons.FIELD_NOT_REGISTERED)

    if found:
        return PolicyDecision(
            allowed=False,
            reason_codes=tuple(found),
            obligations=(),
            effective_classes=effective,
            field_violations=field_violations,
        )

    obligations = [reasons.OBLIGATION_AUDIT, reasons.OBLIGATION_RETENTION]
    contains_sensitive = any(item in _SENSITIVE_CLASSES for item in effective)
    raw_permitted = bool(
        capability.allow_raw_sensitive and consent is not None and consent.allow_raw
    )
    if contains_sensitive and not raw_permitted:
        obligations.append(reasons.OBLIGATION_MASK)

    return PolicyDecision(
        allowed=True,
        reason_codes=(),
        obligations=tuple(obligations),
        effective_classes=effective,
        field_violations=(),
    )
