"""Public-interface tests for the controlled vault and reversible masking (ticket 07)."""

from __future__ import annotations

import base64
import json
import os
import re
import stat
from pathlib import Path

import pytest

from acps_refactored import reasons
from acps_refactored.audit import AuditLedger
from acps_refactored.crypto import sm3_hex
from acps_refactored.errors import VaultAccessDenied, VaultError
from acps_refactored.vault import CryptoBox, DemoSealedBox, Vault

RAW = "客户张三的手机号 13800138000，证件号 110101199003071234"
RAW_PARTS = ("张三", "13800138000", "110101199003071234")


def _key_path(state_path: Path) -> Path:
    return Path(str(state_path) + ".key")


# --------------------------------------------------------------------------- CryptoBox


def test_crypto_box_is_abstract_and_demo_box_is_marked_demo_only():
    with pytest.raises(TypeError):
        CryptoBox()  # type: ignore[abstract]
    assert isinstance(DemoSealedBox(b"secret"), CryptoBox)
    assert "演示级" in DemoSealedBox.__doc__
    assert "不用于生产" in DemoSealedBox.__doc__


@pytest.mark.parametrize(
    "payload",
    [b"", b"abc", "中文敏感值".encode("utf-8"), bytes(range(256)) * 5],
)
def test_demo_sealed_box_roundtrip_is_randomized_and_authenticated(payload):
    box = DemoSealedBox("test-secret")
    first = box.encrypt(payload)
    second = box.encrypt(payload)

    assert isinstance(first, bytes) and isinstance(second, bytes)
    assert first != second  # fresh nonce per encryption
    if len(payload) >= 8:
        assert payload not in first
    assert box.decrypt(first) == payload
    assert box.decrypt(second) == payload

    tampered = first[:-1] + bytes([first[-1] ^ 0x01])
    with pytest.raises(VaultError):
        box.decrypt(tampered)
    with pytest.raises(VaultError):
        DemoSealedBox("other-secret").decrypt(first)
    with pytest.raises(VaultError):
        box.decrypt(first[:8])


def test_demo_sealed_box_accepts_bytes_or_str_secret_and_rejects_empty_secret():
    assert DemoSealedBox(b"same-secret").decrypt(DemoSealedBox("same-secret").encrypt(b"x")) == b"x"
    with pytest.raises(ValueError):
        DemoSealedBox("")
    with pytest.raises(ValueError):
        DemoSealedBox(b"")


# --------------------------------------------------------------------------- protect


def test_protect_returns_random_opaque_token_and_persists_no_plaintext(tmp_path):
    state = tmp_path / "vault.json"
    vault = Vault(state, allowed_purposes=["reid"])

    token = vault.protect(RAW)
    second = vault.protect(RAW)
    third = vault.protect("short", purpose="ops", actor="import-job")

    assert isinstance(token, str)
    assert re.fullmatch(r"vt_[0-9a-f]{32}", token)
    assert RAW not in token
    assert second != token
    assert third not in (token, second)

    raw_state = state.read_bytes()
    for part in RAW_PARTS:
        assert part.encode("utf-8") not in raw_state
    data = json.loads(raw_state)
    assert data["version"] == 1
    record = data["records"][token]
    assert record["purpose"] == "reid"
    assert record["actor"] == "app"
    assert "ciphertext" in record
    assert RAW not in json.dumps(record, ensure_ascii=False)
    if os.name == "posix":
        assert stat.S_IMODE(state.stat().st_mode) == 0o600


def test_reveal_roundtrips_for_any_authorized_purpose(tmp_path):
    vault = Vault(tmp_path / "vault.json", allowed_purposes=["reid", "audit"])
    token = vault.protect(RAW, purpose="reid")

    assert vault.reveal(token, purpose="reid", actor="agent-1") == RAW
    assert vault.reveal(token, purpose="audit", actor="auditor") == RAW
    with pytest.raises(VaultAccessDenied):
        vault.reveal(token, purpose="marketing", actor="agent-1")


def test_repeated_protection_of_same_value_yields_independent_tokens(tmp_path):
    state = tmp_path / "vault.json"
    vault = Vault(state, allowed_purposes=["reid"])

    first = vault.protect(RAW)
    second = vault.protect(RAW)

    assert first != second and RAW not in first and RAW not in second
    assert vault.reveal(first, purpose="reid", actor="agent") == RAW
    assert vault.reveal(second, purpose="reid", actor="agent") == RAW
    records = json.loads(state.read_bytes())["records"]
    assert records[first]["ciphertext"] != records[second]["ciphertext"]
    reopened = Vault(state, allowed_purposes=["reid"])
    assert reopened.reveal(first, purpose="reid", actor="agent") == RAW
    assert reopened.reveal(second, purpose="reid", actor="agent") == RAW


def test_utf8_and_empty_values_roundtrip(tmp_path):
    vault = Vault(tmp_path / "vault.json", allowed_purposes=["reid"])
    for value in ("", "中文🔐敏感值\n第二行", "13800138000"):
        token = vault.protect(value)
        assert vault.reveal(token, purpose="reid", actor="agent") == value


# --------------------------------------------------------------------------- authorization


def test_empty_allowed_purposes_denies_by_default_and_audits_the_denial(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(audit_path)
    vault = Vault(tmp_path / "vault.json", ledger=ledger)

    assert vault.allowed_purposes == frozenset()
    token = vault.protect(RAW)
    with pytest.raises(VaultAccessDenied) as excinfo:
        vault.reveal(token, purpose="reid", actor="intruder")
    assert RAW not in str(excinfo.value)

    assert ledger.verify() == (True, 2, None)
    events = list(ledger.records())
    assert events[0]["event_type"] == "vault.protect"
    assert events[0]["decision"] == "allow"
    assert events[1]["event_type"] == "vault.reveal"
    assert events[1]["decision"] == "deny"
    assert events[1]["actor"] == "intruder"
    assert events[1]["purpose"] == "reid"
    assert events[1]["token_digest"] == sm3_hex(token)
    audit_text = audit_path.read_text(encoding="utf-8")
    for part in RAW_PARTS:
        assert part not in audit_text


def test_unauthorized_purpose_is_denied_before_token_lookup_and_audited(tmp_path):
    state = tmp_path / "vault.json"
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    vault = Vault(state, ledger=ledger, allowed_purposes=["reid"])
    token = vault.protect(RAW)
    state_before = state.read_bytes()

    with pytest.raises(VaultAccessDenied):
        vault.reveal(token, purpose="marketing", actor="agent-1")
    # Authorization is checked before token lookup: even an unknown token is denied for a bad purpose.
    with pytest.raises(VaultAccessDenied):
        vault.reveal("vt_" + "0" * 32, purpose="marketing", actor="agent-1")

    assert state.read_bytes() == state_before
    events = list(ledger.records())
    assert [e["event_type"] for e in events] == ["vault.protect", "vault.reveal", "vault.reveal"]
    assert [e["decision"] for e in events] == ["allow", "deny", "deny"]
    for event in events[1:]:
        assert event["purpose"] == "marketing"
        assert event["actor"] == "agent-1"
    assert ledger.verify() == (True, 3, None)


def test_unknown_token_raises_vault_error_and_writes_deny_audit(tmp_path):
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    vault = Vault(tmp_path / "vault.json", ledger=ledger, allowed_purposes=["reid"])
    token = vault.protect(RAW)
    unknown = "vt_" + "f" * 32

    with pytest.raises(VaultError) as excinfo:
        vault.reveal(unknown, purpose="reid", actor="agent-1")
    assert not isinstance(excinfo.value, VaultAccessDenied)
    assert RAW not in str(excinfo.value)

    events = list(ledger.records())
    assert len(events) == 2
    deny = events[-1]
    assert deny["event_type"] == "vault.reveal"
    assert deny["decision"] == "deny"
    assert deny["token_digest"] == sm3_hex(unknown)
    assert deny["token_digest"] != sm3_hex(token)
    assert ledger.verify() == (True, 2, None)

    assert vault.reveal(token, purpose="reid", actor="agent-1") == RAW
    assert ledger.verify() == (True, 3, None)


def test_allowed_purposes_is_a_read_only_snapshot(tmp_path):
    purposes = ["reid"]
    vault = Vault(tmp_path / "vault.json", allowed_purposes=purposes)
    purposes.append("marketing")

    assert vault.allowed_purposes == frozenset({"reid"})
    assert "marketing" not in vault.allowed_purposes
    with pytest.raises(AttributeError):
        vault.allowed_purposes = {"marketing"}  # type: ignore[misc]
    token = vault.protect(RAW)
    with pytest.raises(VaultAccessDenied):
        vault.reveal(token, purpose="marketing", actor="agent")


def test_single_string_allowed_purposes_is_one_purpose_not_characters(tmp_path):
    vault = Vault(tmp_path / "vault.json", allowed_purposes="reid")
    assert vault.allowed_purposes == frozenset({"reid"})
    token = vault.protect(RAW)
    assert vault.reveal(token, purpose="reid", actor="agent") == RAW


# --------------------------------------------------------------------------- audit


def test_reveal_success_writes_complete_audit_event_without_the_raw_value(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(audit_path)
    vault = Vault(tmp_path / "vault.json", ledger=ledger, allowed_purposes=["reid"])
    token = vault.protect(RAW, purpose="reid", actor="ingest-job")

    vault.reveal(token, purpose="reid", actor="reid-service")

    records = list(ledger.records())
    assert [(r["event_type"], r["decision"]) for r in records] == [
        ("vault.protect", "allow"),
        ("vault.reveal", "allow"),
    ]
    protect_event, reveal_event = records
    assert protect_event["actor"] == "ingest-job"
    assert protect_event["purpose"] == "reid"
    assert protect_event["token_digest"] == sm3_hex(token)
    assert reveal_event["actor"] == "reid-service"
    assert reveal_event["purpose"] == "reid"
    assert reveal_event["token_digest"] == sm3_hex(token)
    assert len(reveal_event["token_digest"]) == 64

    audit_text = audit_path.read_text(encoding="utf-8")
    for part in RAW_PARTS:
        assert part not in audit_text
    assert token not in audit_text  # only the token digest is audited
    assert ledger.verify() == (True, 2, None)


# --------------------------------------------------------------------------- persistence


def test_reopen_with_default_box_reveals_saved_values_and_continues_audit_chain(tmp_path):
    state = tmp_path / "nested" / "vault.json"
    audit_path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(audit_path)
    first = Vault(state, ledger=ledger, allowed_purposes=["reid"])
    token = first.protect(RAW)

    second = Vault(state, ledger=AuditLedger(audit_path), allowed_purposes=["reid"])
    assert second.reveal(token, purpose="reid", actor="agent-2") == RAW

    key_path = _key_path(state)
    assert key_path.is_file()
    assert RAW.encode("utf-8") not in key_path.read_bytes()
    assert RAW.encode("utf-8") not in state.read_bytes()
    if os.name == "posix":
        assert stat.S_IMODE(state.stat().st_mode) == 0o600
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert ledger.verify() == (True, 2, None)
    records = list(ledger.records())
    assert records[-1]["event_type"] == "vault.reveal"
    assert records[-1]["decision"] == "allow"
    assert records[-1]["actor"] == "agent-2"


def test_reopen_without_allowed_purposes_does_not_reuse_persisted_authority(tmp_path):
    state = tmp_path / "vault.json"
    token = Vault(state, allowed_purposes=["reid"]).protect(RAW)

    reopened = Vault(state)

    assert reopened.allowed_purposes == frozenset()
    with pytest.raises(VaultAccessDenied):
        reopened.reveal(token, purpose="reid", actor="agent")


def test_corrupt_state_file_raises_vault_error(tmp_path):
    state = tmp_path / "vault.json"
    state.write_text("{not json", encoding="utf-8")
    with pytest.raises(VaultError):
        Vault(state)


# --------------------------------------------------------------------------- replaceable box


class _RecordingXorBox(CryptoBox):
    """Test double: deliberately insecure; proves the box is replaceable."""

    def __init__(self, key: int) -> None:
        self.key = key
        self.encrypt_calls = 0
        self.decrypt_calls = 0

    def encrypt(self, data: bytes) -> bytes:
        self.encrypt_calls += 1
        return bytes(byte ^ self.key for byte in data)

    def decrypt(self, blob: bytes) -> bytes:
        self.decrypt_calls += 1
        return bytes(byte ^ self.key for byte in blob)


def test_custom_crypto_box_is_used_for_protect_and_reveal(tmp_path):
    state = tmp_path / "vault.json"
    box = _RecordingXorBox(0xA5)
    vault = Vault(state, box=box, allowed_purposes=["reid"])

    token = vault.protect(RAW)
    assert box.encrypt_calls == 1 and box.decrypt_calls == 0
    assert RAW.encode("utf-8") not in state.read_bytes()
    assert vault.reveal(token, purpose="reid", actor="agent") == RAW
    assert box.decrypt_calls == 1
    assert not _key_path(state).exists()  # an injected box brings its own key material

    reopened = Vault(state, box=_RecordingXorBox(0xA5), allowed_purposes=["reid"])
    assert reopened.reveal(token, purpose="reid", actor="agent") == RAW
    # A vault sealed by an injected box has no default sidecar key to fall back to.
    with pytest.raises(VaultError):
        Vault(state, allowed_purposes=["reid"])


def test_state_tampering_is_detected_and_audited_as_deny(tmp_path):
    state = tmp_path / "vault.json"
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    vault = Vault(state, ledger=ledger, allowed_purposes=["reid"])
    token = vault.protect(RAW)

    document = json.loads(state.read_bytes())
    blob = bytearray(base64.b64decode(document["records"][token]["ciphertext"]))
    blob[-1] ^= 0x01
    document["records"][token]["ciphertext"] = base64.b64encode(bytes(blob)).decode("ascii")
    state.write_text(json.dumps(document), encoding="utf-8")

    reopened = Vault(state, ledger=ledger, allowed_purposes=["reid"])
    with pytest.raises(VaultError):
        reopened.reveal(token, purpose="reid", actor="agent")

    events = list(ledger.records())
    assert events[-1]["event_type"] == "vault.reveal"
    assert events[-1]["decision"] == "deny"
    assert events[-1]["reasons"] == [reasons.VAULT_DECRYPT_FAILED]
    assert "capability_id" not in events[-1]
    assert ledger.verify() == (True, 2, None)


# --------------------------------------------------------------------------- review fixes


def test_reveal_denials_use_registered_vault_reason_codes_without_fake_capability_id(tmp_path):
    state = tmp_path / "vault.json"
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    vault = Vault(state, ledger=ledger, allowed_purposes=["reid"])
    token = vault.protect(RAW)

    with pytest.raises(VaultAccessDenied):
        vault.reveal(token, purpose="marketing", actor="agent")
    with pytest.raises(VaultError):
        vault.reveal("vt_" + "0" * 32, purpose="reid", actor="agent")

    events = list(ledger.records())
    assert events[1]["event_type"] == "vault.reveal"
    assert events[1]["reasons"] == [reasons.VAULT_PURPOSE_NOT_ALLOWED]
    assert events[2]["reasons"] == [reasons.VAULT_UNKNOWN_TOKEN]
    for event in events:
        assert set(event.get("reasons", ())) <= set(reasons.VAULT_REASON_CODES)
        assert "capability_id" not in event
        assert event["event_type"] in ("vault.protect", "vault.reveal")


def test_reopening_existing_state_tightens_permissions_to_0600(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX permission bits only")
    state = tmp_path / "vault.json"
    token = Vault(state, allowed_purposes=["reid"]).protect(RAW)
    os.chmod(state, 0o644)

    reopened = Vault(state, allowed_purposes=["reid"])

    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    assert reopened.reveal(token, purpose="reid", actor="agent") == RAW


def test_reopening_tolerates_a_failing_chmod_while_loading_state(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX permission bits only")
    state = tmp_path / "vault.json"
    token = Vault(state, allowed_purposes=["reid"]).protect(RAW)
    os.chmod(state, 0o644)
    real_chmod = os.chmod

    def failing_chmod(path, mode, *args, **kwargs):
        if Path(path) == state:
            raise OSError("chmod not supported here")
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr("acps_refactored.vault.os.chmod", failing_chmod)

    reopened = Vault(state, allowed_purposes=["reid"])
    assert reopened.reveal(token, purpose="reid", actor="agent") == RAW
