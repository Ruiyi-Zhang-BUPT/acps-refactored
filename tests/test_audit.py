"""Public-interface tests for the audit hash-chain ledger (ticket 04)."""

from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime, timezone

import pytest

from acps_refactored.audit import AuditLedger
from acps_refactored.crypto import canonical_json, sm3_hex

GENESIS = "0" * 64
GOLDEN_HASH_1 = "09d5334cfc849fd22b159c396d46be461653c4094600bf5543a1f8902d75e5fd"
GOLDEN_HASH_2 = "2cb23a3e8a4f3bd761dd09e6cd97292226b4c90f079187f983480d7d79283dfa"


def _append_example(ledger: AuditLedger, *, trace_id: str = "trace-1", ts: str = "2026-01-02T03:04:05Z", **overrides):
    event = {
        "trace_id": trace_id,
        "event_type": "policy.decision",
        "actor": "aic:TEST-ACTOR",
        "capability_id": "mcp:query_weather",
        "decision": "allow",
        "reasons": [],
        "data_classes": ["public"],
        "payload_digest": sm3_hex("synthetic payload"),
        "ts": ts,
    }
    event.update(overrides)
    return ledger.append(event)


def _lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def _write_lines(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _rewrite_record(path, index, mutate):
    records = [json.loads(line) for line in _lines(path)]
    mutate(records[index])
    _write_lines(path, [canonical_json(record) for record in records])


def test_empty_ledger_verifies_and_creates_missing_parent_directories(tmp_path):
    path = tmp_path / "nested" / "deeper" / "audit-ledger.jsonl"

    ledger = AuditLedger(path)

    assert path.is_file()
    assert ledger.verify() == (True, 0, None)
    assert list(ledger.records()) == []
    assert ledger.trace("anything") == []
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_verify_treats_a_missing_file_as_empty(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    path.unlink()

    assert ledger.verify() == (True, 0, None)
    assert list(ledger.records()) == []


def test_first_append_uses_genesis_prev_hash_and_utc_auto_timestamp(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    before = datetime.now(timezone.utc).replace(microsecond=0)

    record = ledger.append({"trace_id": "t-auto", "event_type": "vault.reveal", "decision": "allow"})

    after = datetime.now(timezone.utc)
    assert record["seq"] == 1
    assert record["prev_hash"] == GENESIS
    assert len(record["hash"]) == 64 and record["hash"] == record["hash"].lower()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", record["ts"])
    written = datetime.strptime(record["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert before <= written <= after
    without_hash = {key: value for key, value in record.items() if key != "hash"}
    assert record["hash"] == sm3_hex(GENESIS + "\n" + canonical_json(without_hash))
    assert json.loads(_lines(path)[0]) == record
    assert ledger.verify() == (True, 1, None)


def test_append_keeps_extra_fields_and_does_not_mutate_the_caller_event(tmp_path):
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    event = {
        "trace_id": "t-extra",
        "event_type": "custom.event",
        "ts": "2026-02-03T04:05:06Z",
        "custom": {"nested": [1, "二", None, True]},
    }
    snapshot = json.loads(json.dumps(event))

    first = ledger.append(event)
    second = ledger.append({**event, "ts": "2026-02-03T04:05:07Z"})

    assert event == snapshot  # append never writes seq/prev_hash/hash into caller's dict
    assert first["ts"] == "2026-02-03T04:05:06Z"
    assert first["custom"] == {"nested": [1, "二", None, True]}
    assert second["seq"] == 2
    assert second["prev_hash"] == first["hash"]
    assert second["hash"] != first["hash"]
    # The ledger does not enforce a fixed event schema: minimal custom events are fine.
    assert ledger.verify() == (True, 2, None)


def test_append_preserves_a_caller_supplied_ts_verbatim(tmp_path):
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    caller_ts = "2001-02-03T04:05:06Z"

    record = ledger.append({"event_type": "custom.event", "ts": caller_ts})

    assert record["ts"] == caller_ts
    assert json.loads(_lines(ledger.path)[0])["ts"] == caller_ts
    without_hash = {key: value for key, value in record.items() if key != "hash"}
    assert record["hash"] == sm3_hex(GENESIS + "\n" + canonical_json(without_hash))
    assert ledger.verify() == (True, 1, None)


def test_ledger_owns_its_reserved_envelope_fields(tmp_path):
    ledger = AuditLedger(tmp_path / "audit.jsonl")

    record = ledger.append(
        {
            "ts": "2026-01-02T03:04:05Z",
            "event_type": "custom.event",
            "seq": 42,
            "prev_hash": "not-the-genesis",
            "hash": "not-a-hash",
        }
    )

    assert record["seq"] == 1
    assert record["prev_hash"] == GENESIS
    without_hash = {key: value for key, value in record.items() if key != "hash"}
    assert record["hash"] == sm3_hex(GENESIS + "\n" + canonical_json(without_hash))
    assert ledger.verify() == (True, 1, None)


def test_golden_hash_is_deterministic_across_appends_and_key_order(tmp_path):
    event_1 = {
        "trace_id": "trace-golden-0001",
        "event_type": "policy.decision",
        "actor": "aic:7.2.156.3088.1.1.34C2.478BDF.ABCDEF",
        "capability_id": "mcp:query_weather",
        "decision": "allow",
        "reasons": [],
        "data_classes": ["public", "sensitive_personal"],
        "payload_digest": "ee5e7b1cbf65495467be9ff49ac5fc14b6887547c1cd7f8856221b23f1efa062",
        "ts": "2026-01-02T03:04:05Z",
        "extra": {"note": "中文", "n": 1},
    }
    event_2 = {
        "trace_id": "trace-golden-0001",
        "event_type": "policy.decision",
        "actor": "aic:7.2.156.3088.1.1.34C2.478BDF.ABCDEF",
        "capability_id": "mcp:query_weather",
        "decision": "deny",
        "reasons": ["CONSENT_MISSING"],
        "data_classes": ["sensitive_personal"],
        "payload_digest": "b9b5a8a3319b81babe531a68808277813ddbb68ac7748312b6f5f5529d31326a",
        "ts": "2026-01-02T03:04:06Z",
    }
    ledger = AuditLedger(tmp_path / "golden.jsonl")

    first = ledger.append(event_1)
    second = ledger.append(event_2)

    assert (first["seq"], first["prev_hash"], first["hash"]) == (1, GENESIS, GOLDEN_HASH_1)
    assert (second["seq"], second["prev_hash"], second["hash"]) == (2, GOLDEN_HASH_1, GOLDEN_HASH_2)

    # canonical_json sorts keys, so insertion order must not change the digest.
    reordered = AuditLedger(tmp_path / "golden-reordered.jsonl").append(
        {key: event_1[key] for key in reversed(list(event_1))}
    )
    assert reordered["hash"] == GOLDEN_HASH_1
    assert ledger.verify() == (True, 2, None)


@pytest.mark.parametrize(
    ("field", "tampered_value"),
    [
        ("decision", "deny"),
        ("actor", "aic:SOMEONE-ELSE"),
        ("payload_digest", "0" * 64),
        ("reasons", ["CONSENT_MISSING"]),
        ("data_classes", ["important_core"]),
        ("ts", "2030-01-01T00:00:00Z"),
        ("trace_id", "trace-someone-else"),
        ("extra_field", {"injected": True}),
    ],
)
def test_verify_locates_the_first_record_whose_content_was_changed(tmp_path, field, tampered_value):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    for i in range(1, 4):
        _append_example(ledger, ts=f"2026-01-02T03:04:0{i}Z", trace_id="trace-1")

    _rewrite_record(path, 1, lambda record: record.__setitem__(field, tampered_value))

    assert ledger.verify() == (False, 3, 2)


def test_verify_detects_a_tampered_hash(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    for i in range(1, 4):
        _append_example(ledger, ts=f"2026-01-02T03:04:0{i}Z")

    _rewrite_record(path, 1, lambda record: record.__setitem__("hash", "f" * 64))

    assert ledger.verify() == (False, 3, 2)


def test_verify_detects_tampered_prev_hash(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    for i in range(1, 4):
        _append_example(ledger, ts=f"2026-01-02T03:04:0{i}Z")

    _rewrite_record(path, 2, lambda record: record.__setitem__("prev_hash", "f" * 64))
    assert ledger.verify() == (False, 3, 3)

    _rewrite_record(path, 2, lambda record: record.__setitem__("prev_hash", GENESIS))
    _rewrite_record(path, 0, lambda record: record.__setitem__("prev_hash", "a" * 64))
    assert ledger.verify() == (False, 3, 1)


def test_verify_detects_a_tampered_seq(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    for i in range(1, 4):
        _append_example(ledger, ts=f"2026-01-02T03:04:0{i}Z")

    _rewrite_record(path, 1, lambda record: record.__setitem__("seq", 7))

    assert ledger.verify() == (False, 3, 2)


def test_verify_detects_a_deleted_line(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    for i in range(1, 4):
        _append_example(ledger, ts=f"2026-01-02T03:04:0{i}Z")

    lines = _lines(path)
    _write_lines(path, [lines[0], lines[2]])
    assert ledger.verify() == (False, 2, 2)

    _write_lines(path, [lines[1], lines[2]])
    assert ledger.verify() == (False, 2, 1)


def test_verify_reports_a_corrupt_line(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    _append_example(ledger, ts="2026-01-02T03:04:01Z")
    _append_example(ledger, ts="2026-01-02T03:04:02Z")
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{not valid json\n")

    assert ledger.verify() == (False, 3, 3)
    with pytest.raises(ValueError):
        list(ledger.records())


def test_reopening_an_existing_file_continues_the_chain_without_rewriting_it(tmp_path):
    path = tmp_path / "audit.jsonl"
    first_ledger = AuditLedger(path)
    first = _append_example(first_ledger, trace_id="trace-reopen", ts="2026-01-02T03:04:01Z")
    second = _append_example(first_ledger, trace_id="trace-reopen", ts="2026-01-02T03:04:02Z")
    original = path.read_bytes()

    # Constructing a reader must not rewrite or touch the old records.
    reopened = AuditLedger(path)
    assert path.read_bytes() == original

    third = _append_example(reopened, trace_id="trace-reopen", ts="2026-01-02T03:04:03Z")

    assert path.read_bytes().startswith(original)
    assert len(original.splitlines()) == 2
    assert third["seq"] == 3
    assert third["prev_hash"] == second["hash"]
    assert third["hash"] != second["hash"]
    assert reopened.verify() == (True, 3, None)
    assert [record["seq"] for record in reopened.trace("trace-reopen")] == [1, 2, 3]
    assert first["seq"] == 1


def test_trace_filters_by_trace_id_and_keeps_seq_order(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    a1 = _append_example(ledger, trace_id="trace-A", ts="2026-01-02T03:04:01Z")
    b1 = _append_example(ledger, trace_id="trace-B", ts="2026-01-02T03:04:02Z")
    a2 = _append_example(
        ledger,
        trace_id="trace-A",
        ts="2026-01-02T03:04:03Z",
        decision="deny",
        reasons=["CONSENT_MISSING"],
    )
    ledger.append({"event_type": "unrelated.event", "ts": "2026-01-02T03:04:04Z"})

    assert ledger.trace("trace-A") == [a1, a2]
    assert [record["seq"] for record in ledger.trace("trace-A")] == [1, 3]
    assert ledger.trace("trace-B") == [b1]
    assert ledger.trace("trace-does-not-exist") == []


def test_trace_returns_matches_sorted_by_seq_even_if_file_order_is_scrambled(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    _append_example(ledger, trace_id="trace-A", ts="2026-01-02T03:04:01Z")
    _append_example(ledger, trace_id="trace-B", ts="2026-01-02T03:04:02Z")
    _append_example(ledger, trace_id="trace-A", ts="2026-01-02T03:04:03Z")

    lines = _lines(path)
    _write_lines(path, [lines[0], lines[2], lines[1]])

    assert ledger.verify()[0] is False
    assert [record["seq"] for record in ledger.trace("trace-A")] == [1, 3]


def test_records_is_a_read_only_iteration_freshly_read_from_disk(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    _append_example(ledger, ts="2026-01-02T03:04:01Z")
    _append_example(ledger, ts="2026-01-02T03:04:02Z", decision="deny", reasons=["CONSENT_MISSING"])

    records = list(ledger.records())
    assert [record["seq"] for record in records] == [1, 2]
    assert [record["seq"] for record in ledger] == [1, 2]

    records[0]["decision"] = "tampered-in-memory"
    assert ledger.verify() == (True, 2, None)
    assert list(ledger.records())[0]["decision"] == "allow"


def test_ledger_with_digest_only_events_does_not_contain_raw_phone_or_id(tmp_path):
    path = tmp_path / "audit.jsonl"
    phone = "13800138000"
    id_number = "110101199003071234"
    ledger = AuditLedger(path)

    first = ledger.append(
        {
            "trace_id": "trace-pii",
            "event_type": "policy.decision",
            "actor": "aic:TEST-ACTOR",
            "capability_id": "mcp:send_sms",
            "decision": "allow",
            "reasons": [],
            "data_classes": ["sensitive_personal"],
            "payload_digest": sm3_hex(f"{phone}:{id_number}"),
            "ts": "2026-01-02T03:04:05Z",
        }
    )
    ledger.append(
        {
            "trace_id": "trace-pii",
            "event_type": "vault.reveal",
            "actor": "aic:TEST-ACTOR",
            "capability_id": "vault:reveal",
            "decision": "allow",
            "reasons": [],
            "data_classes": ["sensitive_personal"],
            "payload_digest": sm3_hex(id_number),
            "ts": "2026-01-02T03:04:06Z",
        }
    )

    raw = path.read_text(encoding="utf-8")
    assert phone not in raw
    assert id_number not in raw
    assert first["payload_digest"] in raw
    assert first["hash"] in raw

    traced = ledger.trace("trace-pii")
    assert len(traced) == 2
    for record in traced:
        serialized = json.dumps(record, ensure_ascii=False)
        assert "payload" not in record
        assert phone not in serialized
        assert id_number not in serialized
        assert len(record["payload_digest"]) == 64
    assert ledger.verify() == (True, 2, None)


def test_verify_ledger_file_is_read_only_and_does_not_create_a_missing_file(tmp_path):
    from acps_refactored.audit import verify_ledger_file

    missing = tmp_path / "missing.jsonl"
    assert verify_ledger_file(missing) == (True, 0, None)
    assert not missing.exists()

    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    ledger.append({"event_type": "demo", "decision": "allow"})
    assert verify_ledger_file(str(ledger.path)) == (True, 1, None)
