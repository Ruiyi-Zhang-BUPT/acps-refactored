"""Tests for ticket 08: reproducible demo CLI and evidence files."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from acps_refactored import __version__
from acps_refactored.audit import AuditLedger, verify_ledger_file
from acps_refactored.cli import main
from acps_refactored.demo import FIXED_NOW, run_demo

SRC = Path(__file__).resolve().parents[1] / "src"

RAW_PHONE = "13800138000"
MASKED_PHONE = "138****8000"
TRACE_IDS = [
    "demo-mcp-allow",
    "demo-mcp-deny",
    "demo-a2a-allow",
    "demo-a2a-deny",
]
EVIDENCE_FILES = {
    "audit-ledger.jsonl",
    "trace.json",
    "conformance-cases.json",
    "report.json",
    "summary.md",
}
CASE_KEYS = {
    "case_id",
    "capability",
    "actor_state",
    "consent",
    "request",
    "now",
    "observed",
}


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture()
def demo_out(tmp_path):
    """Run the demo once into a fresh directory: (out_dir, report, loaded report.json)."""
    out = tmp_path / "demo-out"
    report = run_demo(out)
    return out, report, load_json(out / "report.json")


# --------------------------------------------------------------- artifact set


def test_demo_writes_exactly_the_five_evidence_files(tmp_path):
    out = tmp_path / "fresh"
    report = run_demo(out)

    assert {path.name for path in out.iterdir()} == EVIDENCE_FILES
    assert load_json(out / "report.json") == report
    assert isinstance(report, dict)


def test_report_header_and_counts_are_fixed(demo_out):
    _, report, on_disk = demo_out
    assert on_disk == report
    assert report["schema"] == "acps-r-demo-report/v0.1"
    assert report["version"] == __version__
    assert report["generated_at"] == "2026-12-26T12:00:00Z"
    assert report["generated_at"] == FIXED_NOW.isoformat().replace("+00:00", "Z")
    assert report["engine"] == "in-process-stub"
    assert report["sm3_available"] is True

    assert report["counts"] == {
        "cases": 4,
        "allowed": 2,
        "denied": 2,
        "masked": 2,
    }
    assert report["reason_codes"] == {
        "CONSENT_MISSING": 1,
        "CONSENT_REVOKED": 1,
    }
    assert report["trace_ids"] == TRACE_IDS
    assert report["ledger"] == {"verify": [True, 4, None]}
    assert report["ledger_file"] == "audit-ledger.jsonl"
    assert report["trace_file"] == "trace.json"
    assert report["cases_file"] == "conformance-cases.json"
    assert report["summary_file"] == "summary.md"


# ------------------------------------------------------------- path decisions


def test_each_path_has_the_expected_decision_and_forwarded_payload(demo_out):
    _, report, _ = demo_out
    paths = {path["name"]: path for path in report["paths"]}
    assert list(paths) == ["mcp-allow", "mcp-deny", "a2a-allow", "a2a-deny"]

    allow = paths["mcp-allow"]
    assert allow["trace_id"] == "demo-mcp-allow"
    assert allow["binding"] == "mcp"
    assert allow["allowed"] is True
    assert allow["reason_codes"] == []
    assert allow["obligations"] == ["AUDIT", "RETENTION", "MASK"]
    assert allow["effective_classes"] == ["sensitive_personal"]
    assert allow["masked"] is True
    assert allow["forwarded_payload"] == {"phone": MASKED_PHONE, "note": "回访"}
    assert allow["result"] == {"found": True, "note": "回访"}

    deny = paths["mcp-deny"]
    assert deny["trace_id"] == "demo-mcp-deny"
    assert deny["allowed"] is False
    assert deny["reason_codes"] == ["CONSENT_MISSING"]
    assert deny["obligations"] == []
    assert deny["masked"] is False
    assert deny["forwarded_payload"] is None
    assert deny["result"] is None

    a2a_allow = paths["a2a-allow"]
    assert a2a_allow["trace_id"] == "demo-a2a-allow"
    assert a2a_allow["binding"] == "a2a"
    assert a2a_allow["allowed"] is True
    assert a2a_allow["obligations"] == ["AUDIT", "RETENTION", "MASK"]
    assert a2a_allow["masked"] is True
    forwarded = a2a_allow["forwarded_payload"]
    assert forwarded["messageId"] == "m-demo-1"
    assert forwarded["role"] == "ROLE_USER"
    assert forwarded["parts"][0]["data"] == {
        "topic": "套餐咨询",
        "contact_phone": MASKED_PHONE,
    }
    assert a2a_allow["result"]["kind"] == "message"
    assert a2a_allow["result"]["role"] == "ROLE_AGENT"
    assert (
        a2a_allow["result"]["parts"][0]["data"]["contact_phone"] == MASKED_PHONE
    )

    a2a_deny = paths["a2a-deny"]
    assert a2a_deny["trace_id"] == "demo-a2a-deny"
    assert a2a_deny["binding"] == "a2a"
    assert a2a_deny["allowed"] is False
    assert a2a_deny["reason_codes"] == ["CONSENT_REVOKED"]
    assert a2a_deny["obligations"] == []
    assert a2a_deny["masked"] is False
    assert a2a_deny["forwarded_payload"] is None
    assert a2a_deny["result"] is None


def test_denied_paths_never_reach_the_downstream_stubs(tmp_path, monkeypatch):
    """Both allow calls forward masked values; both deny calls skip the stubs."""
    from acps_refactored.adapters.a2a import A2AAgentStub
    from acps_refactored.adapters.mcp import McpToolStub

    mcp_calls: list[tuple[str, dict]] = []
    a2a_calls: list[dict] = []
    real_call_tool = McpToolStub.call_tool
    real_send_message = A2AAgentStub.send_message

    def spy_call_tool(self, name, arguments):
        mcp_calls.append((name, dict(arguments)))
        return real_call_tool(self, name, arguments)

    def spy_send_message(self, message):
        a2a_calls.append(message)
        return real_send_message(self, message)

    monkeypatch.setattr(McpToolStub, "call_tool", spy_call_tool)
    monkeypatch.setattr(A2AAgentStub, "send_message", spy_send_message)

    run_demo(tmp_path / "spy-out")

    assert [name for name, _ in mcp_calls] == ["lookup_customer"]
    assert mcp_calls[0][1] == {"phone": MASKED_PHONE, "note": "回访"}
    assert len(a2a_calls) == 1
    assert a2a_calls[0]["parts"][0]["data"]["contact_phone"] == MASKED_PHONE
    assert RAW_PHONE not in json.dumps(mcp_calls + a2a_calls, ensure_ascii=False)


def test_audit_evidence_marks_only_allowed_events_as_masked(demo_out):
    out, _, _ = demo_out
    records = list(AuditLedger(out / "audit-ledger.jsonl").records())
    allowed = [record for record in records if record["decision"] == "allow"]
    denied = [record for record in records if record["decision"] == "deny"]
    assert len(allowed) == 2 and len(denied) == 2
    for record in allowed:
        assert record["masked"] is True
        assert isinstance(record["forwarded_digest"], str)
        assert len(record["forwarded_digest"]) == 64
    for record in denied:
        assert record["masked"] is False
        assert record["forwarded_digest"] is None


# ---------------------------------------------------------------------- ledger


def test_ledger_verifies_and_has_one_event_per_trace(demo_out):
    out, _, _ = demo_out
    ledger = AuditLedger(out / "audit-ledger.jsonl")

    assert ledger.verify() == (True, 4, None)
    records = list(ledger.records())
    assert [record["trace_id"] for record in records] == TRACE_IDS
    assert [record["decision"] for record in records] == [
        "allow",
        "deny",
        "allow",
        "deny",
    ]
    assert [record["seq"] for record in records] == [1, 2, 3, 4]
    assert [record["binding"] for record in records] == ["mcp", "mcp", "a2a", "a2a"]
    assert [record["masked"] for record in records] == [True, False, True, False]
    assert all("hash" in record and "prev_hash" in record for record in records)

    for trace_id in TRACE_IDS:
        traced = ledger.trace(trace_id)
        assert len(traced) == 1
        assert traced[0]["trace_id"] == trace_id

    # the A2A event carries the message locator fields
    a2a_records = [r for r in records if r["binding"] == "a2a"]
    assert all(r["message_id"] == "m-demo-1" for r in a2a_records)


def test_ledger_timestamps_are_fixed_by_the_injected_clock(demo_out):
    out, report, _ = demo_out
    records = list(AuditLedger(out / "audit-ledger.jsonl").records())

    assert len(records) == 4
    assert [record["ts"] for record in records] == ["2026-12-26T12:00:00Z"] * 4
    assert all(record["ts"] == report["fixed_now"] for record in records)
    assert report["fixed_now"] == report["generated_at"] == "2026-12-26T12:00:00Z"


def test_raw_synthetic_phone_never_appears_in_ledger_report_trace_or_summary(demo_out):
    out, report, _ = demo_out
    checked = [
        out / "audit-ledger.jsonl",
        out / "report.json",
        out / "trace.json",
        out / "summary.md",
    ]
    for path in checked:
        text = path.read_text(encoding="utf-8")
        assert RAW_PHONE not in text, f"raw synthetic phone leaked into {path.name}"
    assert MASKED_PHONE in json.dumps(report, ensure_ascii=False)
    assert MASKED_PHONE in (out / "report.json").read_text(encoding="utf-8")
    assert MASKED_PHONE in (out / "summary.md").read_text(encoding="utf-8")
    # the ledger records no payload at all: only digests / classes / decisions
    for record in AuditLedger(out / "audit-ledger.jsonl").records():
        assert "payload" not in record
    # boundary note is present in the human-readable summary
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "演示级" in summary and "不是生产" in summary and "合成" in summary


# ---------------------------------------------------------------- conformance


def test_conformance_cases_round_trip_and_keep_synthetic_inputs(demo_out):
    out, _, _ = demo_out
    payload = load_json(out / "conformance-cases.json")
    assert payload["schema"] == "acps-r-conformance/v0.1"
    cases = payload["cases"]
    assert len(cases) == 4
    assert [case["case_id"] for case in cases] == TRACE_IDS

    # JSON round-trip is lossless (dataclass/enum/tuple serialization is JSON-safe).
    assert json.loads(json.dumps(payload, ensure_ascii=False)) == payload
    for case in cases:
        assert set(case) == CASE_KEYS
        assert json.loads(json.dumps(case, ensure_ascii=False)) == case

    # The oracle needs the original synthetic input snapshot to detect PII itself.
    cases_text = (out / "conformance-cases.json").read_text(encoding="utf-8")
    assert RAW_PHONE in cases_text


def test_conformance_cases_match_gateway_decisions(demo_out):
    out, _, _ = demo_out
    cases = {case["case_id"]: case for case in load_json(out / "conformance-cases.json")["cases"]}
    operator_aic = "1.2.156.3088.1.1.34C2.478BDF.3GF600.1BZJ"
    assert cases["demo-mcp-allow"]["request"]["actor"] == operator_aic

    for case in cases.values():
        assert case["actor_state"] == "active"
        assert case["now"] == "2026-12-26T12:00:00Z"
        assert case["capability"]["id"] in {"lookup_customer", "research_brief"}
        assert case["capability"]["max_data_class"] == "sensitive_personal"
        assert case["capability"]["allow_raw_sensitive"] is False
        assert case["request"]["actor"] == operator_aic
        assert case["request"]["capability_id"] == case["capability"]["id"]
        assert case["request"]["trace_id"] == case["case_id"]
        assert case["request"]["declared_classes"] == []

    mcp_allow = cases["demo-mcp-allow"]
    assert mcp_allow["capability"]["binding"] == "mcp"
    assert mcp_allow["capability"]["input_fields"] == ["phone", "note"]
    assert mcp_allow["request"]["payload"] == {"phone": RAW_PHONE, "note": "回访"}
    assert mcp_allow["request"]["consent_id"] == "consent-mcp-001"
    assert mcp_allow["consent"]["consent_id"] == "consent-mcp-001"
    assert mcp_allow["consent"]["revoked"] is False
    assert mcp_allow["observed"] == {
        "allowed": True,
        "reason_codes": [],
        "obligations": ["AUDIT", "RETENTION", "MASK"],
        "effective_classes": ["sensitive_personal"],
    }

    mcp_deny = cases["demo-mcp-deny"]
    assert mcp_deny["request"]["consent_id"] is None
    assert mcp_deny["consent"] is None
    assert mcp_deny["request"]["payload"] == {"phone": RAW_PHONE, "note": "回访"}
    assert mcp_deny["observed"] == {
        "allowed": False,
        "reason_codes": ["CONSENT_MISSING"],
        "obligations": [],
        "effective_classes": ["sensitive_personal"],
    }

    a2a_allow = cases["demo-a2a-allow"]
    assert a2a_allow["capability"]["binding"] == "a2a"
    assert a2a_allow["request"]["consent_id"] == "consent-a2a-001"
    assert a2a_allow["consent"]["consent_id"] == "consent-a2a-001"
    assert a2a_allow["consent"]["revoked"] is False
    assert (
        a2a_allow["request"]["payload"]["parts"][0]["data"]["contact_phone"]
        == RAW_PHONE
    )
    assert a2a_allow["observed"] == {
        "allowed": True,
        "reason_codes": [],
        "obligations": ["AUDIT", "RETENTION", "MASK"],
        "effective_classes": ["sensitive_personal"],
    }

    a2a_deny = cases["demo-a2a-deny"]
    assert a2a_deny["request"]["consent_id"] == "consent-a2a-001"
    assert a2a_deny["consent"]["consent_id"] == "consent-a2a-001"
    assert a2a_deny["consent"]["revoked"] is True
    assert a2a_deny["observed"] == {
        "allowed": False,
        "reason_codes": ["CONSENT_REVOKED"],
        "obligations": [],
        "effective_classes": ["sensitive_personal"],
    }


# ------------------------------------------------------------------ trace.json


def test_trace_json_contains_all_four_traces(demo_out):
    out, _, _ = demo_out
    traces = load_json(out / "trace.json")
    assert list(traces) == TRACE_IDS
    ledger = AuditLedger(out / "audit-ledger.jsonl")
    for trace_id in TRACE_IDS:
        assert len(traces[trace_id]) == 1
        assert traces[trace_id][0]["trace_id"] == trace_id
        assert traces[trace_id] == ledger.trace(trace_id)
        assert "hash" in traces[trace_id][0]


def test_trace_json_links_to_conformance_case_ids(demo_out):
    out, _, _ = demo_out
    traces = load_json(out / "trace.json")
    cases = load_json(out / "conformance-cases.json")["cases"]
    case_ids = {case["case_id"] for case in cases}
    assert set(traces) == case_ids == set(TRACE_IDS)


# --------------------------------------------------------------- reproducibility


def test_repeated_runs_keep_counts_and_do_not_grow_the_ledger(demo_out, tmp_path):
    out, report, _ = demo_out

    # same directory: generated artifacts are replaced, not appended
    again = run_demo(out)
    assert again["counts"] == report["counts"]
    assert again["reason_codes"] == report["reason_codes"]
    assert again["ledger"] == {"verify": [True, 4, None]}
    assert again == report
    assert AuditLedger(out / "audit-ledger.jsonl").verify() == (True, 4, None)

    # different directory: same semantic evidence
    other = tmp_path / "second-demo-out"
    second = run_demo(other)
    assert second["counts"] == report["counts"]
    assert second["reason_codes"] == report["reason_codes"]
    assert second["trace_ids"] == report["trace_ids"]
    assert second["ledger"] == {"verify": [True, 4, None]}
    assert AuditLedger(other / "audit-ledger.jsonl").verify() == (True, 4, None)


# ------------------------------------------------------------------------- CLI


def test_cli_demo_prints_a_short_summary_and_returns_zero(tmp_path, capsys):
    out = tmp_path / "cli-out"
    assert main(["demo", "--out", str(out)]) == 0
    captured = capsys.readouterr()

    assert "cases=4 allowed=2 denied=2 masked=2" in captured.out
    assert "ok=True count=4" in captured.out
    assert {path.name for path in out.iterdir()} == EVIDENCE_FILES
    assert load_json(out / "report.json")["counts"]["allowed"] == 2


def test_cli_module_entrypoint_demo_and_verify(tmp_path):
    out = tmp_path / "subprocess-out"
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(SRC), env.get("PYTHONPATH", "")]
    ).rstrip(os.pathsep)

    demo = subprocess.run(
        [sys.executable, "-m", "acps_refactored.cli", "demo", "--out", str(out)],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
        check=False,
    )
    assert demo.returncode == 0, demo.stderr
    assert "cases=4 allowed=2 denied=2 masked=2" in demo.stdout
    assert (out / "report.json").is_file()
    assert (out / "conformance-cases.json").is_file()

    verify = subprocess.run(
        [
            sys.executable,
            "-m",
            "acps_refactored.cli",
            "verify",
            str(out / "audit-ledger.jsonl"),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
        check=False,
    )
    assert verify.returncode == 0, verify.stderr
    assert "verify: OK" in verify.stdout
    assert "count=4" in verify.stdout


def test_cli_verify_returns_zero_for_a_valid_ledger(demo_out, capsys):
    out, _, _ = demo_out
    assert main(["verify", str(out / "audit-ledger.jsonl")]) == 0
    captured = capsys.readouterr()
    assert "verify: OK" in captured.out
    assert "count=4" in captured.out
    assert "first_bad_seq=None" in captured.out


def test_cli_verify_returns_one_for_a_tampered_copy(demo_out, tmp_path, capsys):
    out, _, _ = demo_out
    source = out / "audit-ledger.jsonl"
    tampered = tmp_path / "tampered-ledger.jsonl"
    records = [
        json.loads(line)
        for line in source.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    records[1]["decision"] = "allow"  # record 2 was a deny; its hash no longer matches
    tampered.write_text(
        "\n".join(json.dumps(record, ensure_ascii=False) for record in records) + "\n",
        encoding="utf-8",
    )

    assert AuditLedger(tampered).verify() == (False, 4, 2)
    assert main(["verify", str(tampered)]) == 1
    captured = capsys.readouterr()
    assert "verify: FAIL" in captured.out
    assert "count=4" in captured.out
    assert "first_bad_seq=2" in captured.out

    # the original ledger is untouched
    assert main(["verify", str(source)]) == 0


def test_cli_verify_returns_one_for_a_missing_ledger_without_creating_it(
    tmp_path, capsys
):
    missing = tmp_path / "does-not-exist.jsonl"
    assert main(["verify", str(missing)]) == 1
    captured = capsys.readouterr()
    assert "verify: FAIL" in captured.out
    assert not missing.exists()


def test_cli_verify_accepts_a_read_only_ledger_and_rejects_a_tampered_copy(
    tmp_path, capsys
):
    ledger_path = tmp_path / "readonly-ledger.jsonl"
    AuditLedger(ledger_path).append(
        {"event_type": "vault.reveal", "decision": "allow", "reasons": []}
    )
    os.chmod(ledger_path, 0o444)
    try:
        assert verify_ledger_file(ledger_path) == (True, 1, None)
        assert main(["verify", str(ledger_path)]) == 0
        captured = capsys.readouterr()
        assert "verify: OK" in captured.out
        assert "count=1" in captured.out
        if os.name == "posix":
            assert stat.S_IMODE(ledger_path.stat().st_mode) == 0o444

        tampered = tmp_path / "tampered-readonly.jsonl"
        tampered.write_text(
            ledger_path.read_text(encoding="utf-8").replace('"allow"', '"deny"'),
            encoding="utf-8",
        )
        os.chmod(tampered, 0o444)
        assert main(["verify", str(tampered)]) == 1
        assert "verify: FAIL" in capsys.readouterr().out
    finally:
        os.chmod(ledger_path, 0o600)
