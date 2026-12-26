"""Public-interface tests for the A2A binding adapter (ticket 06)."""

import pytest

from acps_refactored.adapters.a2a import A2AAgentStub, capabilities_from_agent_card
from acps_refactored.models import DataClass


CARD = {
    "name": "Research Agent",
    "description": "Summarises public research material.",
    "version": "1.0.0",
    "supportedInterfaces": [
        {"url": "http://127.0.0.1:9000/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
    ],
    "capabilities": {"streaming": False, "pushNotifications": False},
    "defaultInputModes": ["text/plain", "application/json"],
    "defaultOutputModes": ["text/plain", "application/json"],
    "skills": [
        {
            "id": "summarize_research",
            "name": "Research Summary",
            "description": "Summarise research notes.",
            "tags": ["research"],
            "examples": ["Summarise these notes."],
        },
        {"id": "translate_note", "description": "Translate a note."},
        {"id": "bare"},
    ],
}

SKILLS = [
    {"id": "summarize_research", "name": "Research Summary", "description": "Summarise research notes."},
    {"id": "translate_note", "name": "", "description": ""},
]


def test_capabilities_from_agent_card_maps_each_skill():
    caps = capabilities_from_agent_card(
        CARD,
        "aic-research-0001",
        allowed_purposes=("research", "support"),
        max_data_class=DataClass.SENSITIVE_PERSONAL,
        allow_raw_sensitive=False,
        retention_days=7,
    )
    assert [cap.id for cap in caps] == ["summarize_research", "translate_note", "bare"]

    first = caps[0]
    assert first.id == "summarize_research"
    assert first.title == "Research Summary"
    assert first.description == "Summarise research notes."
    assert first.binding == "a2a"
    assert first.input_fields is None  # A2A skills carry no JSON Schema
    assert first.allowed_purposes == ("research", "support")
    assert first.max_data_class is DataClass.SENSITIVE_PERSONAL
    assert first.allow_raw_sensitive is False
    assert first.retention_days == 7

    # name falls back to id; description defaults to ""
    assert caps[1].title == "translate_note"
    assert caps[1].description == "Translate a note."
    assert caps[2].title == "bare"
    assert caps[2].description == ""
    assert caps[2].input_fields is None


def test_capabilities_from_agent_card_defaults_and_flags():
    caps = capabilities_from_agent_card(CARD, "aic-research-0001")
    assert all(cap.binding == "a2a" for cap in caps)
    assert all(cap.input_fields is None for cap in caps)
    assert all(cap.allowed_purposes == ("research",) for cap in caps)
    assert all(cap.max_data_class is DataClass.SENSITIVE_PERSONAL for cap in caps)
    assert all(cap.allow_raw_sensitive is False for cap in caps)
    assert all(cap.retention_days == 30 for cap in caps)

    raw = capabilities_from_agent_card(
        {"skills": [{"id": "s"}]}, "aic-x", allow_raw_sensitive=True, max_data_class="internal"
    )
    assert raw[0].allow_raw_sensitive is True
    assert raw[0].max_data_class is DataClass.INTERNAL
    assert raw[0].title == "s"


def test_capabilities_from_agent_card_no_skills_returns_empty_list():
    assert capabilities_from_agent_card({}, "aic-x") == []
    assert capabilities_from_agent_card({"name": "empty", "skills": []}, "aic-x") == []
    assert capabilities_from_agent_card({"skills": None}, "aic-x") == []


def test_capabilities_from_agent_card_skill_without_id_raises_value_error():
    with pytest.raises(ValueError):
        capabilities_from_agent_card({"skills": [{"name": "no id"}]}, "aic-x")
    with pytest.raises(ValueError):
        capabilities_from_agent_card({"skills": [{"id": ""}]}, "aic-x")
    with pytest.raises(ValueError):
        capabilities_from_agent_card({"skills": [{"id": 123}]}, "aic-x")


def test_capabilities_from_agent_card_non_dict_card_raises_type_error():
    for bad in (None, [], "card", 42):
        with pytest.raises(TypeError):
            capabilities_from_agent_card(bad, "aic-x")  # type: ignore[arg-type]


def test_agent_stub_agent_card_has_a2a_v1_shape_and_is_a_deep_copy():
    stub = A2AAgentStub(
        "aic-research-0001",
        "Research Agent",
        "Summarises public research material.",
        SKILLS,
    )
    assert stub.agent_aic == "aic-research-0001"
    card = stub.agent_card()
    assert card["name"] == "Research Agent"
    assert card["description"] == "Summarises public research material."
    assert card["version"] == "1.0.0"
    assert card["supportedInterfaces"] == [
        {
            "url": "http://127.0.0.1:9000/a2a",
            "protocolBinding": "JSONRPC",
            "protocolVersion": "1.0",
        }
    ]
    assert isinstance(card["capabilities"], dict)
    assert card["defaultInputModes"] == ["text/plain", "application/json"]
    assert card["defaultOutputModes"] == ["text/plain", "application/json"]
    assert card["skills"] == SKILLS
    assert set(card) == {
        "name",
        "description",
        "version",
        "supportedInterfaces",
        "capabilities",
        "defaultInputModes",
        "defaultOutputModes",
        "skills",
    }

    card["skills"][0]["name"] = "mutated"
    card["supportedInterfaces"][0]["url"] = "http://evil.invalid/a2a"
    card["defaultInputModes"].append("text/html")
    fresh = stub.agent_card()
    assert fresh["skills"][0]["name"] == "Research Summary"
    assert fresh["supportedInterfaces"][0]["url"] == "http://127.0.0.1:9000/a2a"
    assert fresh["defaultInputModes"] == ["text/plain", "application/json"]
    assert stub.agent_card() == fresh


def test_agent_stub_custom_url_and_version_and_roundtrip_to_capabilities():
    stub = A2AAgentStub(
        "aic-x",
        "Custom",
        "desc",
        SKILLS,
        url="http://127.0.0.1:9999/a2a",
        version="2.3.4",
    )
    card = stub.agent_card()
    assert card["version"] == "2.3.4"
    assert card["supportedInterfaces"][0]["url"] == "http://127.0.0.1:9999/a2a"
    caps = capabilities_from_agent_card(card, stub.agent_aic)
    assert [cap.id for cap in caps] == ["summarize_research", "translate_note"]


def test_agent_stub_send_message_records_call_and_returns_ack():
    stub = A2AAgentStub("aic-x", "Agent", "desc", SKILLS)
    message = {
        "messageId": "m1",
        "role": "ROLE_USER",
        "parts": [{"text": "hello"}],
    }
    reply = stub.send_message(message)
    assert reply["kind"] == "message"
    assert reply["role"] == "ROLE_AGENT"
    assert reply["parts"] == [{"text": "ack"}]
    assert isinstance(reply["messageId"], str) and reply["messageId"]
    assert reply["messageId"] != "m1"
    assert stub.calls == [message]
    # the recorded call is isolated from the caller's message object
    message["parts"][0]["text"] = "changed"
    assert stub.calls[0]["parts"][0]["text"] == "hello"
    assert message["role"] == "ROLE_USER"


def test_agent_stub_send_message_with_optional_handler():
    seen = []

    def handler(message):
        seen.append(message)
        return {
            "kind": "message",
            "messageId": "reply-1",
            "role": "ROLE_AGENT",
            "parts": [{"text": f"handled {message['messageId']}"}],
        }

    stub = A2AAgentStub("aic-x", "Agent", "desc", SKILLS, handler=handler)
    message = {"messageId": "m9", "role": "ROLE_USER", "parts": [{"text": "hi"}]}
    reply = stub.send_message(message)
    assert reply["messageId"] == "reply-1"
    assert reply["parts"] == [{"text": "handled m9"}]
    assert stub.calls == [message]
    assert seen == [message]


def test_agent_stub_send_message_accepts_all_part_kinds_and_optional_ids():
    stub = A2AAgentStub("aic-x", "Agent", "desc", SKILLS)
    message = {
        "messageId": "m2",
        "contextId": "ctx-1",
        "taskId": "task-1",
        "role": "ROLE_USER",
        "parts": [
            {"text": "hello"},
            {"raw": "aGVsbG8=", "mediaType": "application/octet-stream"},
            {"url": "https://example.invalid/doc"},
            {"data": {"k": "v"}},
        ],
    }
    reply = stub.send_message(message)
    assert reply["kind"] == "message"
    assert len(stub.calls) == 1


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        "message",
        {},
        {"role": "ROLE_USER"},
        {"parts": [{"text": "hello"}]},
        {"role": "", "parts": [{"text": "hello"}]},
        {"role": "ROLE_SYSTEM", "parts": [{"text": "hello"}]},
        {"role": "ROLE_USER", "parts": "not-a-list"},
        {"role": "ROLE_USER", "parts": []},
        {"role": "ROLE_USER", "parts": ["not-a-part"]},
        {"role": "ROLE_USER", "parts": [{"unknown": "x"}]},
    ],
)
def test_agent_stub_send_message_rejects_invalid_messages_without_recording(bad):
    stub = A2AAgentStub("aic-x", "Agent", "desc", SKILLS)
    with pytest.raises(ValueError):
        stub.send_message(bad)  # type: ignore[arg-type]
    assert stub.calls == []


def test_adapters_package_exports_both_bindings_public_symbols():
    from acps_refactored import adapters
    from acps_refactored.adapters.mcp import McpToolStub, capabilities_from_mcp_tools

    assert adapters.A2AAgentStub is A2AAgentStub
    assert adapters.capabilities_from_agent_card is capabilities_from_agent_card
    assert adapters.McpToolStub is McpToolStub
    assert adapters.capabilities_from_mcp_tools is capabilities_from_mcp_tools
    assert set(adapters.__all__) == {
        "McpToolStub",
        "capabilities_from_mcp_tools",
        "A2AAgentStub",
        "capabilities_from_agent_card",
    }
