"""Public-interface tests for the MCP binding adapter (ticket 05)."""

import pytest

from acps_refactored.adapters.mcp import McpToolStub, capabilities_from_mcp_tools
from acps_refactored.models import DataClass


PHONE_TOOL = {
    "name": "lookup_customer",
    "title": "Customer Lookup",
    "description": "Look up a customer by phone number.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "phone": {"type": "string", "description": "mobile number"},
            "tier": {"type": "string"},
        },
        "required": ["phone"],
    },
    # fields from newer MCP revisions the adapter does not know about
    "annotations": {"readOnlyHint": True},
    "outputSchema": {"type": "object"},
    "_meta": {"vendor": "demo"},
}


def test_capabilities_from_mcp_tools_maps_name_title_description_and_fields():
    caps = capabilities_from_mcp_tools(
        [PHONE_TOOL],
        allowed_purposes=("research", "support"),
        max_data_class=DataClass.SENSITIVE_PERSONAL,
        allow_raw_sensitive=False,
        retention_days=7,
    )
    assert len(caps) == 1
    capability = caps[0]
    assert capability.id == "lookup_customer"
    assert capability.title == "Customer Lookup"
    assert capability.description == "Look up a customer by phone number."
    assert capability.binding == "mcp"
    assert capability.input_fields == ("phone", "tier")
    assert capability.allowed_purposes == ("research", "support")
    assert capability.max_data_class is DataClass.SENSITIVE_PERSONAL
    assert capability.allow_raw_sensitive is False
    assert capability.retention_days == 7


def test_title_falls_back_to_name_when_missing_or_empty_and_defaults_apply():
    caps = capabilities_from_mcp_tools([{"name": "ping"}, {"name": "pong", "title": ""}])
    first, second = caps
    assert first.id == "ping"
    assert first.title == "ping"
    assert first.description == ""
    assert first.binding == "mcp"
    assert first.input_fields is None
    assert first.allowed_purposes == ()
    assert first.max_data_class is DataClass.SENSITIVE_PERSONAL
    assert first.allow_raw_sensitive is False
    assert first.retention_days == 30
    assert second.title == "pong"


def test_input_fields_none_when_schema_or_properties_missing_and_empty_properties_is_empty_tuple():
    caps = capabilities_from_mcp_tools(
        [
            {"name": "no_schema"},
            {"name": "schema_without_properties", "inputSchema": {"type": "object"}},
            {"name": "schema_properties_none", "inputSchema": {"properties": None}},
            {"name": "empty_properties", "inputSchema": {"properties": {}}},
            {"name": "weird_schema", "inputSchema": "not-a-dict"},
        ]
    )
    by_id = {cap.id: cap for cap in caps}
    assert by_id["no_schema"].input_fields is None
    assert by_id["schema_without_properties"].input_fields is None
    assert by_id["schema_properties_none"].input_fields is None
    # a declared-but-empty properties map allows no fields (policy contract)
    assert by_id["empty_properties"].input_fields == ()
    assert by_id["weird_schema"].input_fields is None


def test_allow_raw_flag_is_propagated():
    caps = capabilities_from_mcp_tools([{"name": "tool"}], allow_raw_sensitive=True)
    assert caps[0].allow_raw_sensitive is True


def test_stub_list_tools_returns_copies_and_accepts_explicit_handlers():
    calls = []

    def add(arguments):
        calls.append(arguments)
        return {"sum": arguments["a"] + arguments["b"]}

    tools = [{"name": "add", "inputSchema": {"type": "object", "properties": {"a": {}, "b": {}}}}]
    stub = McpToolStub(tools, handlers={"add": add})
    assert stub.list_tools() == tools
    # callers cannot mutate the stub's registry through the returned list
    stub.list_tools()[0]["name"] = "mutated"
    assert stub.list_tools()[0]["name"] == "add"

    assert stub.call_tool("add", {"a": 1, "b": 2}) == {"sum": 3}
    assert stub.calls == [("add", {"a": 1, "b": 2})]
    assert calls == [{"a": 1, "b": 2}]


def test_stub_without_handler_echoes_deterministically_and_records_calls():
    stub = McpToolStub([{"name": "echo_tool"}])
    assert stub.calls == []
    assert stub.call_tool("echo_tool", {"text": "hello"}) == {"echo": {"text": "hello"}}
    assert stub.call_tool("echo_tool", {"text": "hello"}) == {"echo": {"text": "hello"}}
    assert stub.calls == [("echo_tool", {"text": "hello"}), ("echo_tool", {"text": "hello"})]


def test_stub_unknown_tool_raises_and_does_not_record_a_call():
    stub = McpToolStub([{"name": "known"}], handlers={"known": lambda arguments: "ok"})
    with pytest.raises((KeyError, ValueError)):
        stub.call_tool("missing", {"x": 1})
    assert stub.calls == []
    with pytest.raises((KeyError, ValueError, TypeError)):
        stub.call_tool("known", None)  # arguments must be a dict
    assert stub.calls == []
