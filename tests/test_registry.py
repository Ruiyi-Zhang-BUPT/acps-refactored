"""Public-interface tests for the local capability registry (ticket 05)."""

import pytest

from acps_refactored.models import ActorState, Capability, DataClass
from acps_refactored.registry import LocalRegistry


def cap(capability_id="tool.lookup", **overrides):
    fields = {
        "id": capability_id,
        "title": "Customer Lookup",
        "description": "Look up a customer record by phone",
        "binding": "mcp",
        "input_fields": ("phone",),
        "allowed_purposes": ("research",),
        "max_data_class": DataClass.SENSITIVE_PERSONAL,
    }
    fields.update(overrides)
    return Capability(**fields)


def test_register_get_list_and_overwrite():
    registry = LocalRegistry()
    assert registry.get("tool.lookup") is None
    assert registry.list() == []

    first = registry.register(cap(), "aic-agent", endpoint="local://lookup")
    assert first.agent_aic == "aic-agent"
    assert first.endpoint == "local://lookup"
    assert registry.get("tool.lookup") == first
    assert registry.list() == [first]

    replacement_cap = cap(title="Lookup v2")
    second = registry.register(replacement_cap, "aic-agent-2")
    assert second.capability == replacement_cap
    assert second.endpoint == ""
    # duplicate id overwrites the previous record rather than raising
    assert registry.get("tool.lookup") == second
    assert registry.list() == [second]


def test_discover_query_matches_id_title_description_case_insensitively():
    registry = LocalRegistry()
    lookup = registry.register(cap(), "aic-a")
    summary = registry.register(
        cap("tool.summary", title="Order Summary", description="Aggregate ORDERS", allowed_purposes=()),
        "aic-a",
    )
    other = registry.register(
        cap("tool.export", title="Export", description="Write a CSV", allowed_purposes=()),
        "aic-b",
    )

    assert registry.discover("") == [lookup, summary, other]
    assert registry.discover("LOOKUP") == [lookup]  # title match
    assert registry.discover("tool.export") == [other]  # id match
    assert registry.discover("csv") == [other]  # description match
    assert registry.discover("orders") == [summary]
    assert registry.discover("no-such-thing") == []
    # convenience default: no args at all lists everything
    assert registry.discover() == [lookup, summary, other]


def test_discover_filters_purpose_with_empty_allowed_purposes_meaning_unrestricted():
    registry = LocalRegistry()
    research_only = registry.register(cap(), "aic-a")
    unrestricted = registry.register(cap("tool.any", allowed_purposes=()), "aic-a")
    support_only = registry.register(cap("tool.support", allowed_purposes=("support",)), "aic-a")

    assert registry.discover(purpose="research") == [research_only, unrestricted]
    assert registry.discover(purpose="support") == [unrestricted, support_only]
    assert registry.discover(purpose="other") == [unrestricted]
    # purpose None means "do not filter by purpose"
    assert registry.discover(purpose=None) == [research_only, unrestricted, support_only]


def test_discover_filters_max_data_class_by_rank_accepts_str_and_enum():
    registry = LocalRegistry()
    public = registry.register(
        cap("tool.public", max_data_class=DataClass.PUBLIC, allowed_purposes=()), "aic-a"
    )
    internal = registry.register(
        cap("tool.internal", max_data_class=DataClass.INTERNAL, allowed_purposes=()), "aic-a"
    )
    sensitive = registry.register(
        cap("tool.sensitive", max_data_class=DataClass.SENSITIVE_PERSONAL, allowed_purposes=("support",)),
        "aic-a",
    )
    core = registry.register(
        cap("tool.core", max_data_class=DataClass.IMPORTANT_CORE, allowed_purposes=()), "aic-a"
    )

    assert registry.discover(max_data_class=DataClass.PUBLIC) == [public]
    assert registry.discover(max_data_class="internal") == [public, internal]
    assert registry.discover(max_data_class=DataClass.SENSITIVE_PERSONAL) == [
        public,
        internal,
        sensitive,
    ]
    assert registry.discover(max_data_class="important_core") == [public, internal, sensitive, core]
    # filters combine (AND)
    assert registry.discover("sensitive", purpose="research") == []
    assert registry.discover("sensitive", purpose="support", max_data_class="important_core") == [
        sensitive
    ]
    assert registry.discover("sensitive", purpose="support", max_data_class="internal") == []
    with pytest.raises(ValueError):
        registry.discover(max_data_class="not-a-class")


def test_actor_state_roundtrip_and_unknown_is_none():
    registry = LocalRegistry()
    assert registry.get_actor_state("aic-a") is None

    assert registry.set_actor_state("aic-a", ActorState.ACTIVE) is ActorState.ACTIVE
    assert registry.get_actor_state("aic-a") is ActorState.ACTIVE

    assert registry.set_actor_state("aic-a", "suspended") is ActorState.SUSPENDED
    assert registry.get_actor_state("aic-a") is ActorState.SUSPENDED
    assert registry.get_actor_state("aic-other") is None

    with pytest.raises(ValueError):
        registry.set_actor_state("aic-b", "bogus")
    assert registry.get_actor_state("aic-b") is None
