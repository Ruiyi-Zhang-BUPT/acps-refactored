"""Public-interface tests for default masking and PII classification."""

import copy

from acps_refactored.masking import detect_pii, mask_payload
from acps_refactored.models import DataClass


def test_detects_mobile_number_at_json_path():
    assert detect_pii({"contact": {"phone": "13800138000"}}) == {
        "sensitive_personal": ["$.contact.phone"]
    }


def test_no_pii_returns_empty_mapping_and_leaves_payload_untouched():
    payload = {"name": "ACPs-R", "tags": ["public", 1, None, True], "note": "普通文本"}
    assert detect_pii(payload) == {}
    assert mask_payload(payload) == payload


def test_masks_mobile_keeping_structure_and_not_mutating_input():
    payload = {"contact": {"phone": "13800138000", "name": "张三"}, "history": ["13912345678"]}
    before = copy.deepcopy(payload)

    masked = mask_payload(payload)

    assert masked == {
        "contact": {"phone": "138****8000", "name": "张三"},
        "history": ["139****5678"],
    }
    assert payload == before
    assert masked is not payload


def test_detects_id_card_luhn_bank_card_and_email_but_not_non_luhn_digits():
    payload = {
        "id_card": "11010119900307123X",
        "bank_card": "6222020200112233446",
        "email": "alice@example.com",
        "order_number": "4111111111111112",  # 16 digits, fails Luhn
        "short_number": "378282246310005",  # 15 digits, outside 16-19
        "note": "普通文本 12345",
    }

    assert detect_pii(payload) == {
        "sensitive_personal": ["$.id_card", "$.bank_card", "$.email"]
    }


def test_masks_id_card_bank_card_and_email_with_documented_shapes():
    payload = {
        "id_card": "11010119900307123X",
        "bank_card": "6222020200112233446",
        "email": "alice@example.com",
        "order_number": "4111111111111112",
        "note": "please call me",
    }

    masked = mask_payload(payload)

    assert masked["id_card"] == "110" + "*" * 11 + "123X"
    assert masked["bank_card"] == "*" * 15 + "3446"
    assert masked["email"] == "a***@example.com"
    assert masked["order_number"] == "4111111111111112"
    assert masked["note"] == "please call me"



def test_nested_dict_and_list_with_multiple_pii_kinds_reports_every_path():
    payload = {
        "customer": {
            "phone": "13800138000",
            "id_card": "11010119900307123X",
            "email": "alice@example.com",
        },
        "orders": [
            {"bank_card": "4111111111111111", "note": "gift"},
            ["13912345678", {"email": "bob@example.com"}],
        ],
    }

    assert detect_pii(payload) == {
        "sensitive_personal": [
            "$.customer.phone",
            "$.customer.id_card",
            "$.customer.email",
            "$.orders[0].bank_card",
            "$.orders[1][0]",
            "$.orders[1][1].email",
        ]
    }

    masked = mask_payload(payload)

    assert masked == {
        "customer": {
            "phone": "138****8000",
            "id_card": "110" + "*" * 11 + "123X",
            "email": "a***@example.com",
        },
        "orders": [
            {"bank_card": "*" * 12 + "1111", "note": "gift"},
            ["139****5678", {"email": "b***@example.com"}],
        ],
    }
    assert payload["customer"]["phone"] == "13800138000"
    assert payload["orders"][1][0] == "13912345678"


def test_masking_is_idempotent_and_masked_values_are_no_longer_detected():
    payload = {
        "customer": {
            "phone": "13800138000",
            "id_card": "110101199003071234",
            "email": "alice@example.com",
        },
        "orders": [{"bank_card": "6222020200112233446", "note": "plain words"}],
    }

    once = mask_payload(payload)
    twice = mask_payload(once)

    assert twice == once
    assert mask_payload(twice) == twice
    assert detect_pii(once) == {}
    assert detect_pii(payload) == {
        "sensitive_personal": [
            "$.customer.phone",
            "$.customer.id_card",
            "$.customer.email",
            "$.orders[0].bank_card",
        ]
    }


def test_allow_raw_classes_keeps_raw_values_while_detection_still_reports_them():
    payload = {"phone": "13800138000", "email": "alice@example.com"}

    for allowed in (("sensitive_personal",), (DataClass.SENSITIVE_PERSONAL,)):
        assert mask_payload(payload, allow_raw_classes=allowed) == payload
    assert mask_payload(payload, allow_raw_classes=("public",)) == {
        "phone": "138****8000",
        "email": "a***@example.com",
    }
    assert detect_pii(payload) == {"sensitive_personal": ["$.phone", "$.email"]}


def test_allow_raw_classes_fast_path_returns_a_deep_copy_not_the_input():
    payload = {"phone": "13800138000", "nested": {"tags": ["raw"]}}

    for allowed in ("sensitive_personal", DataClass.SENSITIVE_PERSONAL):
        result = mask_payload(payload, allow_raw_classes=allowed)
        assert result == payload
        assert result is not payload
        assert result["nested"] is not payload["nested"]
        assert result["nested"]["tags"] is not payload["nested"]["tags"]

    result = mask_payload(payload, allow_raw_classes="sensitive_personal")
    result["nested"]["tags"].append("changed")
    assert payload == {"phone": "13800138000", "nested": {"tags": ["raw"]}}


def test_root_string_and_quoted_bracket_paths():
    assert detect_pii("13800138000") == {"sensitive_personal": ["$"]}
    assert mask_payload("13800138000") == "138****8000"
    assert detect_pii({"user.phone": "13800138000"}) == {
        "sensitive_personal": ['$["user.phone"]']
    }
    assert mask_payload({"user.phone": "13800138000"}) == {"user.phone": "138****8000"}


def test_embedded_pii_in_prose_is_left_alone_as_ordinary_text():
    payload = {
        "note": "call 13800138000 or mail alice@example.com",
        "reference": "ID 11010119900307123X",
        "long_digits": "138001380001",
    }

    assert detect_pii(payload) == {}
    assert mask_payload(payload) == payload
