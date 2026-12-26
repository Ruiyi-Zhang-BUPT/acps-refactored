"""公开接口：SM3 摘要与规范化 JSON。"""

from __future__ import annotations

import hashlib

import pytest

from acps_refactored.crypto import canonical_json, sm3_hex
from acps_refactored.errors import CryptoUnavailableError


def test_sm3_hex_matches_standard_abc_vector():
    # GM/T 0004-2012 / GB/T 32905-2016 标准示例：SM3("abc")。
    assert sm3_hex(b"abc") == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"


def test_sm3_hex_accepts_str_as_utf8():
    assert sm3_hex("abc") == sm3_hex(b"abc")
    assert sm3_hex("中文") == sm3_hex("中文".encode("utf-8"))


def test_sm3_hex_fails_explicitly_when_sm3_is_unavailable(monkeypatch):
    real_new = hashlib.new

    def no_sm3(name, *args, **kwargs):
        if name == "sm3":
            raise ValueError("unsupported hash type sm3")
        return real_new(name, *args, **kwargs)

    monkeypatch.setattr(hashlib, "new", no_sm3)
    with pytest.raises(CryptoUnavailableError, match="CRYPTO_UNAVAILABLE"):
        sm3_hex(b"abc")


def test_canonical_json_is_sorted_compact_and_unicode_preserving():
    obj = {"b": 1, "a": {"z": [1, 2], "y": None}, "名称": "智能体"}
    # 键按 Unicode 码点排序（"a" < "b" < "名"），无多余空白，中文不转义。
    assert canonical_json(obj) == '{"a":{"y":null,"z":[1,2]},"b":1,"名称":"智能体"}'


def test_canonical_json_is_stable_across_key_insertion_order():
    first = canonical_json({"z": True, "a": "中文", "m": [3, 2, 1]})
    second = canonical_json({"m": [3, 2, 1], "a": "中文", "z": True})
    assert first == second == '{"a":"中文","m":[3,2,1],"z":true}'


def test_canonical_json_keeps_list_order_and_round_trips():
    import json

    assert canonical_json([3, 1, 2]) == "[3,1,2]"
    assert json.loads(canonical_json({"k": "值", "n": 1})) == {"k": "值", "n": 1}
