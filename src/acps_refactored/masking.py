"""默认脱敏与 PII 分类检测（ACPs-R v0.1）。

公开接口：
- ``detect_pii(payload)`` → ``{data_class: [json_path, ...]}``，只列出检测到 PII 的类。
- ``mask_payload(payload, allow_raw_classes=())`` → 递归脱敏后的新载荷，幂等。

检测按叶子字符串整值匹配：手机号 ``1[3-9]\\d{9}``、身份证号（18 位、末位可为 X，
且中间 8 位出生日期合法）、银行卡号（16–19 位且 Luhn 通过）、邮箱。
普通文本不做子串改写。JSON 路径形如 ``$.contact.phone``、``$.items[0].email``；
非标识符键使用方括号 JSON 字符串（如 ``$["weird.key"]``）。
"""

from __future__ import annotations

import json
import re
from copy import deepcopy
from datetime import date
from typing import Any

from .models import DataClass

__all__ = ["detect_pii", "mask_payload"]

_SENSITIVE = DataClass.SENSITIVE_PERSONAL.value

_MOBILE_RE = re.compile(r"1[3-9]\d{9}")
_ID_CARD_RE = re.compile(r"\d{17}[\dXx]")
_BANK_CARD_RE = re.compile(r"\d{16,19}")
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
)


def _valid_birth_date(text: str) -> bool:
    try:
        year = int(text[6:10])
        month = int(text[10:12])
        day = int(text[12:14])
        if not 1900 <= year <= 2099:
            return False
        date(year, month, day)
    except ValueError:
        return False
    return True


def _luhn_ok(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _classify(text: str) -> str | None:
    """返回叶子字符串的 PII 种类；整值不匹配时返回 None。"""
    if _MOBILE_RE.fullmatch(text):
        return "mobile"
    if _EMAIL_RE.fullmatch(text):
        return "email"
    if _BANK_CARD_RE.fullmatch(text):
        # 18 位纯数字优先按身份证解释；其余长度/无合法出生日期才按 Luhn 判银行卡。
        if len(text) == 18 and _valid_birth_date(text):
            return "id_card"
        if _luhn_ok(text):
            return "bank_card"
        return None
    if _ID_CARD_RE.fullmatch(text) and _valid_birth_date(text):
        return "id_card"
    return None


def _child_path(path: str, key: Any) -> str:
    if isinstance(key, str) and key.isidentifier():
        return f"{path}.{key}"
    return f"{path}[{json.dumps(key, ensure_ascii=False, default=str)}]"


def _iter_strings(payload: Any, path: str = "$"):
    if isinstance(payload, str):
        yield path, payload
    elif isinstance(payload, dict):
        for key, value in payload.items():
            yield from _iter_strings(value, _child_path(path, key))
    elif isinstance(payload, list):
        for index, value in enumerate(payload):
            yield from _iter_strings(value, f"{path}[{index}]")


def detect_pii(payload: Any) -> dict[str, list[str]]:
    """检测 PII，返回 ``{data_class: [json_path, ...]}``；无 PII 时返回空 dict。

    目前所有模式命中的叶子字段都归为 ``sensitive_personal``。路径按深度优先
    遍历顺序列出；同一叶子命中多种模式也只列一次。
    """
    hits: dict[str, list[str]] = {}
    for path, text in _iter_strings(payload):
        if _classify(text) is not None:
            hits.setdefault(_SENSITIVE, []).append(path)
    return hits


def _allowed_classes(allow_raw_classes: Any) -> frozenset[DataClass]:
    if allow_raw_classes is None:
        return frozenset()
    if isinstance(allow_raw_classes, (str, DataClass)):
        values: tuple[Any, ...] = (allow_raw_classes,)
    else:
        values = tuple(allow_raw_classes)
    return frozenset(DataClass.from_value(value) for value in values)


def _mask_text(text: str) -> str:
    kind = _classify(text)
    if kind == "mobile":
        return f"{text[:3]}****{text[-4:]}"
    if kind == "id_card":
        return f"{text[:3]}{'*' * (len(text) - 7)}{text[-4:]}"
    if kind == "bank_card":
        return f"{'*' * (len(text) - 4)}{text[-4:]}"
    if kind == "email":
        local, _, domain = text.partition("@")
        return f"{local[0]}***@{domain}"
    return text


def _mask_value(value: Any) -> Any:
    if isinstance(value, str):
        return _mask_text(value)
    if isinstance(value, dict):
        return {key: _mask_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask_value(item) for item in value]
    return value


def mask_payload(payload: Any, allow_raw_classes: Any = ()) -> Any:
    """递归脱敏敏感类字段；返回新对象，不修改入参。

    ``allow_raw_classes`` 内的数据级别保留原值（可传 ``DataClass`` 或字符串，
    也可传单个值）；检测仍会报告这些类别的 PII。命中放行类时返回入参的深拷贝
    （``deepcopy``），因此返回值始终不是入参本身。掩码结果再掩码保持不变。
    """
    allowed = _allowed_classes(allow_raw_classes)
    if DataClass.SENSITIVE_PERSONAL in allowed:
        return deepcopy(payload)
    return _mask_value(payload)
