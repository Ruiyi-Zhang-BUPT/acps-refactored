"""ACPs-R v0.1 一致性用例导出（对齐 testtools oracle ``acps-r-conformance/v0.1``）。

公开 API
--------
``observed_from_result(result)``
    把网关 ``InvocationResult`` 转成 oracle 可比较的 observed 快照：
    ``{"allowed": bool, "reason_codes": [...], "obligations": [...],
    "effective_classes": [str, ...]}``。
``case_from_observation(case_id, *, capability, actor_state, consent, request, now, observed)``
    生成单条 case（不包含文件级 ``schema`` 外壳）：``case_id``、``capability``、
    ``actor_state``、``consent``、``request``、``now``、``observed``。
    ``capability`` / ``consent`` / ``request`` 可为 dataclass 或 dict；dataclass
    走 ``dataclasses.asdict`` 并递归把 Enum/tuple 转成 JSON 友好的字符串/列表，
    dict 输入字段原样保留。``now`` 可为 ``datetime``（UTC ISO-8601，``Z`` 结尾）
    或字符串（原样保留）。
``export_conformance_cases(cases, path)``
    写 ``{"schema": "acps-r-conformance/v0.1", "cases": [...]}``，父目录自动创建。
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from .models import DataClass, InvocationResult

__all__ = ["case_from_observation", "export_conformance_cases", "observed_from_result"]

CONFORMANCE_SCHEMA = "acps-r-conformance/v0.1"


def _iso_datetime(value: datetime) -> str:
    """Render a datetime as UTC ISO-8601 with a ``Z`` suffix."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def serialize_value(value: Any) -> Any:
    """Recursively turn dataclasses, Enums and tuples into JSON-ready values."""
    if isinstance(value, Enum):
        return serialize_value(value.value)
    if isinstance(value, datetime):
        return _iso_datetime(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if is_dataclass(value) and not isinstance(value, type):
        return serialize_value(asdict(value))
    if isinstance(value, Mapping):
        return {
            key if isinstance(key, str) else str(key): serialize_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (tuple, list, set, frozenset)):
        return [serialize_value(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    return value


def observed_from_result(result: InvocationResult) -> dict:
    """Build the oracle ``observed`` snapshot from a gateway invocation result."""
    return {
        "allowed": bool(result.allowed),
        "reason_codes": [str(code) for code in result.reason_codes],
        "obligations": [str(item) for item in result.obligations],
        "effective_classes": [
            DataClass.from_value(item).value for item in result.effective_classes
        ],
    }


def case_from_observation(
    case_id: str,
    *,
    capability: Any,
    actor_state: Any,
    consent: Any,
    request: Any,
    now: datetime | str,
    observed: Mapping[str, Any],
) -> dict:
    """Build one ``acps-r-conformance/v0.1`` case from inputs plus observed output."""
    return {
        "case_id": case_id,
        "capability": serialize_value(capability),
        "actor_state": serialize_value(actor_state),
        "consent": serialize_value(consent),
        "request": serialize_value(request),
        "now": serialize_value(now),
        "observed": serialize_value(observed),
    }


def export_conformance_cases(cases: Iterable[Mapping[str, Any]], path: str | Path) -> None:
    """Write ``cases`` in the versioned conformance envelope to ``path``."""
    payload = {
        "schema": CONFORMANCE_SCHEMA,
        "cases": [serialize_value(case) for case in cases],
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
