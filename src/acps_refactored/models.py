"""ACPs-R v0.1 公开数据模型。

这些类型是三个本地重构项目与核心之间的稳定契约。字段语义见
`docs/architecture/acps-refactored.md` 与程序根 GLOSSARY.md。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class DataClass(str, Enum):
    """数据分级；rank 越大越敏感。"""

    PUBLIC = "public"
    INTERNAL = "internal"
    SENSITIVE_PERSONAL = "sensitive_personal"
    IMPORTANT_CORE = "important_core"

    @property
    def rank(self) -> int:
        return _DATA_CLASS_RANK[self]

    @classmethod
    def from_value(cls, value: "DataClass | str") -> "DataClass":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value))
        except ValueError as exc:  # pragma: no cover - 错误消息属于行为，测试会盖
            raise ValueError(f"unknown data class: {value!r}") from exc


_DATA_CLASS_RANK: dict[DataClass, int] = {
    DataClass.PUBLIC: 0,
    DataClass.INTERNAL: 1,
    DataClass.SENSITIVE_PERSONAL: 2,
    DataClass.IMPORTANT_CORE: 3,
}


class ActorState(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    PENDING = "pending"


@dataclass(frozen=True)
class Capability:
    """一条可被登记、可被策略检查的 ACS 能力。"""

    id: str
    title: str
    description: str = ""
    binding: str = "acps"  # "mcp" | "a2a" | "acps"
    input_fields: tuple[str, ...] | None = None  # None = 未声明字段约束
    allowed_purposes: tuple[str, ...] = ()
    max_data_class: DataClass = DataClass.INTERNAL
    allow_raw_sensitive: bool = False
    retention_days: int = 30


@dataclass(frozen=True)
class ConsentGrant:
    """目的、能力、级别、有效期绑定的最小同意凭据。"""

    consent_id: str
    subject: str
    grantee: str
    capability_ids: tuple[str, ...]
    purposes: tuple[str, ...]
    data_classes: tuple[DataClass, ...]
    allow_raw: bool = False
    expires_at: str | None = None  # ISO-8601；None 表示不过期
    revoked: bool = False
    issuer: str = ""


@dataclass(frozen=True)
class CapabilityRecord:
    """能力登记表里的一条记录：能力 + 归属智能体 + 接入点。"""

    capability: Capability
    agent_aic: str
    endpoint: str = ""
    active: bool = True


@dataclass(frozen=True)
class PolicyRequest:
    """一次拟进行的交互给策略引擎的输入（不依赖 gateway）。"""

    actor: str
    capability_id: str
    purpose: str
    declared_classes: tuple[DataClass, ...] = ()
    payload: Any = None
    consent_id: str | None = None
    trace_id: str = ""


@dataclass(frozen=True)
class PolicyDecision:
    """策略决定：允许/拒绝、理由码、义务、有效数据级别。"""

    allowed: bool
    reason_codes: tuple[str, ...] = ()
    obligations: tuple[str, ...] = ()
    effective_classes: tuple[DataClass, ...] = ()
    field_violations: tuple[str, ...] = ()


@dataclass
class InvocationResult:
    """网关一次调用的结果（含审计定位与转发后载荷）。"""

    allowed: bool
    reason_codes: list[str] = field(default_factory=list)
    obligations: list[str] = field(default_factory=list)
    forwarded_payload: Any = None
    result: Any = None
    trace_id: str = ""
    audit_seq: int | None = None
    effective_classes: tuple[DataClass, ...] = field(default_factory=tuple)
