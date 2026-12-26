"""ACPs-R v0.1 本地能力登记表（ACS-R）与参与者状态。

公开 API
--------
``LocalRegistry``
    - ``register(capability, agent_aic, endpoint="") -> CapabilityRecord``
    - ``get(capability_id) -> CapabilityRecord | None``
    - ``list() -> list[CapabilityRecord]``
    - ``discover(query="", *, purpose=None, max_data_class=None) -> list[CapabilityRecord]``
    - ``set_actor_state(aic, state) -> ActorState``
    - ``get_actor_state(aic) -> ActorState | None``

语义
----
* **重复登记同一 capability.id 采用覆盖（更新）语义**，不报错：MCP ``tools/list``
  重新同步时可直接用新声明刷新旧记录。记录整体替换（capability/agent_aic/endpoint）。
* ``list()`` / ``discover()`` 按登记顺序返回新列表；修改返回的列表不影响登记表。
* ``discover`` 的 ``query`` 对 ``id`` / ``title`` / ``description`` 做不区分大小写的
  子串匹配（空串匹配全部）；``purpose`` 过滤 ``capability.allowed_purposes``，
  空元组表示该能力不限目的；``max_data_class`` 接受 :class:`DataClass` 或字符串，
  只保留 ``capability.max_data_class.rank <= 给定值.rank`` 的能力。多个过滤条件为 AND。
* 参与者状态仅存在进程内：未登记的 aic 返回 ``None``，策略引擎据此按
  ``ACTOR_NOT_ACTIVE`` 拒绝（默认拒绝）。
"""

from __future__ import annotations

from .models import ActorState, Capability, CapabilityRecord, DataClass

__all__ = ["LocalRegistry"]


class LocalRegistry:
    """进程内能力登记表；v0.1 不做持久化与并发写入保证。"""

    def __init__(self) -> None:
        self._capabilities: dict[str, CapabilityRecord] = {}
        self._actors: dict[str, ActorState] = {}

    # ----------------------------------------------------------- 能力登记

    def register(
        self, capability: Capability, agent_aic: str, endpoint: str = ""
    ) -> CapabilityRecord:
        """登记（或以同 id 覆盖）一条能力，返回落表记录。"""
        record = CapabilityRecord(
            capability=capability, agent_aic=agent_aic, endpoint=endpoint
        )
        self._capabilities[capability.id] = record
        return record

    def get(self, capability_id: str) -> CapabilityRecord | None:
        """按 capability id 查找；不存在返回 ``None``。"""
        return self._capabilities.get(capability_id)

    def list(self) -> list[CapabilityRecord]:
        """按登记顺序列出全部记录（新列表）。"""
        return list(self._capabilities.values())

    def discover(
        self,
        query: str = "",
        *,
        purpose: str | None = None,
        max_data_class: DataClass | str | None = None,
    ) -> list[CapabilityRecord]:
        """按关键词、目的与数据级别上限发现能力（ADP 子集，多条件 AND）。"""
        needle = query.casefold()
        ceiling: DataClass | None = None
        if max_data_class is not None:
            ceiling = DataClass.from_value(max_data_class)

        matches: list[CapabilityRecord] = []
        for record in self._capabilities.values():
            capability = record.capability
            if needle:
                haystacks = (capability.id, capability.title, capability.description)
                if not any(needle in text.casefold() for text in haystacks):
                    continue
            allowed_purposes = tuple(capability.allowed_purposes or ())
            if purpose is not None and allowed_purposes and purpose not in allowed_purposes:
                continue
            if ceiling is not None:
                if DataClass.from_value(capability.max_data_class).rank > ceiling.rank:
                    continue
            matches.append(record)
        return matches

    # ----------------------------------------------------------- 参与者状态

    def set_actor_state(self, aic: str, state: ActorState | str) -> ActorState:
        """登记/更新参与者状态并返回规范化后的 :class:`ActorState`。"""
        if isinstance(state, ActorState):
            normalized = state
        else:
            try:
                normalized = ActorState(str(state).strip().lower())
            except ValueError as exc:
                raise ValueError(f"unknown actor state: {state!r}") from exc
        self._actors[aic] = normalized
        return normalized

    def get_actor_state(self, aic: str) -> ActorState | None:
        """返回参与者状态；未登记返回 ``None``（由策略按未激活拒绝）。"""
        return self._actors.get(aic)
