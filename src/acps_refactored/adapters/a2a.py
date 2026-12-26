"""ACPs-R v0.1 A2A Binding（Agent Card ``skills[]`` → ACS 能力；进程内 SendMessage stub）。

字段对齐 A2A v1.0.0 公开 Agent Card：

* ``AgentCard``：``name``、``description``、``version``、``supportedInterfaces[]``
  （``url`` / ``protocolBinding`` / ``protocolVersion``）、``capabilities``、
  ``defaultInputModes``、``defaultOutputModes``、``skills[]``；
* ``AgentSkill``：``id``、``name``、``description``（``tags`` / ``examples`` /
  ``inputModes`` / ``outputModes`` 等原样保留，适配器忽略未知额外键）；
* ``Message``：``messageId``、可选 ``contextId`` / ``taskId``、``role``
  （``ROLE_USER`` / ``ROLE_AGENT``）、``parts[]``；每个 part 为
  ``text`` / ``raw`` / ``url`` / ``data`` 之一（可带 ``mediaType`` / ``metadata``）。

公开 API
--------
``capabilities_from_agent_card(card, agent_aic, *, allowed_purposes=("research",), max_data_class=DataClass.SENSITIVE_PERSONAL, allow_raw_sensitive=False, retention_days=30) -> list[Capability]``
    - 每个 skill 生成一条能力：``id = skill["id"]``、``title = skill.get("name") or id``、
      ``description = skill.get("description", "")``、``binding = "a2a"``、
      ``input_fields = None``（A2A skill 没有 JSON Schema，不声明字段白名单）；
    - ``skills`` 缺失或为空 → ``[]``；``card`` 不是 mapping → ``TypeError``；
      skill 缺 ``id``（或 id 为空/非字符串）→ ``ValueError``。

``A2AAgentStub(agent_aic, name, description, skills, *, url="http://127.0.0.1:9000/a2a", version="1.0.0", handler=None)``
    - ``agent_card() -> dict``：返回 A2A 1.0.0 形状的 Agent Card 深拷贝；
    - ``send_message(message) -> dict``：校验 ``message`` 为 dict、``role`` 为
      ``ROLE_USER``/``ROLE_AGENT``、``parts`` 为非空 list 且每个 part 是带
      ``text``/``raw``/``url``/``data`` 之一的 dict；通过后记录
      ``calls.append(deepcopy(message))`` 并调用可选 ``handler(message)``，
      默认返回确定性的 ``{"kind": "message", "messageId": <uuid>, "role":
      "ROLE_AGENT", "parts": [{"text": "ack"}]}``；非法消息抛 ``ValueError``
      且不记录调用。
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from typing import Any

from ..models import Capability, DataClass

__all__ = ["capabilities_from_agent_card", "A2AAgentStub"]

_PART_KEYS = ("text", "raw", "url", "data")
_ROLES = ("ROLE_USER", "ROLE_AGENT")


def _skill_title(skill: Mapping[str, Any], skill_id: str) -> str:
    name = skill.get("name")
    if isinstance(name, str) and name:
        return name
    return skill_id


def capabilities_from_agent_card(
    card: dict,
    agent_aic: str,
    *,
    allowed_purposes: tuple[str, ...] | list[str] = ("research",),
    max_data_class: DataClass | str = DataClass.SENSITIVE_PERSONAL,
    allow_raw_sensitive: bool = False,
    retention_days: int = 30,
) -> list[Capability]:
    """把 A2A ``AgentCard.skills[]`` 映射为 ACS 能力声明列表（保持输入顺序）。"""
    if not isinstance(card, Mapping):
        raise TypeError("A2A Agent Card must be a mapping")

    raw_skills = card.get("skills")
    if raw_skills is None:
        return []
    if not isinstance(raw_skills, Sequence) or isinstance(raw_skills, (str, bytes)):
        return []

    capabilities: list[Capability] = []
    for skill in raw_skills:
        if not isinstance(skill, Mapping):
            raise TypeError("each A2A skill must be a mapping")
        skill_id = skill.get("id")
        if not isinstance(skill_id, str) or not skill_id:
            raise ValueError("each A2A skill requires a non-empty string 'id'")
        description = skill.get("description", "")
        capabilities.append(
            Capability(
                id=skill_id,
                title=_skill_title(skill, skill_id),
                description=description if isinstance(description, str) else "",
                binding="a2a",
                input_fields=None,
                allowed_purposes=tuple(allowed_purposes or ()),
                max_data_class=DataClass.from_value(max_data_class),
                allow_raw_sensitive=bool(allow_raw_sensitive),
                retention_days=int(retention_days),
            )
        )
    return capabilities


def _validate_message(message: Any) -> None:
    if not isinstance(message, Mapping):
        raise ValueError("A2A message must be a dict")
    role = message.get("role")
    if not isinstance(role, str) or role not in _ROLES:
        raise ValueError("A2A message requires role ROLE_USER or ROLE_AGENT")
    parts = message.get("parts")
    if not isinstance(parts, list) or not parts:
        raise ValueError("A2A message requires a non-empty 'parts' list")
    for part in parts:
        if not isinstance(part, Mapping) or not any(key in part for key in _PART_KEYS):
            raise ValueError("each A2A part must be a dict with text/raw/url/data")


class A2AAgentStub:
    """无外网的进程内 A2A 下游，字段对齐 A2A v1.0.0 Agent Card / Message。"""

    def __init__(
        self,
        agent_aic: str,
        name: str,
        description: str,
        skills: list[dict],
        *,
        url: str = "http://127.0.0.1:9000/a2a",
        version: str = "1.0.0",
        handler: Callable[[dict], Any] | None = None,
    ) -> None:
        self.agent_aic = agent_aic
        self.name = name
        self.description = description
        self.skills: list[dict] = deepcopy(list(skills or []))
        for skill in self.skills:
            if not isinstance(skill, Mapping):
                raise TypeError("each A2A skill must be a mapping")
            skill_id = skill.get("id")
            if not isinstance(skill_id, str) or not skill_id:
                raise ValueError("each A2A skill requires a non-empty string 'id'")
        self.url = url
        self.version = version
        self._handler = handler
        self.calls: list[dict] = []

    def agent_card(self) -> dict:
        """返回 A2A 1.0.0 形状的 Agent Card 深拷贝（调用方修改不影响 stub）。"""
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "supportedInterfaces": [
                {
                    "url": self.url,
                    "protocolBinding": "JSONRPC",
                    "protocolVersion": "1.0",
                }
            ],
            "capabilities": {
                "streaming": False,
                "pushNotifications": False,
                "extendedAgentCard": False,
            },
            "defaultInputModes": ["text/plain", "application/json"],
            "defaultOutputModes": ["text/plain", "application/json"],
            "skills": deepcopy(self.skills),
        }

    def send_message(self, message: dict) -> dict:
        """校验并记录一次 SendMessage；非法消息抛 ``ValueError`` 且不记录。"""
        _validate_message(message)
        self.calls.append(deepcopy(dict(message)))
        if self._handler is not None:
            return self._handler(deepcopy(dict(message)))
        return {
            "kind": "message",
            "messageId": str(uuid.uuid4()),
            "role": "ROLE_AGENT",
            "parts": [{"text": "ack"}],
        }
