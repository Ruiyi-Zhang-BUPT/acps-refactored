"""ACPs-R 审计哈希链账本（v0.1）。

每条事件作为一行 JSON 追加到本地文件，形成可核验的哈希链::

    hash = SM3(prev_hash + "\\n" + canonical_json(record_without_hash))

其中 ``record_without_hash`` 是含 ``seq``、``prev_hash``、``ts`` 及所有额外字段的完整记录
（仅去掉 ``hash``）；首条记录的 ``prev_hash`` 为 64 个 ``0``（创世摘要）。

边界（见 ADR-0004）：

- 账本不强制事件 schema，也不禁止写入原始敏感值；调用方应只写载荷摘要、分级与决定。
- 本地哈希链不是防拥有写权限对手的完整方案：重写整条链、截掉尾部记录都无法仅靠
  ``verify()`` 发现，生产还需要独立存储、签名锚定与远端见证。
- 单个账本实例按追加顺序维护 ``seq``/``prev_hash``；同一文件的并发写入者不在 v0.1 范围内。
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import canonical_json, sm3_hex

__all__ = ["AuditLedger", "GENESIS_PREV_HASH", "verify_ledger_file"]

GENESIS_PREV_HASH = "0" * 64
"""创世记录的 ``prev_hash``。"""

_ENVELOPE_FIELDS = ("seq", "prev_hash", "hash")


def _utc_now_iso() -> str:
    """返回形如 ``2026-01-02T03:04:05Z`` 的 UTC 时间戳（秒精度）。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_record(record_without_hash: Mapping[str, Any], prev_hash: str) -> str:
    """按公开定义计算 ``record_without_hash`` 的链摘要。"""
    return sm3_hex(prev_hash + "\n" + canonical_json(dict(record_without_hash)))


def _verify_non_empty_lines(lines: list[bytes]) -> tuple[bool, int, int | None]:
    """按公开定义核验非空行；返回 ``(ok, count, first_bad_seq)``。"""
    count = len(lines)
    prev_hash = GENESIS_PREV_HASH
    for position, raw_line in enumerate(lines, start=1):
        try:
            record = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, count, position
        if not isinstance(record, dict):
            return False, count, position
        seq = record.get("seq")
        stored_prev_hash = record.get("prev_hash")
        stored_hash = record.get("hash")
        if (
            type(seq) is not int
            or seq != position
            or stored_prev_hash != prev_hash
            or not isinstance(stored_hash, str)
        ):
            return False, count, position
        body = {key: value for key, value in record.items() if key != "hash"}
        if stored_hash != _hash_record(body, prev_hash):
            return False, count, position
        prev_hash = stored_hash
    return True, count, None


def verify_ledger_file(path: str | os.PathLike[str]) -> tuple[bool, int, int | None]:
    """只读核验 JSONL 审计账本文件，返回 ``(ok, count, first_bad_seq)``。

    判定语义与 :meth:`AuditLedger.verify` 相同，但只读取文件：不创建文件、不要求
    写权限、也不尝试 ``chmod``，因此对只读（如 ``0444``）账本/介质同样可用。
    文件不存在或为空视为空账本 ``(True, 0, None)``；读文件失败时 ``OSError`` 原样
    抛出（CLI 会将其报告为核验失败）。
    """
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return True, 0, None
    lines = [line for line in raw.split(b"\n") if line.strip()]
    return _verify_non_empty_lines(lines)


class AuditLedger:
    """追加式 JSONL 审计账本。

    构造时创建父目录与账本文件（新建文件权限尽可能为 ``0600``）。若文件已有记录，
    首次追加前会从最后一条记录读出 ``seq`` 与 ``hash`` 续链，旧记录原样保留。

    ``verify()`` 与 ``trace()``/``records()`` 每次都重新读盘，不信任内存状态。
    仅核验已有账本、且不要求写权限时，用模块级只读函数
    :func:`verify_ledger_file`（它不会创建文件或改权限）。
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._seq: int | None = None
        self._prev_hash: str | None = None
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_file()

    @property
    def path(self) -> Path:
        """账本文件路径。"""
        return self._path

    # ------------------------------------------------------------------ 写

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """追加一条事件并返回落盘的完整记录。

        - ``seq`` 从 1 递增；``prev_hash`` 为首条 ``"0"*64``，否则为上一条 ``hash``；
        - ``hash`` 按 ``SM3(prev_hash + "\\n" + canonical_json(record_without_hash))`` 计算；
        - 未提供 ``ts`` 时填入 UTC ISO 时间 ``YYYY-MM-DDTHH:MM:SSZ``；
        - ``seq``/``prev_hash``/``hash`` 由账本赋值，调用方误传的值会被覆盖；
        - 其余字段（``trace_id``、``event_type``、``actor``、``capability_id``、``decision``、
          ``reasons``、``data_classes``、``payload_digest`` 及任意扩展字段）原样保留并参与摘要。

        不修改调用方传入的 ``event``。写入失败时不推进内存中的链状态。
        """
        if not isinstance(event, Mapping):
            raise TypeError("audit event must be a mapping")
        with self._lock:
            self._load_tail_if_needed()
            assert self._seq is not None and self._prev_hash is not None
            seq = self._seq + 1
            prev_hash = self._prev_hash

            body = {key: value for key, value in event.items() if key not in _ENVELOPE_FIELDS}
            if "ts" not in body:
                body["ts"] = _utc_now_iso()
            body["seq"] = seq
            body["prev_hash"] = prev_hash
            digest = _hash_record(body, prev_hash)
            record = {**body, "hash": digest}

            line = canonical_json(record) + "\n"
            with self._path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:  # 某些文件系统不支持 fsync；数据已 flush
                    pass

            self._seq = seq
            self._prev_hash = digest
            return record

    # ------------------------------------------------------------------ 读

    def verify(self) -> tuple[bool, int, int | None]:
        """从第一行重算整条链并返回 ``(ok, count, first_bad_seq)``。

        - 空文件或文件不存在：``(True, 0, None)``；
        - 全部有效：``(True, count, None)``；
        - 首个坏记录处：``(False, count, first_bad_seq)``。

        ``count`` 是文件中非空行的总数（整账本大小），校验失败时也照常统计。
        ``first_bad_seq`` 是首个校验失败的 1-based 记录位置（即该位置应有的 ``seq``）：
        JSON 损坏、不是对象、``seq`` 不连续、``prev_hash`` 不衔接或 ``hash`` 不匹配都算失败。
        尾记录被整行截掉属于本地哈希链的固有盲区，需靠外部锚定发现。
        """
        return _verify_non_empty_lines(self._non_empty_lines())

    def trace(self, trace_id: str) -> list[dict[str, Any]]:
        """返回 ``trace_id`` 相同的全部记录，按 ``seq`` 升序（无匹配返回 ``[]``）。"""
        matches = [record for record in self.records() if record.get("trace_id") == trace_id]
        return sorted(
            matches,
            key=lambda record: record["seq"] if type(record.get("seq")) is int else float("inf"),
        )

    def records(self) -> Iterator[dict[str, Any]]:
        """按文件顺序只读遍历记录（每次调用重新读盘，返回新解析的对象）。

        空行被忽略；遇到无法解析为 JSON 对象的行会抛出 ``ValueError``（带行号），
        不会静默跳过损坏的审计数据。
        """
        for position, raw_line in enumerate(self._non_empty_lines(), start=1):
            try:
                record = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"audit ledger line {position} is not valid JSON: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"audit ledger line {position} is not a JSON object")
            yield record

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return self.records()

    # ------------------------------------------------------------- 内部工具

    def _ensure_file(self) -> None:
        """创建（或打开）账本文件，尽量收紧到 0600。"""
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.close(fd)
        try:
            os.chmod(self._path, 0o600)
        except OSError:  # 权限收紧是尽力而为（例如不支持 chmod 的文件系统）
            pass

    def _non_empty_lines(self) -> list[bytes]:
        """读出全部非空行（文件不存在视为空）。"""
        try:
            raw = self._path.read_bytes()
        except FileNotFoundError:
            return []
        return [line for line in raw.split(b"\n") if line.strip()]

    def _load_tail_if_needed(self) -> None:
        if self._seq is not None and self._prev_hash is not None:
            return
        lines = self._non_empty_lines()
        if not lines:
            self._seq, self._prev_hash = 0, GENESIS_PREV_HASH
            return
        try:
            record = json.loads(lines[-1].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot continue audit ledger: last record is not valid JSON: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError("cannot continue audit ledger: last record is not a JSON object")
        seq = record.get("seq")
        tail_hash = record.get("hash")
        if type(seq) is not int or seq < 1 or not isinstance(tail_hash, str):
            raise ValueError("cannot continue audit ledger: last record lacks a valid seq/hash")
        self._seq, self._prev_hash = seq, tail_hash
