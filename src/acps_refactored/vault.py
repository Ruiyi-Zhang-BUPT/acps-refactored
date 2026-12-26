"""ACPs-R 受控保管库与可逆脱敏（v0.1）。

``Vault`` 把敏感原值加密后写入 JSON 状态文件，只向调用方返回随机 token
（``vt_<32 位小写十六进制>``）；只有构造时通过 ``allowed_purposes`` 显式授权目的才能
``reveal`` 原值。``allowed_purposes`` 不持久化：每次重开保管库都要重新声明授权，缺省
（空）为全部拒绝。

演示级密码边界（不用于生产）
----------------------------
- 默认 :class:`DemoSealedBox` 是标准库 + SM3 构造的演示级流加密与完整性标签，**不是**
  经审计的 AEAD/标准国密实现，不宣称生产密码安全。可通过 ``box=`` 注入自己的
  :class:`CryptoBox`（生产环境应接 KMS/HSM 等受管密钥）。
- 默认密钥由 ``secrets.token_bytes(32)`` 生成，保存在同目录的 ``<状态文件>.key``
  （权限尽力 0600）。密钥与密文同机同目录：能读该目录的人两者都能读到，因此这只能
  避免原值明文出现在状态/审计文件里、挡住随手查看，不能抵御拥有文件系统读权限的
  攻击者。密钥文件丢失后已存记录无法还原。
- 状态文件没有整体 MAC：默认实现的标签保护密文完整性，且密文内绑定 token（防止把
  一条记录的密文挪到另一 token 下），但记录被整条删除、token 被替换/重放不在 v0.1
  防护范围内。多个并发写入者不在 v0.1 范围内；同一实例内用锁串行化。

状态文件（JSON，权限尽力 0600）::

    {"version": 1, "records": {"vt_...": {"actor": "app", "ciphertext": "<base64>",
     "created_at": "2026-01-02T03:04:05Z", "purpose": "reid"}}}

审计（传入 ``ledger`` 时）
------------------------
- ``protect`` 成功追加 ``event_type="vault.protect"``、``decision="allow"``；
- 每次 ``reveal`` 调用都追加一条 ``event_type="vault.reveal"``：成功为
  ``decision="allow"``，未授权目的/未知 token/解密失败为 ``decision="deny"`` 并写
  ``reasons``（``VAULT_PURPOSE_NOT_ALLOWED``、``VAULT_UNKNOWN_TOKEN``、
  ``VAULT_DECRYPT_FAILED``，见 :data:`acps_refactored.reasons.VAULT_REASON_CODES`）；
- 事件字段为 ``event_type``（``vault.protect`` / ``vault.reveal``）、``actor``、
  ``purpose``、``token_digest = SM3(token)``、``decision``、``reasons``；不写
  ``capability_id``，不写原值，也不写原始 token。
"""

from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import tempfile
import threading
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import AuditLedger
from .crypto import canonical_json, sm3_hex
from .errors import VaultAccessDenied, VaultError
from .reasons import (
    VAULT_DECRYPT_FAILED,
    VAULT_PURPOSE_NOT_ALLOWED,
    VAULT_UNKNOWN_TOKEN,
)

__all__ = ["CryptoBox", "DemoSealedBox", "Vault"]

_STATE_VERSION = 1
_KEY_BYTES = 32
_TOKEN_BYTES = 16
_BLOCK_LEN = 32
_NONCE_LEN = 16
_TAG_LEN = 32
_MAGIC = b"DSB1"

# --------------------------------------------------------------------------- CryptoBox


class CryptoBox(ABC):
    """可替换的对称加密接口。

    实现必须满足：``encrypt(data)`` 返回自包含、可落盘的密文 blob（随机数/标签等随
    blob 一起保存）；``decrypt(blob)`` 校验完整性并还原 ``data``，blob 被篡改、截断
    或密钥不对时抛出 :class:`VaultError`（或子类）。``Vault`` 只依赖这两个方法，不
    依赖任何具体算法。
    """

    @abstractmethod
    def encrypt(self, data: bytes) -> bytes:
        """加密 ``data``，返回自包含的密文 blob。"""

    @abstractmethod
    def decrypt(self, blob: bytes) -> bytes:
        """校验并解密 ``encrypt`` 返回的 blob；失败抛 :class:`VaultError`。"""


def _sm3(data: bytes) -> bytes:
    """返回 SM3 原始 32 字节摘要；SM3 不可用时由 ``sm3_hex`` 显式抛错。"""
    return bytes.fromhex(sm3_hex(data))


def _as_bytes(value: bytes | bytearray | memoryview, name: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes")


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """用 ``SM3(enc_key || nonce || counter_be64)`` 生成的密钥流 XOR ``data``。"""
    output = bytearray(len(data))
    blocks = (len(data) + _BLOCK_LEN - 1) // _BLOCK_LEN
    for block_index in range(blocks):
        mask = _sm3(enc_key + nonce + block_index.to_bytes(8, "big"))
        start = block_index * _BLOCK_LEN
        chunk = data[start : start + _BLOCK_LEN]
        for offset, byte in enumerate(chunk):
            output[start + offset] = byte ^ mask[offset]
    return bytes(output)


def _auth_tag(mac_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return _sm3(mac_key + _MAGIC + nonce + ciphertext)


class DemoSealedBox(CryptoBox):
    """演示级、不用于生产的密封盒：SM3 计数器流加密 + 完整性标签。

    **演示级，不用于生产。** 这是用标准库 ``os.urandom`` 与 SM3 直接拼出的演示实现：
    不是标准 AEAD/国密算法实现，未做侧信道防护，密钥派生也仅为简单域分离摘要。
    它只用于本地 v0.1 demo 与测试，生产环境请换成经审计的 :class:`CryptoBox`
    （如 KMS/HSM 支持的 SM4-GCM 等）。

    blob 布局::

        b"DSB1" || nonce(16B) || ciphertext(len(data)) || tag(32B)

    - 密钥流块 ``i``：``SM3(enc_key || nonce || i.to_bytes(8, "big"))``，与明文 XOR；
    - 标签：``SM3(mac_key || b"DSB1" || nonce || ciphertext)``；
    - ``enc_key = SM3(b"acps-refactored/demo-sealed-box/enc\\x00" || secret)``，
      ``mac_key = SM3(b"acps-refactored/demo-sealed-box/mac\\x00" || secret)``；
    - 每次加密使用新随机 nonce，因此同一明文两次加密得到不同 blob。
    """

    def __init__(self, secret: bytes | str) -> None:
        if isinstance(secret, str):
            secret_bytes = secret.encode("utf-8")
        elif isinstance(secret, (bytes, bytearray, memoryview)):
            secret_bytes = bytes(secret)
        else:
            raise TypeError("DemoSealedBox secret must be bytes or str")
        if not secret_bytes:
            raise ValueError("DemoSealedBox secret must not be empty")
        self._enc_key = _sm3(b"acps-refactored/demo-sealed-box/enc\x00" + secret_bytes)
        self._mac_key = _sm3(b"acps-refactored/demo-sealed-box/mac\x00" + secret_bytes)

    def encrypt(self, data: bytes) -> bytes:
        payload = _as_bytes(data, "data")
        nonce = os.urandom(_NONCE_LEN)
        ciphertext = _xor_keystream(payload, self._enc_key, nonce)
        tag = _auth_tag(self._mac_key, nonce, ciphertext)
        return _MAGIC + nonce + ciphertext + tag

    def decrypt(self, blob: bytes) -> bytes:
        raw = _as_bytes(blob, "blob")
        minimum = len(_MAGIC) + _NONCE_LEN + _TAG_LEN
        if len(raw) < minimum or not raw.startswith(_MAGIC):
            raise VaultError("sealed blob is malformed or truncated")
        nonce_start = len(_MAGIC)
        nonce = raw[nonce_start : nonce_start + _NONCE_LEN]
        ciphertext = raw[nonce_start + _NONCE_LEN : -_TAG_LEN]
        tag = raw[-_TAG_LEN:]
        expected = _auth_tag(self._mac_key, nonce, ciphertext)
        if not hmac.compare_digest(tag, expected):
            raise VaultError("sealed blob failed integrity check")
        return _xor_keystream(ciphertext, self._enc_key, nonce)


# --------------------------------------------------------------------------- helpers


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_text(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str")
    if not value:
        raise ValueError(f"{name} must not be empty")
    return value


def _normalize_allowed_purposes(allowed_purposes: Iterable[str]) -> frozenset[str]:
    if allowed_purposes is None:
        raise TypeError("allowed_purposes must be an iterable of strings")
    purposes = (allowed_purposes,) if isinstance(allowed_purposes, str) else tuple(allowed_purposes)
    normalized: set[str] = set()
    for purpose in purposes:
        if not isinstance(purpose, str):
            raise TypeError("allowed_purposes must contain only strings")
        if not purpose:
            raise ValueError("allowed_purposes must not contain an empty purpose")
        normalized.add(purpose)
    return frozenset(normalized)


def _key_file_for(state_path: Path) -> Path:
    return Path(str(state_path) + ".key")


def _read_key_file(path: Path) -> bytes:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise VaultError(f"vault key file is unreadable: {path.name}") from exc
    try:
        key = bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        raise VaultError("vault key file is corrupt") from exc
    if len(key) != _KEY_BYTES:
        raise VaultError("vault key file has the wrong length")
    return key


def _create_key_file(path: Path) -> bytes:
    key = secrets.token_bytes(_KEY_BYTES)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return _read_key_file(path)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key.hex().encode("ascii") + b"\n")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:  # 权限收紧是尽力而为（例如不支持 chmod 的文件系统）
        pass
    return key


# --------------------------------------------------------------------------- Vault


class Vault:
    """受控保管库：密文存储原值、按授权目的还原、每次还原留痕。

    参数
    ----
    path:
        JSON 状态文件路径；不存在（或为空文件）时新建，存在时加载。父目录自动创建。
    box:
        加密实现；缺省用 :class:`DemoSealedBox`。缺省时随机密钥存放在同目录
        ``<path>.key``；显式传入 ``box`` 时不创建也不读取该密钥文件，重开时须传同一个
        ``box``（或能解开同一密文的实现）。
    ledger:
        可选 :class:`AuditLedger`；传入时 ``protect``/``reveal`` 追加审计事件。
    allowed_purposes:
        允许还原的目的集合；缺省为空 = 全部拒绝。不会持久化，重开时须重新传入。
        也接受单个字符串（视为一个目的，而不是逐字符拆分）。
    actor:
        本 Vault 实例的标签，可通过 :attr:`actor` 读取；不改变 ``protect``/``reveal``
        审计事件里显式传入的 ``actor``（``protect`` 缺省为 ``"app"``）。
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        box: CryptoBox | None = None,
        ledger: AuditLedger | None = None,
        allowed_purposes: Iterable[str] = (),
        actor: str = "vault",
    ) -> None:
        self._path = Path(path)
        self._actor = _check_text(actor, "actor")
        self._allowed = _normalize_allowed_purposes(allowed_purposes)
        self._ledger = ledger
        self._lock = threading.RLock()

        self._path.parent.mkdir(parents=True, exist_ok=True)
        loaded = self._load_records()
        if loaded is not None:
            # 重开既有状态文件时也尽力收紧到 0600（与新建/保存路径的承诺一致）。
            try:
                os.chmod(self._path, 0o600)
            except OSError:  # 权限收紧是尽力而为（例如不支持 chmod 的文件系统）
                pass
        records: dict[str, dict[str, Any]] = loaded if loaded is not None else {}

        if box is None:
            key_path = _key_file_for(self._path)
            if key_path.exists():
                key = _read_key_file(key_path)
            elif records:
                raise VaultError(
                    "vault key file is missing; a vault sealed with an injected CryptoBox "
                    "must be reopened with that box"
                )
            else:
                key = _create_key_file(key_path)
            self._box: CryptoBox = DemoSealedBox(key)
        else:
            has_encrypt = callable(getattr(box, "encrypt", None))
            has_decrypt = callable(getattr(box, "decrypt", None))
            if not (has_encrypt and has_decrypt):
                raise TypeError("box must provide encrypt(data) and decrypt(blob)")
            self._box = box

        self._records = records
        if loaded is None:
            self._save_state(self._records)

    # ------------------------------------------------------------------ 只读属性

    @property
    def path(self) -> Path:
        """状态文件路径。"""
        return self._path

    @property
    def allowed_purposes(self) -> frozenset[str]:
        """构造时授权的目的集合（只读快照）。"""
        return self._allowed

    @property
    def actor(self) -> str:
        """构造时传入的 Vault 实例标签。"""
        return self._actor

    # ------------------------------------------------------------------ 公开操作

    def protect(self, value: str, *, purpose: str = "reid", actor: str = "app") -> str:
        """加密 ``value`` 存档并返回随机 token（``vt_<32 hex>``，不含原值）。

        同一原值可重复 protect，各自得到不同 token（不做去重）。``purpose``/``actor``
        作为元数据存入记录，并写入 ``vault.protect`` 审计事件（若有 ledger）。
        """
        if not isinstance(value, str):
            raise TypeError("value must be a str")
        _check_text(purpose, "purpose")
        _check_text(actor, "actor")
        with self._lock:
            token = self._new_token()
            sealed = self._encrypt_record(token, value)
            record = {
                "purpose": purpose,
                "actor": actor,
                "created_at": _utc_now(),
                "ciphertext": base64.b64encode(sealed).decode("ascii"),
            }
            new_records = dict(self._records)
            new_records[token] = record
            self._save_state(new_records)
            self._records = new_records
            self._append_audit(
                event_type="vault.protect",
                actor=actor,
                purpose=purpose,
                token=token,
                decision="allow",
                reasons=[],
            )
        return token

    def reveal(self, token: str, *, purpose: str, actor: str) -> str:
        """在授权目的下还原 token 对应的原值，并为每次尝试写审计。

        - ``purpose`` 不在 ``allowed_purposes`` 中：先写 ``deny`` 审计，再抛
          :class:`VaultAccessDenied`（在查找 token 之前，避免用目的错误探测 token 是否存在）；
        - 未知 token：写 ``deny`` 审计后抛 :class:`VaultError`；
        - 解密/完整性校验失败：写 ``deny`` 审计后抛 :class:`VaultError`；
        - 成功：写 ``allow`` 审计（``actor``、``purpose``、``token_digest``）后返回原值。
        """
        if not isinstance(token, str):
            raise TypeError("token must be a str")
        _check_text(purpose, "purpose")
        _check_text(actor, "actor")
        with self._lock:
            if purpose not in self._allowed:
                self._audit_reveal(
                    actor=actor,
                    purpose=purpose,
                    token=token,
                    decision="deny",
                    reasons=[VAULT_PURPOSE_NOT_ALLOWED],
                )
                raise VaultAccessDenied(
                    f"purpose {purpose!r} is not authorized to reveal from this vault"
                )
            record = self._records.get(token)
            if record is None:
                self._audit_reveal(
                    actor=actor,
                    purpose=purpose,
                    token=token,
                    decision="deny",
                    reasons=[VAULT_UNKNOWN_TOKEN],
                )
                raise VaultError("unknown vault token")
            try:
                value = self._decrypt_record(token, record)
            except VaultError:
                self._audit_reveal(
                    actor=actor,
                    purpose=purpose,
                    token=token,
                    decision="deny",
                    reasons=[VAULT_DECRYPT_FAILED],
                )
                raise
            self._audit_reveal(
                actor=actor,
                purpose=purpose,
                token=token,
                decision="allow",
                reasons=[],
            )
            return value

    # ------------------------------------------------------------------ 内部实现

    def _new_token(self) -> str:
        while True:
            token = "vt_" + secrets.token_hex(_TOKEN_BYTES)
            if token not in self._records:
                return token

    def _encrypt_record(self, token: str, value: str) -> bytes:
        # 把 token 绑进密文，防止把一条记录的密文挪到另一 token 下。
        envelope = canonical_json({"token": token, "value": value}).encode("utf-8")
        try:
            blob = self._box.encrypt(envelope)
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError("vault encryption failed") from exc
        if not isinstance(blob, (bytes, bytearray, memoryview)):
            raise VaultError("CryptoBox.encrypt must return bytes")
        return bytes(blob)

    def _decrypt_record(self, token: str, record: Mapping[str, Any]) -> str:
        ciphertext = record.get("ciphertext")
        if not isinstance(ciphertext, str):
            raise VaultError("vault record is missing its ciphertext")
        try:
            blob = base64.b64decode(ciphertext, validate=True)
        except (ValueError, TypeError) as exc:
            raise VaultError("vault record ciphertext is not valid base64") from exc
        try:
            plaintext = self._box.decrypt(blob)
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError("vault record could not be decrypted") from exc
        if not isinstance(plaintext, (bytes, bytearray, memoryview)):
            raise VaultError("CryptoBox.decrypt must return bytes")
        try:
            envelope = json.loads(bytes(plaintext).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultError("vault record payload is corrupt") from exc
        if (
            not isinstance(envelope, dict)
            or envelope.get("token") != token
            or not isinstance(envelope.get("value"), str)
        ):
            raise VaultError("vault record failed its token binding check")
        return envelope["value"]

    def _append_audit(
        self,
        *,
        event_type: str,
        actor: str,
        purpose: str,
        token: str,
        decision: str,
        reasons: list[str],
    ) -> Any:
        if self._ledger is None:
            return None
        event: dict[str, Any] = {
            "event_type": event_type,
            "actor": actor,
            "purpose": purpose,
            "token_digest": sm3_hex(token),
            "decision": decision,
            "reasons": list(reasons),
        }
        return self._ledger.append(event)

    def _audit_reveal(
        self,
        *,
        actor: str,
        purpose: str,
        token: str,
        decision: str,
        reasons: list[str],
    ) -> Any:
        """写一条 ``vault.reveal`` 审计事件（成功与各类拒绝共用）。"""
        return self._append_audit(
            event_type="vault.reveal",
            actor=actor,
            purpose=purpose,
            token=token,
            decision=decision,
            reasons=reasons,
        )

    def _load_records(self) -> dict[str, dict[str, Any]] | None:
        try:
            raw = self._path.read_bytes()
        except FileNotFoundError:
            return None
        if not raw.strip():
            return None
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultError(f"vault state is not valid JSON: {self._path.name}") from exc
        if not isinstance(document, dict):
            raise VaultError("vault state must be a JSON object")
        version = document.get("version")
        if type(version) is not int or version != _STATE_VERSION:
            raise VaultError("vault state has an unsupported version")
        records = document.get("records")
        if not isinstance(records, dict):
            raise VaultError("vault state is missing its records object")
        normalized: dict[str, dict[str, Any]] = {}
        for token, record in records.items():
            if not isinstance(token, str) or not token or not isinstance(record, dict):
                raise VaultError("vault state contains a malformed record")
            if not isinstance(record.get("ciphertext"), str):
                raise VaultError("vault state record is missing its ciphertext")
            normalized[token] = dict(record)
        return normalized

    def _save_state(self, records: Mapping[str, Mapping[str, Any]]) -> None:
        document = {
            "version": _STATE_VERSION,
            "records": {token: dict(record) for token, record in records.items()},
        }
        payload = (canonical_json(document) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self._path.name}.", suffix=".tmp", dir=self._path.parent
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:
                    pass
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            os.replace(tmp_name, self._path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        try:
            os.chmod(self._path, 0o600)
        except OSError:  # 权限收紧是尽力而为
            pass
