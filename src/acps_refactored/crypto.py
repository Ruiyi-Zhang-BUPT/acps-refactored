"""ACPs-R 公开密码学小工具。

v0.1 的摘要算法固定为 SM3（国密，GB/T 32905-2016），通过 ``hashlib`` 调用 OpenSSL
提供的新增摘要实现。若运行环境没有 SM3，必须显式失败，不得静默改用 SHA-256 等替代算法。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .errors import CryptoUnavailableError


def sm3_hex(data: bytes | str) -> str:
    """返回 ``data`` 的 SM3 摘要（小写十六进制，64 字符）。

    ``str`` 按 UTF-8 编码后参与摘要。SM3 不可用时抛出
    :class:`CryptoUnavailableError`，消息带有 ``CRYPTO_UNAVAILABLE`` 标识。
    """
    if isinstance(data, str):
        payload = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray, memoryview)):
        payload = bytes(data)
    else:
        raise TypeError("sm3_hex data must be bytes or str")

    try:
        digest = hashlib.new("sm3", payload)
    except ValueError as exc:  # OpenSSL 未提供 SM3 时 hashlib 抛 ValueError
        raise CryptoUnavailableError(
            "CRYPTO_UNAVAILABLE: SM3 is not available in this Python/OpenSSL runtime"
        ) from exc
    return digest.hexdigest()


def canonical_json(obj: Any) -> str:
    """返回确定性的 JSON 文本：键排序、UTF-8 原文（不转义非 ASCII）、无多余空白。

    用于审计哈希链等需要跨进程/跨语言稳定复现同一字节序列的场合。
    """
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
