"""ACPs-R 智能体身份码（AIC）编解码。

严格按 ACPs-spec-AIC v02.02 第 4 节实现：

- 数据码 9 段：``1.2.156.3088.<version>.<arsp>.<provider>.<agent>.<instance>``；
- 校验码 = Base36(CRC-16/CCITT-FALSE(ASCII(大写数据码) + salt 字节))，左侧补零到 4 位；
- 校验码是完整 AIC 的第 10 段，字母大小写不敏感。

salt 由 ARSP 维护，长度不少于 2 字节；接受原始 ``bytes`` 或十六进制字符串
（可带 ``0x`` 前缀，如规范示例 ``0x1234``）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import AICError

AIC_PREFIX = "1.2.156.3088"

_BASE36_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# name -> (min_len, max_len, allow_all_zero)
_SEGMENT_RULES: dict[str, tuple[int, int, bool]] = {
    "version": (1, 1, False),   # 1 ～ Z
    "arsp": (1, 6, False),      # 1 ～ ZZZZZZ
    "provider": (1, 6, False),  # 1 ～ ZZZZZZ
    "agent": (1, 9, False),     # 1 ～ ZZZZZZZZZ
    "instance": (1, 9, True),   # 0 ～ ZZZZZZZZZ（注册对象为智能体本体时取 0）
}


@dataclass(frozen=True)
class AIC:
    """已通过校验的 AIC 各段（字母规范化为大写）。"""

    version: str
    arsp: str
    provider: str
    agent: str
    instance: str
    checksum: str

    @property
    def data_code(self) -> str:
        """前 9 段数据码（不含校验码）。"""
        return ".".join(
            (AIC_PREFIX, self.version, self.arsp, self.provider, self.agent, self.instance)
        )

    @property
    def code(self) -> str:
        """完整 10 段 AIC（含校验码）。"""
        return f"{self.data_code}.{self.checksum}"

    def __str__(self) -> str:
        return self.code


def _normalize_segment(name: str, value: str, min_len: int, max_len: int, allow_zero: bool) -> str:
    """校验一个数据码段并返回大写形式。"""
    if not isinstance(value, str):
        raise TypeError(f"AIC {name} must be str, got {type(value).__name__}")
    if not re.fullmatch(rf"[0-9A-Za-z]{{{min_len},{max_len}}}", value):
        raise AICError(
            f"invalid AIC {name} segment {value!r}: expected {min_len}-{max_len} "
            "ASCII alphanumeric characters"
        )
    normalized = value.upper()
    if not allow_zero and set(normalized) <= {"0"}:
        raise AICError(f"invalid AIC {name} segment {value!r}: value must be at least 1")
    return normalized


def _coerce_salt(salt: bytes | str) -> bytes:
    """把 salt 归一为字节序列；拒绝短于 2 字节或非法 hex。"""
    if isinstance(salt, str):
        text = salt.strip()
        if text[:2].lower() == "0x":
            text = text[2:]
        if not text or len(text) % 2 != 0:
            raise ValueError(f"invalid salt hex string: {salt!r}")
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise ValueError(f"invalid salt hex string: {salt!r}") from exc
    elif isinstance(salt, (bytes, bytearray, memoryview)):
        raw = bytes(salt)
    else:
        raise TypeError("salt must be bytes or a hex string")
    if len(raw) < 2:
        raise ValueError("salt must be at least 2 bytes (ACPs-spec-AIC §4.1)")
    return raw


def crc16_ccitt_false(data: bytes) -> int:
    """AUTOSAR CRC-16/CCITT-FALSE：poly=0x1021、init=0xFFFF、不反射、xorout=0。"""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("crc16_ccitt_false data must be bytes-like")
    crc = 0xFFFF
    for byte in bytes(data):
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _base36_fixed(value: int, width: int = 4) -> str:
    """把 0 ≤ value < 36**width 编为左侧补零的定宽大写 Base36。"""
    if value < 0 or value >= 36**width:
        raise ValueError(f"value {value} out of range for {width}-digit Base36")
    digits: list[str] = []
    for _ in range(width):
        value, remainder = divmod(value, 36)
        digits.append(_BASE36_ALPHABET[remainder])
    return "".join(reversed(digits))


def _check_code(data_code: str, salt: bytes) -> str:
    raw_crc = crc16_ccitt_false(data_code.encode("ascii") + salt)
    return _base36_fixed(raw_crc, 4)


def build_aic(
    version: str,
    arsp: str,
    provider: str,
    agent: str,
    instance: str,
    salt: bytes | str,
) -> str:
    """构造完整 AIC（大写、含 4 位校验码），如规范黄金示例。

    ``build_aic("1", "1", "34C2", "478BDF", "3GF546", "0x1234")`` 返回
    ``1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4``。
    """
    segments: list[str] = []
    for name, value in (
        ("version", version),
        ("arsp", arsp),
        ("provider", provider),
        ("agent", agent),
        ("instance", instance),
    ):
        min_len, max_len, allow_zero = _SEGMENT_RULES[name]
        segments.append(_normalize_segment(name, value, min_len, max_len, allow_zero))

    raw_salt = _coerce_salt(salt)
    data_code = ".".join((AIC_PREFIX, *segments))
    return f"{data_code}.{_check_code(data_code, raw_salt)}"


def parse_aic(code: str, salt: bytes | str) -> AIC:
    """解析并校验 AIC，返回各段（大写规范化）。

    输入大小写不敏感；无论结构错误还是校验码不匹配都抛出 :class:`AICError`。
    ``salt`` 非法（非 hex、短于 2 字节）时抛 ``ValueError``。
    """
    if not isinstance(code, str):
        raise TypeError(f"AIC code must be str, got {type(code).__name__}")
    parts = code.split(".")
    if len(parts) != 10:
        raise AICError(f"AIC must have exactly 10 dot-separated segments, got {len(parts)}")

    prefix = ".".join(parts[:4])
    if prefix != AIC_PREFIX:
        raise AICError(f"invalid AIC prefix {prefix!r}: expected {AIC_PREFIX!r}")

    normalized: list[str] = []
    for name, value in zip(("version", "arsp", "provider", "agent", "instance"), parts[4:9]):
        min_len, max_len, allow_zero = _SEGMENT_RULES[name]
        normalized.append(_normalize_segment(name, value, min_len, max_len, allow_zero))

    checksum_raw = parts[9]
    if not re.fullmatch(r"[0-9A-Za-z]{4}", checksum_raw):
        raise AICError(
            f"invalid AIC checksum segment {checksum_raw!r}: expected 4 Base36 characters"
        )
    checksum = checksum_raw.upper()

    data_code = ".".join((AIC_PREFIX, *normalized))
    expected = _check_code(data_code, _coerce_salt(salt))
    if checksum != expected:
        raise AICError(
            f"AIC checksum mismatch for data code {data_code!r}: "
            f"expected {expected!r}, got {checksum!r}"
        )
    return AIC(
        version=normalized[0],
        arsp=normalized[1],
        provider=normalized[2],
        agent=normalized[3],
        instance=normalized[4],
        checksum=checksum,
    )


def validate_aic(code: str, salt: bytes | str) -> str:
    """校验 AIC 并返回规范化的大写全码；失败抛出 :class:`AICError`。"""
    return parse_aic(code, salt).code
