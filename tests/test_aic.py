"""公开接口：AIC 构造、解析与校验（ACPs-spec-AIC v02.02 第 4 节）。"""

from __future__ import annotations

import pytest

from acps_refactored.aic import build_aic, crc16_ccitt_false, parse_aic, validate_aic
from acps_refactored.errors import AICError

SALT_HEX = "0x1234"
SALT_BYTES = b"\x12\x34"
GOLDEN_DATA_CODE = "1.2.156.3088.1.1.34C2.478BDF.3GF546"
GOLDEN_CHECK_CODE = "0JU4"
GOLDEN_AIC = f"{GOLDEN_DATA_CODE}.{GOLDEN_CHECK_CODE}"


def test_build_aic_matches_spec_golden_example():
    assert build_aic("1", "1", "34C2", "478BDF", "3GF546", SALT_HEX) == GOLDEN_AIC


def test_build_aic_accepts_bytes_salt_and_normalizes_lowercase_segments():
    assert build_aic("1", "1", "34c2", "478bdf", "3gf546", SALT_BYTES) == GOLDEN_AIC
    # 无 0x 前缀的 hex str 与 bytes 等价。
    assert build_aic("1", "1", "34C2", "478BDF", "3GF546", "1234") == GOLDEN_AIC


def test_validate_aic_accepts_golden_case_insensitively_and_returns_normalized_code():
    assert validate_aic(GOLDEN_AIC, SALT_HEX) == GOLDEN_AIC
    assert validate_aic(GOLDEN_AIC.lower(), SALT_HEX) == GOLDEN_AIC
    mixed = "1.2.156.3088.1.1.34c2.478BdF.3gF546.0jU4"
    assert validate_aic(mixed, SALT_BYTES) == GOLDEN_AIC


def test_validate_aic_rejects_wrong_check_code():
    bad = f"{GOLDEN_DATA_CODE}.0JU5"
    with pytest.raises(AICError, match="checksum"):
        validate_aic(bad, SALT_HEX)


def test_validate_aic_rejects_correct_format_but_wrong_salt():
    with pytest.raises(AICError, match="checksum"):
        validate_aic(GOLDEN_AIC, b"\x12\x35")


def test_crc16_ccitt_false_matches_standard_check_vector_and_spec_raw_crc():
    # CRC-16/CCITT-FALSE 标准校验向量。
    assert crc16_ccitt_false(b"123456789") == 0x29B1
    # 规范 4.1(6)：黄金数据码 + salt 0x1234 的 CRC 原值为 0x646C。
    assert crc16_ccitt_false(GOLDEN_DATA_CODE.encode("ascii") + SALT_BYTES) == 0x646C


def test_parse_aic_returns_normalized_segments_and_derived_codes():
    parsed = parse_aic(GOLDEN_AIC.lower(), SALT_HEX)
    assert (
        parsed.version,
        parsed.arsp,
        parsed.provider,
        parsed.agent,
        parsed.instance,
        parsed.checksum,
    ) == ("1", "1", "34C2", "478BDF", "3GF546", "0JU4")
    assert parsed.data_code == GOLDEN_DATA_CODE
    assert parsed.code == GOLDEN_AIC
    assert str(parsed) == GOLDEN_AIC


def test_parse_aic_rejects_bad_checksum_like_validate():
    with pytest.raises(AICError, match="checksum"):
        parse_aic(f"{GOLDEN_DATA_CODE}.0JU5", SALT_HEX)


def test_build_aic_round_trips_with_boundary_segments_and_zero_instance():
    code = build_aic("Z", "ZZZZZZ", "ZZZZZZ", "ZZZZZZZZZ", "0", b"\x00\x00")
    parsed = parse_aic(code.lower(), "0000")
    assert (parsed.version, parsed.arsp, parsed.provider, parsed.agent, parsed.instance) == (
        "Z",
        "ZZZZZZ",
        "ZZZZZZ",
        "ZZZZZZZZZ",
        "0",
    )
    assert validate_aic(code, b"\x00\x00") == code


@pytest.mark.parametrize(
    ("bad", "fragment"),
    [
        ("", "10 dot-separated segments"),
        (GOLDEN_DATA_CODE, "10 dot-separated segments"),
        (GOLDEN_AIC + ".EXTRA", "10 dot-separated segments"),
        ("1.2.156.9999.1.1.34C2.478BDF.3GF546.0JU4", "prefix"),
        ("1.2.156.3088.0.1.34C2.478BDF.3GF546.0JU4", "version"),
        ("1.2.156.3088.01.1.34C2.478BDF.3GF546.0JU4", "version"),
        ("1.2.156.3088.1.0.34C2.478BDF.3GF546.0JU4", "arsp"),
        ("1.2.156.3088.1.000000.34C2.478BDF.3GF546.0JU4", "arsp"),
        ("1.2.156.3088.1.ABCDEFG.34C2.478BDF.3GF546.0JU4", "arsp"),
        ("1.2.156.3088.1.1..478BDF.3GF546.0JU4", "provider"),
        ("1.2.156.3088.1.1.34C-.478BDF.3GF546.0JU4", "provider"),
        ("1.2.156.3088.1.1.34C２.478BDF.3GF546.0JU4", "provider"),
        ("1.2.156.3088.1.1.34C2.000000000.3GF546.0JU4", "agent"),
        ("1.2.156.3088.1.1.34C2.478BDF-.3GF546.0JU4", "agent"),
        ("1.2.156.3088.1.1.34C2.ABCDEFGHIJ.3GF546.0JU4", "agent"),
        ("1.2.156.3088.1.1.34C2.478BDF.3GF54!.0JU4", "instance"),
        ("1.2.156.3088.1.1.34C2.478BDF.ABCDEFGHIJ.0JU4", "instance"),
        ("1.2.156.3088.1.1.34C2.478BDF.3GF54 6.0JU4", "instance"),
        (f"{GOLDEN_DATA_CODE}.0JU", "checksum"),
        (f"{GOLDEN_DATA_CODE}.0JU4!", "checksum"),
        (f"{GOLDEN_DATA_CODE}.0JU_", "checksum"),
    ],
)
def test_parse_aic_rejects_malformed_segment_count_prefix_or_characters(bad, fragment):
    with pytest.raises(AICError, match=fragment):
        parse_aic(bad, SALT_HEX)


@pytest.mark.parametrize(
    ("override", "fragment"),
    [
        ({"version": "0"}, "version"),
        ({"version": "01"}, "version"),
        ({"version": " 1"}, "version"),
        ({"arsp": "0"}, "arsp"),
        ({"arsp": "ABCDEFG"}, "arsp"),
        ({"provider": ""}, "provider"),
        ({"provider": "34C-"}, "provider"),
        ({"agent": "000000000"}, "agent"),
        ({"agent": "ABCDEFGHIJ"}, "agent"),
        ({"instance": "3GF546!"}, "instance"),
        ({"instance": "ABCDEFGHIJ"}, "instance"),
    ],
)
def test_build_aic_rejects_out_of_range_or_non_alphanumeric_segments(override, fragment):
    args = {
        "version": "1",
        "arsp": "1",
        "provider": "34C2",
        "agent": "478BDF",
        "instance": "3GF546",
        "salt": SALT_HEX,
    }
    args.update(override)
    with pytest.raises(AICError, match=fragment):
        build_aic(**args)


@pytest.mark.parametrize("bad_salt", ["", "0x", "0x12", "0x123", "0xZZZZ", b"", b"\x12"])
def test_validate_aic_rejects_short_or_non_hex_salt(bad_salt):
    with pytest.raises(ValueError, match="salt"):
        validate_aic(GOLDEN_AIC, bad_salt)


def test_build_aic_rejects_short_salt_and_non_string_salt():
    with pytest.raises(ValueError, match="salt"):
        build_aic("1", "1", "34C2", "478BDF", "3GF546", b"\x12")
    with pytest.raises(TypeError, match="salt"):
        validate_aic(GOLDEN_AIC, 1234)  # type: ignore[arg-type]


def test_validate_aic_rejects_non_string_code():
    with pytest.raises(TypeError, match="code"):
        validate_aic(None, SALT_HEX)  # type: ignore[arg-type]
