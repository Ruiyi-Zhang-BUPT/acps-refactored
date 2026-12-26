"""Public error hierarchy tests (ticket 10 / A3)."""

import pytest

from acps_refactored.errors import (
    ACPSError,
    AICError,
    CryptoUnavailableError,
    RegistryError,
    VaultError,
)


def test_aic_error_is_both_an_acps_error_and_a_value_error():
    error = AICError("bad aic")
    assert isinstance(error, ACPSError)
    assert isinstance(error, ValueError)
    assert issubclass(AICError, ACPSError)
    assert issubclass(AICError, ValueError)


def test_crypto_unavailable_error_is_both_an_acps_error_and_a_runtime_error():
    error = CryptoUnavailableError("CRYPTO_UNAVAILABLE")
    assert isinstance(error, ACPSError)
    assert isinstance(error, RuntimeError)
    assert issubclass(CryptoUnavailableError, ACPSError)
    assert issubclass(CryptoUnavailableError, RuntimeError)


@pytest.mark.parametrize(
    "error_type", [AICError, CryptoUnavailableError, VaultError, RegistryError]
)
def test_acps_error_catches_every_core_business_error(error_type):
    with pytest.raises(ACPSError):
        raise error_type("demo")
