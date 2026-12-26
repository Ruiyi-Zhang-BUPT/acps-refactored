"""ACPs-R 公开异常。"""

from __future__ import annotations


class ACPSError(Exception):
    """所有 ACPs-R 业务异常的基类。"""


class AICError(ACPSError, ValueError):
    """AIC 格式或校验码无效。"""


class CryptoUnavailableError(ACPSError, RuntimeError):
    """所需密码原语（默认 SM3）在该运行环境不可用。"""


class VaultError(ACPSError):
    """受控保管库错误基类。"""


class VaultAccessDenied(VaultError):
    """没有合法目的/授权时请求还原敏感值。"""


class RegistryError(ACPSError):
    """能力登记表错误。"""
