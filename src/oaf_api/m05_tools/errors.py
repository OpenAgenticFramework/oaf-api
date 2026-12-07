# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The section 5 code an M5 definer raised (``m05_tools/0009_trust_and_install``).

A definer refuses with SQLSTATE ``P0001`` and the code as its message; anything else is a database
fault and is re-raised as it is. Only codes the kernel catalogues (``ERROR_CODES`` and
``auth.forbidden``) are mapped, so a message that is not one cannot become an answer.
"""

from oaf_kernel.contracts.m05_tools import ERROR_CODES
from oaf_kernel.errors import ApiError
from sqlalchemy.exc import DBAPIError

__all__ = ["RETRY", "definer_code", "definer_error"]

_STATUS: dict[str, int] = {**ERROR_CODES, "auth.forbidden": 403, "request.validation": 400}
#: SQLSTATE of a compare-and-swap that lost (``store_revocation_list``): the caller retries.
RETRY = "40001"


def definer_code(exc: DBAPIError) -> str | None:
    """The catalogued code a definer raised, or ``None``."""
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    message = getattr(getattr(orig, "diag", None), "message_primary", None)
    return message if message in _STATUS else None


def definer_error(exc: DBAPIError) -> ApiError | None:
    """The ``ApiError`` for a definer's refusal, or ``None`` when it was not one."""
    code = definer_code(exc)
    return None if code is None else ApiError(code, status=_STATUS[code])
