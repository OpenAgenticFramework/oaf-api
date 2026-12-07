# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's ``register_service_identity`` (contract M01 section 2, ``SetupHooks``; ADR 0020 point 3).

The caller is M17's operator command (``oaf-admin first-boot``, oaf-api#133): it generates one
token per service, writes it to that service's own secret file, and registers its hash here. The
callee checks a presented token with ``oaf.verify_service_token(text)``, which hashes it the same
way, so :func:`service_token_hash` is the only hashing a writer should use.

**The engine must be logged in as ``oaf_maint``.** ``oaf.register_service_identity(text, text)``
is executable by the maintenance role alone (``oaf/0007_register_service_identity``, pinned in the
guard manifest). Built on any other login, every call is refused by the database: in particular
on ``oaf_app``, the login the public API runs as, so code running inside the API cannot register a
token. This class is therefore never wired into the API process; the operator command builds it
with the ``oaf_maint`` credential it takes from the operator at run time (M17 section 2b).

What a registration does is the definer's: it adds the hash and keeps at most two for the service,
the new one and the newest live one before it (the rotation overlap). The one it keeps expires
:data:`SERVICE_TOKEN_OVERLAP` after the registration at the latest (``m01_identity/0027``,
oaf-api#172), and ``oaf-sweeper`` removes it once it has. Registering a hash the service already
holds changes nothing. A hash another service holds is refused.

:meth:`ServiceIdentities.revoke_service_identity` drops one hash at once, for a rotation after a
suspected leak: register the new hash, then revoke the old one, and the old one is refused from
that commit rather than at the end of the overlap. The contract has no such operation yet
(oaf-api#172); it is the writer's twin, behind the same ``oaf_maint``-only grant.

Neither a token nor its hash is ever logged or put in an exception: a refusal says only which
argument was malformed, or that the database refused, with its SQLSTATE.
"""

import hashlib
import re
import secrets
from datetime import timedelta

from oaf_kernel.db.scope import maintenance_transaction
from pydantic import SecretStr
from sqlalchemy import TextClause, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = [
    "SERVICE_TOKEN_OVERLAP",
    "ServiceIdentities",
    "ServiceIdentityRefused",
    "generate_service_token",
    "service_token_hash",
]

# ADR 0020 point 3 (ruled 2026-10-31): the bare service name, the compose service name. The
# definer checks the same shape; checking here too keeps a malformed call off the database.
_SERVICE = re.compile(r"[a-z][a-z0-9_-]{0,62}")
_HASH = re.compile(r"[0-9a-f]{64}")
_TOKEN_BYTES = 32  # 256 random bits (ADR 0020 point 3)
# ADR 0020 point 3's overlap window (ruling on oaf-api#172): how long the token a rotation replaces
# stays valid. A service reads its token file once, at start, so this covers writing the new file
# and restarting every holder of the old one. The definer spells it ``interval '1 hour'``.
SERVICE_TOKEN_OVERLAP = timedelta(hours=1)


class ServiceIdentityRefused(Exception):
    """A registration or revocation the database or the argument check refused. Carries no
    argument value."""


def generate_service_token() -> SecretStr:
    """A new service token: 256 random bits, URL-safe text (43 characters)."""
    return SecretStr(secrets.token_urlsafe(_TOKEN_BYTES))


def service_token_hash(token: SecretStr) -> str:
    """What ``oaf.service_identities.token_hash`` stores for ``token``.

    ``encode(sha256(convert_to(token, 'UTF8')), 'hex')`` in ``oaf.verify_service_token``: the
    lower-case hex sha256 of the token's UTF-8 bytes.
    """
    return hashlib.sha256(token.get_secret_value().encode("utf-8")).hexdigest()


class ServiceIdentities:
    """``SetupHooks.register_service_identity``, over an engine logged in as ``oaf_maint``."""

    def __init__(self, maint: AsyncEngine) -> None:
        self._maint = maint

    async def register_service_identity(self, service: str, token_hash: str) -> None:
        """M17 at first boot and on rotation (two valid hashes during the overlap)."""
        await self._call(_REGISTER, service, token_hash)

    async def revoke_service_identity(self, service: str, token_hash: str) -> bool:
        """Drop ``service``'s ``token_hash`` now; ``True`` if it was held, ``False`` if not.

        ``False`` covers a hash that is not ``service``'s: one that was never registered, already
        revoked or swept, or held by another service, which this never touches.
        """
        return bool(await self._call(_REVOKE, service, token_hash))

    async def _call(self, statement: TextClause, service: str, token_hash: str) -> object:
        if not isinstance(service, str) or not _SERVICE.fullmatch(service):
            raise ServiceIdentityRefused("not a service name")
        if not isinstance(token_hash, str) or not _HASH.fullmatch(token_hash):
            raise ServiceIdentityRefused("not a token hash")
        code: str | None = None
        result: object = None
        try:
            async with maintenance_transaction(self._maint) as conn:
                result = (
                    await conn.execute(statement, {"service": service, "token_hash": token_hash})
                ).scalar_one()
        except DBAPIError as exc:
            code = getattr(exc.orig, "sqlstate", None) or "unknown"
        if code is not None:
            # Raised outside the handler: SQLAlchemy's message quotes the statement's parameters,
            # the hash among them, and an exception raised inside it would keep the original as
            # its ``__context__`` even with ``from None``. Only the SQLSTATE leaves this function.
            raise ServiceIdentityRefused(f"refused by the database (SQLSTATE {code})")
        return result


_REGISTER = text("SELECT oaf.register_service_identity(:service, :token_hash)")
_REVOKE = text("SELECT oaf.revoke_service_identity(:service, :token_hash)")
