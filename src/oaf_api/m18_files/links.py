# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The installation's link-signing key, shared by every API replica (P2-G13; oaf-api#29).

A link's URL carries the kernel's HMAC signature over its row's fields, so every process that may
redeem a link must hold the key that signed it. The key is 256 random bits drawn once per
installation and kept in ``m18_files.link_signing_key`` **sealed by M3** under the installation key
(``seal_installation_value``, purpose ``file_link_key``): the row is ciphertext that only the
vault opens, so no secret is held outside M3, and every replica reading the row opens the same key.

The first process to need a key draws one, seals it and inserts it; ``ON CONFLICT DO NOTHING``
and a read back make a race between two replicas end with both on the winner's key. The key is
cached in memory for ``KEY_CACHE_SECONDS``. If the stored value no longer opens -- the installation
key it was sealed under was rotated out and destroyed -- a fresh key replaces it, compared and
swapped on the old ciphertext, which invalidates links for at most their fifteen minutes, as the
contract allows for a rotation of this key.

The row is read and written outside any tenant scope (``maintenance_transaction``): it is
installation data, and it is asked for while a request's own credential is bound.
"""

import logging
import secrets
import time
from typing import Any, Protocol

from oaf_kernel.contracts.m18_files import KEY_CACHE_SECONDS
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from pydantic import SecretBytes
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = ["PURPOSE", "SealedSigningKey", "Sealer"]

logger = logging.getLogger(__name__)

PURPOSE = "file_link_key"
CONTEXT = "file-link-signing-key"


class Sealer(Protocol):
    """M3's two installation-value calls (contract M03 section 2)."""

    async def seal_installation_value(
        self, purpose: Any, context: str, value: SecretBytes
    ) -> bytes: ...

    async def open_installation_value(
        self, purpose: Any, context: str, sealed: bytes
    ) -> SecretBytes: ...


class SealedSigningKey:
    """``LinkSigningKey`` over the sealed row."""

    def __init__(self, engine: AsyncEngine, sealer: Sealer) -> None:
        self._engine = engine
        self._sealer = sealer
        self._key: bytes | None = None
        self._until = 0.0

    async def signing_key(self) -> bytes | None:
        now = time.monotonic()
        if self._key is not None and now < self._until:
            return self._key
        key = await self._load()
        self._key, self._until = key, now + KEY_CACHE_SECONDS
        return key

    async def _stored(self) -> bytes | None:
        async with maintenance_transaction(self._engine) as conn:
            row = (
                await conn.execute(
                    text("SELECT sealed FROM m18_files.link_signing_key WHERE id = 1")
                )
            ).first()
        return None if row is None else bytes(row.sealed)

    async def _seal_new(self) -> bytes:
        return await self._sealer.seal_installation_value(
            PURPOSE, CONTEXT, SecretBytes(secrets.token_bytes(32))
        )

    async def _load(self, attempt: int = 0) -> bytes:
        sealed = await self._stored()
        if sealed is None:
            fresh = await self._seal_new()
            async with maintenance_transaction(self._engine) as conn:
                await conn.execute(
                    text(
                        "INSERT INTO m18_files.link_signing_key (id, sealed) VALUES (1, :s) "
                        "ON CONFLICT (id) DO NOTHING"
                    ),
                    {"s": fresh},
                )
            sealed = await self._stored()
            if sealed is None:  # pragma: no cover - the row was just written or already there
                raise ApiError("file.storage_unavailable", status=503)
        try:
            opened = await self._sealer.open_installation_value(PURPOSE, CONTEXT, sealed)
        except ApiError as exc:
            if exc.code != "vault.sealed_value_invalid" or attempt > 0:
                raise ApiError("file.storage_unavailable", status=503) from None
            logger.warning("the link-signing key no longer opens; drawing a new one")
            fresh = await self._seal_new()
            async with maintenance_transaction(self._engine) as conn:
                await conn.execute(
                    text(
                        "UPDATE m18_files.link_signing_key SET sealed = :new "
                        "WHERE id = 1 AND sealed = :old"
                    ),
                    {"new": fresh, "old": sealed},
                )
            return await self._load(attempt + 1)
        return opened.get_secret_value()
