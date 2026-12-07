# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M03RunnerMintHarness`` over the real vault and the real internal listener (oaf-kernel#185).

``VaultInternalV1`` is called the way ``oaf-runner``'s box start calls it: as service ``runner``,
through ``build_internal_app`` with M3 mounted by the production ``mount``, under a real ``run``
credential that M1's real resolver admits (``tests/runner_listener.py``).

Below the listener is ``RealVaultHarness``: the real ``PostgresVault`` on a migrated database with
a real master key, whose run scope and M5 spec are the harness's ``_RunReach`` and whose per-run
recipe is the planted kind (``tests/m03/harness.py``), as in ``tests/m03/test_minting.py``. Phase 3
ships no kind that mints, so without that recipe nothing could be admitted at all, and every refusal
here is paired with an admitted mint.

``run_context`` writes a real ``oaf.credentials`` row whose subject is the run, as M1 does at a
run's start, so the resolver answers the run the suite expects. ``RealVaultHarness.context`` gives
the other kinds.
"""

import hashlib
import secrets
import uuid
from datetime import datetime
from typing import Any

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import MintForRun, RevokeMinted, SecretValue, VaultInternalV1
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import idempotency_key
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.m03_vault import internal as m03_internal
from tests.m03.harness import RealVaultHarness
from tests.runner_listener import RunnerListener

__all__ = ["OAUTH_KIND", "RealRunnerMintHarness"]

#: A kind M5 names for an OAuth connection; no recipe mints it (oaf-api#40).
OAUTH_KIND = "google_oauth"


class _Keyed:
    """The typed client as ``oaf-runner`` calls it: ``revoke_minted`` is mutating, so the runner
    binds an idempotency key for each revocation it makes (derived from the box and its start);
    here one fresh key per call, so no two of the suite's calls are taken for a retry."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def mint_for_run(self, request: MintForRun) -> Any:
        return await self._client.mint_for_run(request)

    async def revoke_minted(self, request: RevokeMinted) -> Any:
        with idempotency_key(uuid.uuid4().hex):
            return await self._client.revoke_minted(request)


class RealRunnerMintHarness:
    kind = "in_process"

    def __init__(self, vault: RealVaultHarness) -> None:
        self.h = vault
        self.listener = RunnerListener(vault.app, vault.database)
        m03_internal.mount(self.listener.app.state.internal, vault=vault.real, signup=vault.keys)

    async def close(self) -> None:
        await self.listener.close()

    def now(self) -> datetime:
        return self.h.now

    async def tenant_with_key(self) -> str:
        return await self.h.tenant_with_key()

    async def context(
        self, tenant: str, kind: CredentialKind, role: str | None = None
    ) -> TenantContext:
        return await self.h.context(tenant, kind, role)

    async def run_context(self, tenant: str) -> TenantContext:
        run_id = new_id("run")
        bearer = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        async with self.h.rooted() as conn:
            await conn.execute(
                text(
                    "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                    "VALUES (:h, :t, 'run', :s, now() + interval '1 hour')"
                ),
                {"h": bearer, "t": to_uuid(tenant, "ten"), "s": to_uuid(run_id, "run")},
            )
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="run", id=run_id),
            credential="run",
            credential_hash=SecretStr(bearer),
            source="system",
            request_id=new_id("req"),
        )

    async def bind_connection(self, run: TenantContext, *, oauth: bool = False) -> str:
        admin = await self.h.context(run.tenant_id, "session", "admin")
        secret = await self.h.real.create_secret(
            admin,
            f"key-{new_id('con')}",
            SecretValue(kind="key_value", fields={"app_key": SecretStr("app-key-planted")}),
        )
        connection = new_id("con")
        await self.h.bind_to_run(run, connection, secret.id)
        if oauth:
            self.h.reach.kind_of[connection] = OAUTH_KIND
        return connection

    def internal(self) -> VaultInternalV1:
        return _Keyed(self.listener.client(VaultInternalV1))  # type: ignore[return-value]

    async def minted(self, run_id: str) -> dict[str, datetime | None]:
        async with self.h.rooted() as conn:
            rows = await conn.execute(
                text("SELECT id, revoked_at FROM m03_vault.minted_tokens WHERE run_id = :r"),
                {"r": to_uuid(run_id, "run")},
            )
            return {from_uuid(r.id, "mnt"): r.revoked_at for r in rows}
