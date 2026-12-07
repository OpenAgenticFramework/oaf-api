# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's handed-in transaction is used only by the tenant-key operations, and only for its own
derived tenant; every other vault call opens its own scoped transaction."""

from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from oaf_api.m03_vault.vault import PostgresVault
from tests.m03.harness import RealVaultHarness


async def test_joined_transaction_of_another_tenant_is_refused(harness: RealVaultHarness) -> None:
    a = await harness.context(await harness.tenant_with_key(), "session", "owner")
    b = await harness.context(await harness.tenant_with_key(), "session", "owner")
    s = await harness.vault.create_secret(
        a, "k", SecretValue(kind="api_key", fields={"api_key": SecretStr("sk-joined")})
    )
    row = await harness.lifecycle_row(op="create", target="", by="setup")
    async with harness.m2_transaction(b, "oaf_app", row) as conn:
        async with PostgresVault.joined(conn):
            for call in (harness.real.destroy_tenant_keys(a), harness.real.create_tenant_key(a)):
                try:
                    await call
                except ApiError as exc:
                    assert exc.code == "auth.forbidden"
                else:
                    raise AssertionError("a joined transaction of B acted for A")
    # Joined, but a secrets call ignores it and opens its own transaction under its own ctx.
    async with harness.m2_transaction(b, "oaf_app", "00000000-0000-0000-0000-000000000000") as conn:
        async with PostgresVault.joined(conn):
            listed = await harness.real.list_secrets(a, PageParams())
    assert [m.id for m in listed.items] == [s.id]
    assert await harness.tenant_key_versions(a.tenant_id) == [1]
