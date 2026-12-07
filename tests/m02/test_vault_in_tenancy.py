# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 inside M2's self-deletion and restore, with the real M13 behind both (oaf-api#209).

``tests/m02/test_deletion.py`` drives the same transactions over ``RealVaultHarness``'s vault,
whose audit sink is a list: M3's own entries never reach the database there, so whether they commit
with the deletion cannot be asked of it. Here the vault is the one ``create_app`` builds -- a
``PostgresVault`` whose sink is ``vault_audit`` over M13's ``PostgresAuditLog`` -- and every count
is read **as the cluster administrator**, which row-level security does not filter. Read as the
app's login instead, ``FORCE`` would hide a deleted tenant's rows and an absent entry would prove
nothing.

Each forced failure is paired with the same call left to succeed, on the same harness, which must
show exactly one entry: so a zero means "rolled back", not "never written" or "could not be seen".

Another tenant's first key (oaf-api#212) is held here too: where its entry goes follows the
``create`` lifecycle row's ``by`` (contract M03 section 2, *Where another tenant's key change is
audited*), read across the publisher's log, the buyer's log and the installation stream at once.
"""

from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.db.scope import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from pydantic import SecretStr

from oaf_api.app import create_app, vault_audit
from oaf_api.m02_tenancy.service import PostgresTenancy
from oaf_api.m03_vault.vault import PostgresVault
from oaf_api.settings import Settings
from tests.m02.harness import RealM02Harness

DESTROYED = "vault.tenant_keys.destroyed"
CREATED = "vault.tenant_key.created"

# A planted failure of the restore's last step, M2's own "tenant.restored" entry, which is written
# after the vault's key. The harness's probes cover the deletion's steps only. The function lives in
# the harness's schema, whose usage every role already has, and raises the harness's own SQLSTATE so
# ``planted`` answers it as the API answers any database fault.
_FAIL_RESTORE = (
    """CREATE FUNCTION t5_harness.fail_restore() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'harness.fail_restore' USING ERRCODE = 'T5F01';
END $$""",
    "GRANT EXECUTE ON FUNCTION t5_harness.fail_restore() TO PUBLIC",
    "CREATE TRIGGER t209_fail_restore AFTER INSERT ON m13_observability.audit_entries "
    "FOR EACH ROW WHEN (NEW.action = 'tenant.restored') "
    "EXECUTE FUNCTION t5_harness.fail_restore()",
)


async def _with_real_vault(harness: RealM02Harness) -> PostgresTenancy:
    """The harness's M2, but with the vault ``create_app`` builds: real M13 behind its audit."""
    audit = harness._audit  # noqa: SLF001 -- the one M13 log the harness's M2 already writes to
    vault = PostgresVault(
        app=harness.m03.app,
        notify=None,
        master=harness.m03.master,
        audit=vault_audit(audit),
        clock=lambda: harness.m03.now,
    )
    await vault.start()
    assert vault.key_file_ok, "the harness created the master key; the vault must have opened"
    return PostgresTenancy(
        harness.engine,
        vault=vault,
        credentials=harness.m01.credentials,
        audit=audit,
        clock=harness.m01.now,
    )


def _entries(harness: RealM02Harness, tenant: str, action: str) -> int:
    """Committed rows of ``action`` in ``tenant``'s own log, read past the wall."""
    row = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries WHERE tenant_id = %s AND action = %s",
        (to_uuid(tenant, "ten"), action),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _state(harness: RealM02Harness, tenant: str) -> str:
    row = harness.su.execute(
        "SELECT state FROM m02_tenancy.tenants WHERE id = %s", (to_uuid(tenant, "ten"),)
    ).fetchone()
    assert row is not None, tenant
    return str(row[0])


async def _owned(harness: RealM02Harness, name: str) -> tuple[str, str, TenantContext]:
    tenant = await harness.seed_tenant(name)
    user = await harness.user()
    return tenant, user, await harness.member(tenant, "owner", user=user)


async def _refused(call: Any) -> tuple[str, int]:
    with pytest.raises(ApiError) as refused:
        await call
    return refused.value.code, refused.value.status


# --- in process ----------------------------------------------------------------------------------


async def test_a_deletion_failing_after_the_key_step_leaves_no_vault_entry(
    harness: RealM02Harness,
) -> None:
    """The failure is planted at the credential revocation, the step after M3's key destruction,
    so the vault has destroyed the keys and written its entry when the transaction fails."""
    service = await _with_real_vault(harness)
    tenant, _, owner = await _owned(harness, "Home")

    await harness.fail_step("revoke_tenant_credentials")
    refused = await _refused(harness.planted(service.delete_current_tenant(owner, "Home")))
    assert refused == ("platform.internal", 500)
    assert _entries(harness, tenant, DESTROYED) == 0
    assert _entries(harness, tenant, "tenant.deleted") == 0
    assert _state(harness, tenant) == "active"
    assert await harness.key_versions(tenant) == [1]

    # The control: the same deletion, not failed, records exactly one entry -- so the zero above
    # is a rollback this read could have seen past, not an entry that was never written.
    await service.delete_current_tenant(owner, "Home")
    assert _entries(harness, tenant, DESTROYED) == 1
    assert _entries(harness, tenant, "tenant.deleted") == 1
    assert _state(harness, tenant) == "deleted"
    assert await harness.key_versions(tenant) == []


async def test_a_restore_failing_after_the_key_step_leaves_no_vault_entry(
    harness: RealM02Harness,
) -> None:
    """The restore's key is created and recorded before M2's own entry, which is made to fail.

    The vault's entry is written by the restore session of a tenant that is still deleted. Written
    in a transaction of its own it would either commit for a restore that rolls back (the first
    half fails) or be refused and fail every restore (the control fails); on the restore's own
    connection it does neither.
    """
    service = await _with_real_vault(harness)
    tenant, user, owner = await _owned(harness, "Home")
    await service.delete_current_tenant(owner, "Home")
    assert await harness.key_versions(tenant) == []
    restore = await harness.restore_session(user, tenant)

    for statement in _FAIL_RESTORE:
        harness.su.execute(statement)
    refused = await _refused(harness.planted(service.restore_current_tenant(restore)))
    assert refused == ("platform.internal", 500)
    assert _entries(harness, tenant, CREATED) == 0
    assert _entries(harness, tenant, "tenant.restored") == 0
    assert _state(harness, tenant) == "deleted"
    assert await harness.key_versions(tenant) == []

    # The control, with the planted failure removed: one entry, one key, the tenant back.
    harness.su.execute("DROP TRIGGER t209_fail_restore ON m13_observability.audit_entries")
    out = await service.restore_current_tenant(restore)
    assert out.state == "active"
    assert _entries(harness, tenant, CREATED) == 1
    assert _entries(harness, tenant, "tenant.restored") == 1
    assert await harness.key_versions(tenant) == [1]


# --- another tenant's first key: where its entry goes (oaf-api#212) ----------------------------
#
# Contract M03 section 2, *Where another tenant's key change is audited*: the entry follows the
# ``create`` row's ``by``. A buyer's key (``by = 'publisher'``) is one entry in the publisher's own
# log targeting the buyer, and none in the buyer's; the first admin's (``by = 'setup'``) is one
# entry in the installation stream with no tenant.

# A planted failure after the key step of ``createBuyerTenant``: M1's ``mint_buyer_api_key``, which
# runs after M3 stored the key and wrote its entry, has its credential insert refused.
_FAIL_BUYER_KEY = (
    """CREATE FUNCTION t5_harness.fail_buyer_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'harness.fail_buyer_key' USING ERRCODE = 'T5F01';
END $$""",
    "GRANT EXECUTE ON FUNCTION t5_harness.fail_buyer_key() TO PUBLIC",
    "CREATE TRIGGER t212_fail_buyer_key AFTER INSERT ON oaf.credentials "
    "FOR EACH ROW WHEN (NEW.kind = 'api_key') EXECUTE FUNCTION t5_harness.fail_buyer_key()",
)


def _key_entries(harness: RealM02Harness, publisher: str, buyer: str) -> dict[str, Any]:
    """Where a buyer's key entry landed, every stream counted as the cluster administrator.

    ``publisher``: the targets of every key entry in the publisher's own log; ``buyer``: every
    entry of any kind in the buyer's own log; ``installation``: key entries naming the buyer in
    the installation stream.
    """
    published = harness.su.execute(
        "SELECT target_kind, target_id FROM m13_observability.audit_entries "
        "WHERE tenant_id = %s AND action = %s ORDER BY seq",
        (to_uuid(publisher, "ten"), CREATED),
    ).fetchall()
    in_buyer = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries WHERE tenant_id = %s",
        (to_uuid(buyer, "ten"),),
    ).fetchone()
    installation = harness.su.execute(
        "SELECT count(*) FROM m13_observability.installation_audit "
        "WHERE action = %s AND target_id = %s",
        (CREATED, buyer),
    ).fetchone()
    assert in_buyer is not None and installation is not None
    return {
        "publisher": [tuple(r) for r in published],
        "buyer": int(in_buyer[0]),
        "installation": int(installation[0]),
    }


def _routed_to_publisher(harness: RealM02Harness, publisher: str, buyer: str) -> None:
    """The ruling's shape for a buyer's first key, and nothing else."""
    assert _key_entries(harness, publisher, buyer) == {
        "publisher": [("tenant", buyer)],
        "buyer": 0,
        "installation": 0,
    }


def _created_anywhere(harness: RealM02Harness) -> int:
    row = harness.su.execute(
        "SELECT (SELECT count(*) FROM m13_observability.audit_entries WHERE action = %s) "
        "+ (SELECT count(*) FROM m13_observability.installation_audit WHERE action = %s)",
        (CREATED, CREATED),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _tenants(harness: RealM02Harness) -> int:
    row = harness.su.execute("SELECT count(*) FROM m02_tenancy.tenants").fetchone()
    assert row is not None
    return int(row[0])


async def _publisher(harness: RealM02Harness) -> tuple[str, str, TenantContext]:
    tenant = await harness.seed_tenant("Pub", is_publisher=True)
    user = await harness.user()
    return tenant, user, await harness.member(tenant, "owner", user=user)


async def test_a_buyers_first_key_is_recorded_in_the_publishers_log(
    harness: RealM02Harness,
) -> None:
    """``createBuyerTenant`` in process: one key entry in the publisher's log, under the
    publisher's credential, naming the buyer; nothing in the buyer's log or the installation's."""
    service = await _with_real_vault(harness)
    publisher, user, pub = await _publisher(harness)

    created = await service.create_buyer_tenant(pub, "Acme", "en")
    buyer = created.tenant.id
    _routed_to_publisher(harness, publisher, buyer)
    assert await harness.key_versions(buyer) == [1]
    row = harness.su.execute(
        "SELECT actor_kind, actor_id, source, request_id, after "
        "FROM m13_observability.audit_entries WHERE tenant_id = %s AND action = %s",
        (to_uuid(publisher, "ten"), CREATED),
    ).fetchone()
    assert row is not None
    assert (row[0], row[1], row[2], row[3]) == (
        pub.actor.kind,
        pub.actor.id,
        pub.source,
        pub.request_id,
    )
    assert pub.actor.id == user
    assert row[4] == {"key_version": 1}


async def test_a_misrouted_buyer_key_entry_fails_the_routing_check(
    harness: RealM02Harness,
) -> None:
    """The negative control for the test above and the one through ``create_app``: the same
    creation with its key entry re-filed where the ruling says it must not go -- the installation
    stream, which is where a credential-blind routing of a setup-shaped entry would put it -- is
    caught by ``_routed_to_publisher``. So that check passing means the entry is where it should
    be, not that the check cannot see a wrong one."""
    service = await _with_real_vault(harness)
    publisher, _, pub = await _publisher(harness)
    sink = service._vault._audit  # type: ignore[union-attr]  # noqa: SLF001 -- the control only

    async def misrouted(ctx: TenantContext | None, entry: Any) -> None:
        if entry.action == CREATED and entry.scope == "tenant":
            entry = entry.model_copy(update={"scope": "installation", "tenant_id": None})
            ctx = None
        await sink(ctx, entry)

    service._vault._audit = misrouted  # type: ignore[union-attr]  # noqa: SLF001
    created = await service.create_buyer_tenant(pub, "Acme", "en")
    buyer = created.tenant.id
    assert _key_entries(harness, publisher, buyer) == {
        "publisher": [],
        "buyer": 0,
        "installation": 1,
    }
    with pytest.raises(AssertionError):
        _routed_to_publisher(harness, publisher, buyer)


async def test_a_buyer_creation_failing_after_the_key_step_leaves_no_key_entry(
    harness: RealM02Harness,
) -> None:
    """The failure is planted at M1's buyer API key, after M3 has stored the key and written its
    entry on M2's transaction: neither log keeps it, and no buyer commits."""
    service = await _with_real_vault(harness)
    publisher, _, pub = await _publisher(harness)
    before = _tenants(harness)

    for statement in _FAIL_BUYER_KEY:
        harness.su.execute(statement)
    refused = await _refused(harness.planted(service.create_buyer_tenant(pub, "Acme", "en")))
    assert refused == ("platform.internal", 500)
    assert _created_anywhere(harness) == 0
    assert _tenants(harness) == before

    # The control, with the planted failure removed: the same creation commits one entry, so the
    # zero above is a rollback the read could have seen past.
    harness.su.execute("DROP TRIGGER t212_fail_buyer_key ON oaf.credentials")
    created = await service.create_buyer_tenant(pub, "Acme", "en")
    _routed_to_publisher(harness, publisher, created.tenant.id)
    assert _created_anywhere(harness) == 1
    assert _tenants(harness) == before + 1


async def _key_for(
    harness: RealM02Harness,
    vault: PostgresVault,
    ctx: TenantContext | None,
    *,
    scope: TenantContext | None,
    by: str,
) -> tuple[str, tuple[str, int] | None]:
    """``create_tenant_key_for`` on a planted ``create`` row by ``by``, inside a transaction
    scoped to ``scope``'s credential (none when ``None``) as M2's would be, with ``ctx`` handed to
    M3. Returns the row's tenant and the refusal, or ``None`` when it was keyed."""
    row = await harness.m03.lifecycle_row(op="create", target="", by=by)
    target = await harness.m03.lifecycle_target(row)
    try:
        async with harness.m03.m2_transaction(scope, "oaf_app", row) as conn:
            if scope is None:
                async with PostgresVault.joined(conn):
                    await vault.create_tenant_key_for(ctx, row)
            else:
                with bind_credential(scope):
                    async with PostgresVault.joined(conn):
                        await vault.create_tenant_key_for(ctx, row)
    except ApiError as exc:
        return target, (exc.code, exc.status)
    return target, None


async def test_a_publisher_row_with_no_publisher_credential_is_refused_and_writes_nothing(
    harness: RealM02Harness,
) -> None:
    """``by = 'publisher'`` with no publisher credential in hand is ``vault.lifecycle_row_invalid``,
    never filed elsewhere: neither when the transaction holds no credential at all (refused by
    A71 at the wall), nor when it holds the publisher's and the caller hands M3 none (refused by
    M3 before it wraps a key). Nothing is stored and no stream gains an entry."""
    service = await _with_real_vault(harness)
    vault = service._vault  # noqa: SLF001
    assert isinstance(vault, PostgresVault)
    publisher, _, pub = await _publisher(harness)

    for scope in (None, pub):
        target, refused = await _key_for(harness, vault, None, scope=scope, by="publisher")
        assert refused == ("vault.lifecycle_row_invalid", 409), scope
        assert await harness.key_versions(target) == []
        assert _created_anywhere(harness) == 0

    # A credential that is not the one the transaction is scoped to is refused the same way.
    other = await harness.member(await harness.seed_tenant("Other", is_publisher=True), "owner")
    target, refused = await _key_for(harness, vault, other, scope=pub, by="publisher")
    assert refused == ("vault.lifecycle_row_invalid", 409)
    assert await harness.key_versions(target) == []
    assert _created_anywhere(harness) == 0

    # The control: the publisher's own credential, in its own scope, is keyed and recorded once.
    target, refused = await _key_for(harness, vault, pub, scope=pub, by="publisher")
    assert refused is None
    assert await harness.key_versions(target) == [1]
    _routed_to_publisher(harness, publisher, target)


async def test_the_first_admins_key_is_recorded_in_the_installation_stream(
    harness: RealM02Harness,
) -> None:
    """``by = 'setup'``: ``record_installation_audit``, ``scope = 'installation'``,
    ``target_kind = 'tenant'``, ``target_id`` = the new tenant, no tenant. The setup token's
    definer (A33) is not built yet, so the row is planted as A56 would write it, in a transaction
    with no credential, and M3 is called as M2's ``create_personal_tenant`` calls it."""
    service = await _with_real_vault(harness)
    vault = service._vault  # noqa: SLF001
    assert isinstance(vault, PostgresVault)

    target, refused = await _key_for(harness, vault, None, scope=None, by="setup")
    assert refused is None
    assert await harness.key_versions(target) == [1]
    rows = harness.su.execute(
        "SELECT actor_kind, source, target_kind, target_id, after "
        "FROM m13_observability.installation_audit WHERE action = %s",
        (CREATED,),
    ).fetchall()
    assert [tuple(r) for r in rows] == [("system", "system", "tenant", target, {"key_version": 1})]
    tenant_rows = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries WHERE action = %s", (CREATED,)
    ).fetchone()
    assert tenant_rows is not None
    assert tenant_rows[0] == 0

    # A setup row handed a credential is a caller on the wrong path: refused, nothing written.
    publisher, _, pub = await _publisher(harness)
    target, refused = await _key_for(harness, vault, pub, scope=pub, by="setup")
    assert refused == ("vault.lifecycle_row_invalid", 409)
    assert await harness.key_versions(target) == []
    assert _created_anywhere(harness) == 1


# --- through create_app --------------------------------------------------------------------------


def _bearer(value: SecretStr) -> dict[str, str]:
    return {"Authorization": f"Bearer {value.get_secret_value()}"}


async def test_create_app_deletes_and_restores_through_its_own_vault(
    harness: RealM02Harness,
) -> None:
    """Both routes answered 503 while ``create_app`` built M2 with no vault. Configured with the
    master-key volume and M3's service login, the process builds one, boots it in its lifespan,
    and both answer 200 -- with M3's entries in the tenant's own log, which only a vault whose
    sink is M13 writes there."""
    tenant, user, _ = await _owned(harness, "Home")
    owner = harness.m01._seed("session", tenant, to_uuid(user, "usr"))  # noqa: SLF001
    settings = Settings(
        env="dev",
        database_url=SecretStr(harness.install.url("oaf_app", harness.database)),
        master_key_dir=harness.m03.key_dir,
        vault_service_password_file=harness.install.secrets_dir / "oaf_vault_service.password",
    )
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            deleted = await client.post(
                "/v1/tenant/deletion", headers=_bearer(owner), json={"confirm_name": "Home"}
            )
            assert deleted.status_code == 200, deleted.json()
            assert deleted.json()["state"] == "deleted"
            assert _entries(harness, tenant, DESTROYED) == 1
            assert await harness.key_versions(tenant) == []

            restore = await harness.restore_session_value(user, tenant)
            restored = await client.post("/v1/tenant/restoration", headers=_bearer(restore))
            assert restored.status_code == 200, restored.json()
            assert restored.json()["state"] == "active"
    assert _state(harness, tenant) == "active"
    assert _entries(harness, tenant, CREATED) == 1
    assert await harness.key_versions(tenant) == [1]


async def test_create_app_creates_a_buyer_through_its_own_vault(harness: RealM02Harness) -> None:
    """``createBuyerTenant`` answered 503 through ``create_app`` after oaf-api#209, because the
    key's entry named the buyer. Now it answers 200, and the publisher's log holds exactly one
    key entry targeting the buyer while the buyer's log holds none (oaf-api#212)."""
    publisher, user, _ = await _publisher(harness)
    owner = harness.m01._seed("session", publisher, to_uuid(user, "usr"))  # noqa: SLF001
    settings = Settings(
        env="dev",
        database_url=SecretStr(harness.install.url("oaf_app", harness.database)),
        master_key_dir=harness.m03.key_dir,
        vault_service_password_file=harness.install.secrets_dir / "oaf_vault_service.password",
    )
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            created = await client.post(
                "/v1/buyer-tenants", headers=_bearer(owner), json={"name": "Acme"}
            )
            assert created.status_code == 200, created.json()
    buyer = created.json()["tenant"]["id"]
    _routed_to_publisher(harness, publisher, buyer)
    assert await harness.key_versions(buyer) == [1]
