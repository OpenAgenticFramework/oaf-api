# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``createFirstAdmin`` and ``recoverOperatorAccess`` over the real row writers (oaf-api#242).

Contract M17 section 3. ``RealM17Harness`` assembles M1, M2, M3 and M17 the way the process does,
so what runs here is the whole first-run transaction: the link lock, M2's
``create_personal_tenant`` (the workspace, its owner membership and the job that will key it), A131,
A35's ``ui_origin`` and A32's consumption, on one connection.

**A real first boot, end to end** (coordinator rulings on oaf-api#277 and oaf-api#242): on an
install with **no master key**, ``createFirstAdmin`` makes the master key and the first
installation key under the setup link, writes the admin, and M3's key worker keys the first
workspace; the operator enrols with **M3's real seal**, which needs that installation key; step 3
answers the existing key and completes on the confirmed backup. A negative control removes the key
creation and watches enrolment fail.

**Concurrency is driven, not reasoned about.** Two ``createFirstAdmin`` calls are held open across
the transaction with a barrier, and the tests show which lock serialises them; each has a negative
control that removes that lock and watches the property go.

**The one property the contract suite cannot drive is here**: that a failure *inside* the
transaction rolls all of it back and leaves the link usable. The suite has no step that makes a
step fail half-way, so this file injects the failure at the last write of the four and then asks
the database what survived -- which must be nothing, and the link must still work.

The rest is what the "Done when" of the ticket names and the suite asserts from the outside: the
statuses, the handoff code, and the link spent exactly once.
"""

import asyncio
import hashlib
import importlib
import io
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import set_context_resolver
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.testing.m01_identity import PASSWORD, Session
from oaf_kernel.testing.m17_setup import OPERATOR, UI_ORIGIN
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.app import after_first_master_key, run_key_jobs
from oaf_api.db.bootstrap import ADMIN_URL_ENV
from oaf_api.db.guard.manifest import FIRSTBOOT
from oaf_api.m01_identity import first_admin
from oaf_api.m01_identity import totp as totp_math
from oaf_api.m01_identity.first_admin import PostgresSetupHooks
from oaf_api.m01_identity.routes_me import Me
from oaf_api.m01_identity.routes_me import router as me_router
from oaf_api.m01_identity.two_factor import TwoFactorService
from oaf_api.m03_vault.key_worker import KeyWorker, SignupKeys
from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m17_setup.commands import first_boot as fb
from oaf_api.m17_setup.routes import setup_router
from oaf_api.m17_setup.sources import ProviderTestsOverPages
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m17.harness import RealM17Harness

NEW_PASSWORD = "planted-new-password-9"


@pytest.fixture
async def h(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[RealM17Harness]:
    harness = RealM17Harness(install, fresh_db, tmp_path / "master-keys")
    await harness.start()
    try:
        yield harness
    finally:
        await harness.close()


@pytest.fixture
async def first_boot(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealM17Harness]:
    """The harness on an install with **no master key**, as a real first boot reaches step 2."""
    harness = RealM17Harness(install, fresh_db, tmp_path / "master-keys", master_key=False)
    await harness.start()
    try:
        yield harness
    finally:
        await harness.close()


def _body(email: str = OPERATOR, ui_origin: str = UI_ORIGIN) -> dict[str, Any]:
    return {
        "email": email,
        "password": PASSWORD,
        "name": "Operator",
        "language": "en",
        "verifier_hash": hashlib.sha256(b"v-1").hexdigest(),
        "ui_origin": ui_origin,
    }


def _rows(h: RealM17Harness) -> tuple[int, int, int, int]:
    """What the transaction writes, counted: users, operators, tenants, memberships."""
    row = h.su.execute(
        "SELECT (SELECT count(*) FROM m01_identity.users), "
        "(SELECT count(*) FROM m01_identity.operators), "
        "(SELECT count(*) FROM m02_tenancy.tenants), "
        "(SELECT count(*) FROM oaf.memberships)"
    ).fetchone()
    assert row is not None
    return int(row[0]), int(row[1]), int(row[2]), int(row[3])


def _link_live(h: RealM17Harness) -> bool:
    row = h.su.execute(
        "SELECT setup_token_hash IS NOT NULL FROM m17_setup.setup_state WHERE id = 1"
    ).fetchone()
    assert row is not None
    return bool(row[0])


class _OriginWriteFails:
    """M17's service with A35 replaced by a raise, and everything else real.

    The failure is injected at the **last** of the four writes rather than the first, because the
    rollback is only interesting once the three before it have written: the user, the operator row,
    the workspace, its owner membership and its key are all in the transaction when this raises.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def write_origins(
        self,
        api_public_origin: str,
        ui_origins: Sequence[str],
        *,
        token: SecretStr | None = None,
    ) -> Any:
        raise ApiError("platform.internal", status=500)


async def test_the_first_admin_route_answers_201_and_a_handoff_code(h: RealM17Harness) -> None:
    status, body, cookies = await h._request(
        "createFirstAdmin", setup_token=h.first_run_token(), body=_body()
    )
    assert (status, set(body), cookies) == (201, {"handoff_code"}, ())
    assert body["handoff_code"]
    # The handoff code is the only thing in the body, and it signs the first admin in.
    session = await h.complete_login(SecretStr(str(body["handoff_code"])), "v-1")
    me = await h.current_user(session)
    assert (me["email"], me["is_operator"], me["role"]) == (OPERATOR, True, "owner")
    assert (await h.public_origins()).ui_origins == [UI_ORIGIN]
    assert _rows(h) == (1, 1, 1, 1)
    assert _link_live(h) is False


async def test_the_link_is_used_up_exactly_once(h: RealM17Harness) -> None:
    token = h.first_run_token()
    first, _, _ = await h._request("createFirstAdmin", setup_token=token, body=_body())
    assert first == 201
    again, body, _ = await h._request(
        "createFirstAdmin", setup_token=token, body=_body("second@example.com")
    )
    assert (again, h._error_code(body)) == (401, "setup.token_invalid")
    assert _rows(h) == (1, 1, 1, 1)


async def test_a_failure_inside_the_transaction_rolls_it_back_and_leaves_the_link(
    h: RealM17Harness,
) -> None:
    """Contract M17 section 3's reason for one transaction, driven rather than reasoned about.

    After the failure: no user, no operator row, no workspace, no membership, no recorded origin
    -- and the link still works, so the operator retries the same link and succeeds.
    """
    from oaf_api.m01_identity.first_admin import PostgresSetupHooks

    broken = PostgresSetupHooks(h.engine, h.m02.tenancy, _OriginWriteFails(h.setup))
    real = h.hooks
    h.hooks = broken
    try:
        status, body, _ = await h._request(
            "createFirstAdmin", setup_token=h.first_run_token(), body=_body()
        )
    finally:
        h.hooks = real
    assert status == 500
    assert _rows(h) == (0, 0, 0, 0)
    assert UI_ORIGIN not in (await h.public_origins()).ui_origins
    assert _link_live(h) is True
    # The same link, used again, now works: that is what "the link can be used again" means.
    retried, retried_body, _ = await h._request(
        "createFirstAdmin", setup_token=h.first_run_token(), body=_body()
    )
    assert (retried, set(retried_body)) == (201, {"handoff_code"})
    assert _rows(h) == (1, 1, 1, 1)


async def test_the_recovery_route_answers_200_a_handoff_code_and_spends_its_link(
    h: RealM17Harness,
) -> None:
    """The recovery half, with the finish planted as A34 leaves it.

    ``completed_at`` set and the unused link cleared, which is what recording step 7 writes; the
    step routes that reach it are deselected in the contract suite
    (tests/contract/test_m17_real.py). The recovery link is then the real ``oaf-admin
    setup-link``'s, which derives ``recovery`` from that ``completed_at``.
    """
    await h._request("createFirstAdmin", setup_token=h.first_run_token(), body=_body())
    _finish(h)
    recovery = await h.setup_link()
    status, body, cookies = await h._request(
        "recoverOperatorAccess",
        setup_token=recovery,
        body={
            "email": OPERATOR,
            "password": NEW_PASSWORD,
            "verifier_hash": hashlib.sha256(b"v-9").hexdigest(),
        },
    )
    assert (status, set(body), cookies) == (200, {"handoff_code"}, ())
    assert _link_live(h) is False
    # The new password works and the old one does not.
    await h.login(OPERATOR, NEW_PASSWORD)
    with pytest.raises(ApiError) as caught:
        await h.login(OPERATOR, PASSWORD)
    assert caught.value.code == "auth.invalid_credentials"
    # And the handoff signs the recovered operator in, with no second factor enrolled.
    session = await h.complete_login(SecretStr(str(body["handoff_code"])), "v-9")
    assert (await h.current_user(session))["two_factor_enrolled"] is False


async def test_each_first_run_route_refuses_the_other_purpose(h: RealM17Harness) -> None:
    """A135 is what makes this answerable: A33 would admit either (contract M17 section 2c)."""
    first_run = h.first_run_token()
    status, body, _ = await h._request(
        "recoverOperatorAccess",
        setup_token=first_run,
        body={
            "email": OPERATOR,
            "password": NEW_PASSWORD,
            "verifier_hash": hashlib.sha256(b"v-9").hexdigest(),
        },
    )
    assert (status, h._error_code(body)) == (401, "setup.token_invalid")
    assert _link_live(h) is True
    recovery = h._issue(SecretStr("planted-recovery-link-2"), "recovery")
    refused, refused_body, _ = await h._request(
        "createFirstAdmin", setup_token=recovery, body=_body()
    )
    assert (refused, h._error_code(refused_body)) == (401, "setup.token_invalid")
    assert _rows(h) == (0, 0, 0, 0)
    assert _link_live(h) is True


async def test_the_first_admin_is_refused_once_any_user_exists_and_nothing_is_left_behind(
    h: RealM17Harness,
) -> None:
    """A131's refusal is ``auth.setup_already_done`` for **any** user (ruled 2026-10-31).

    It is reached after M2 has already created a workspace in the same transaction, so the thing
    worth asserting is that the rollback takes that workspace with it -- a refusal that left a
    stray tenant behind would be a 409 that had changed the installation.
    """
    await h.user("plain@example.com")
    assert _rows(h) == (1, 0, 0, 0)
    status, body, _ = await h._request(
        "createFirstAdmin", setup_token=h.first_run_token(), body=_body()
    )
    assert (status, h._error_code(body)) == (409, "auth.setup_already_done")
    assert _rows(h) == (1, 0, 0, 0)
    assert _link_live(h) is True


# ------------------------------------------------------------------------------------ helpers


def _finish(h: RealM17Harness) -> None:
    """The finish as A34 writes it when it records step 7: ``completed_at``, and no unused link."""
    h.su.execute(
        "UPDATE m17_setup.setup_state SET completed_at = now(), setup_token_hash = NULL "
        "WHERE id = 1"
    )
    h.su.commit()


def _recovery_body(email: str = OPERATOR, verifier: str = "v-9") -> dict[str, Any]:
    return {
        "email": email,
        "password": NEW_PASSWORD,
        "verifier_hash": hashlib.sha256(verifier.encode()).hexdigest(),
    }


def _first_workspace(h: RealM17Harness) -> tuple[str, str | None, int, int]:
    """The first workspace's ``create`` row and its key: creator, key state, queued key jobs, keys.

    Read as the cluster administrator, because none of the three tables is the test's to read.
    """
    row = h.su.execute(
        'SELECT o."by", o.key_state, '
        "  (SELECT count(*) FROM oaf.jobs j WHERE j.kind = 'create_tenant_key' "
        "     AND j.lifecycle_id = o.id AND j.state IN ('queued', 'taken')), "
        "  (SELECT count(*) FROM m03_vault.tenant_keys k WHERE k.tenant_id = o.target_tenant_id) "
        "FROM oaf.lifecycle_ops o WHERE o.op = 'create'"
    ).fetchall()
    h.su.rollback()
    assert len(row) == 1, f"{len(row)} create rows, expected the first workspace's alone"
    by, state, jobs, keys = row[0]
    return str(by), None if state is None else str(state), int(jobs), int(keys)


def _active_master_key(h: RealM17Harness) -> str | None:
    row = h.su.execute("SELECT active_key_id FROM m03_vault.vault_state WHERE id = 1").fetchone()
    h.su.rollback()
    return None if row is None or row[0] is None else str(row[0])


def _app_with(h: RealM17Harness, keys: Any = None, key_jobs: Any = None) -> FastAPI:
    """M17's router, with ``keys`` for step 3, and M1's ``/v1/me`` routes, behind the **real**
    resolver -- so every call here passes the first-admin gate exactly as the process's do."""
    app = FastAPI()
    install_error_handler(app)
    app.state.me = Me(h.engine, h.m01.audit_log, h.m02.service)
    set_context_resolver(h.m01.http_resolver)
    app.include_router(
        setup_router(
            h.setup,
            h.m01.operator_check,
            h.hooks,
            keys if keys is not None else h.keys,
            ProviderTestsOverPages(h.providers),
            h.feed,
            None,
            key_jobs,
        ),
        prefix="/v1",
    )
    app.include_router(me_router, prefix="/v1")
    return app


async def _call(
    app: FastAPI, method: str, path: str, session: Session
) -> tuple[int, str | None, dict[str, Any]]:
    headers = {"Authorization": f"Bearer {session.access_token.get_secret_value()}"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        reply = await client.request(method, path, headers=headers)
    data = reply.json() if reply.content else {}
    data = data if isinstance(data, dict) else {}
    error = data.get("error")
    return reply.status_code, error.get("code") if isinstance(error, dict) else None, data


async def _admin_session(h: RealM17Harness, verifier: str = "v-1") -> Session:
    body = {**_body(), "verifier_hash": hashlib.sha256(verifier.encode()).hexdigest()}
    status, reply, _ = await h._request(
        "createFirstAdmin", setup_token=h.first_run_token(), body=body
    )
    assert status == 201, reply
    return await h.complete_login(SecretStr(str(reply["handoff_code"])), verifier)


# ---------------------------------------------------------------- a real first boot, end to end


class _M3Seal:
    """M3's real ``seal_installation_value`` and ``open_installation_value``, asked of whichever
    ``PostgresVault`` the harness holds at the moment of the call: creating the first master key
    reboots the vault, and a seal bound to the vault from before would still be closed."""

    def __init__(self, h: RealM17Harness) -> None:
        self._vault = h.m02.m03

    async def seal_installation_value(self, purpose: Any, context: str, value: Any) -> bytes:
        return await self._vault.real.seal_installation_value(purpose, context, value)

    async def open_installation_value(self, purpose: Any, context: str, sealed: bytes) -> Any:
        return await self._vault.real.open_installation_value(purpose, context, sealed)

    async def installation_scan_version(self) -> int:
        return int(await self._vault.real.installation_scan_version())

    async def report_sealed_values(self, owner: Any, counts: Any, *, scanned_version: int) -> None:
        await self._vault.real.report_sealed_values(owner, counts, scanned_version=scanned_version)


def _seal_with_m3(h: RealM17Harness) -> None:
    """M1's two-factor service over M3's real seal instead of the harness's ``SealingVault``."""
    h.m01.two_factor = TwoFactorService(
        h.m01.auth_engine, totp_math.SeedStore(_M3Seal(h)), h.m01.ordered_audit, h.m01.sessions
    )


class _NoKeyOnTheFirstAdmin:
    """The negative control: the real ``MasterKeys``, except that ``createFirstAdmin``'s call --
    the one under the setup link -- makes no key, as before the 2026-11-05 ruling."""

    def __init__(self, inner: MasterKeys) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def create_initial_master_key(
        self, ctx: Any = None, *, setup_token_hash: SecretStr | None = None
    ) -> Any:
        if setup_token_hash is not None:
            raise ApiError("vault.master_key_exists", status=409)
        return await self._inner.create_initial_master_key(ctx)


def _real_keys(h: RealM17Harness, entries: list[AuditEntry]) -> tuple[MasterKeys, Any]:
    """The real ``MasterKeys`` over the harness's vault, with the process's own composition after
    the first key (``after_first_master_key``), and the same key-worker pass the route runs."""
    vault = h.m02.m03

    async def record(entry: AuditEntry) -> None:
        entries.append(entry)

    worker = KeyWorker(
        keys=SignupKeys(service=vault.service, master=vault.master, audit=record),
        service=vault.service,
        backoff_s=(),
    )
    key_jobs = run_key_jobs(worker)
    keys = MasterKeys(
        app=vault.app,
        service=vault.service,
        master=vault.master,
        backup_dir=vault.key_dir,
        kms=False,
        rotation_period=timedelta(days=365),
        retention=timedelta(days=35),
        audit=record,
        key_created=after_first_master_key(vault._reboot, key_jobs),
    )
    return keys, key_jobs


async def _first_admin_through(h: RealM17Harness, app: FastAPI) -> Session:
    """``createFirstAdmin`` over ``app`` with the setup link, then the handoff."""
    headers = {"Authorization": f"Setup {h.first_run_token().get_secret_value()}"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        reply = await client.post("/v1/setup/admin", headers=headers, json=_body())
    assert reply.status_code == 201, reply.text
    return await h.complete_login(SecretStr(str(reply.json()["handoff_code"])), "v-1")


async def test_a_first_boot_with_no_master_key_makes_the_keys_before_the_admin_and_enrols(
    first_boot: RealM17Harness,
) -> None:
    """The rulings of 2026-11-05, driven on an install with no master key and M3's real seal.

    ``createFirstAdmin`` (contract step 2) makes the master key and the first installation key
    under the setup link before A131 spends it, writes the admin, and the key-worker pass after it
    keys the first workspace. Enrolment then seals the seed with the real installation key, steps 1
    and 2 are recorded, step 3 answers the **existing** key and completes on the confirmed backup,
    after which ``createMasterKey`` refuses. The workspace is usable: a secret stored under its key
    opens again.
    """
    h = first_boot
    assert _active_master_key(h) is None, "the harness was meant to leave no master key"
    entries: list[AuditEntry] = []
    keys, key_jobs = _real_keys(h, entries)
    app = _app_with(h, keys, key_jobs)
    _seal_with_m3(h)

    session = await _first_admin_through(h, app)
    key_id = _active_master_key(h)
    assert key_id is not None
    assert _first_workspace(h) == ("setup", "key_created", 0, 1)
    ctx = await h.m01.resolve(session)
    created = [e for e in entries if e.action == "vault.tenant_key.created"]
    assert [(e.scope, e.tenant_id, e.target_kind, e.target_id) for e in created] == [
        ("installation", None, "tenant", ctx.tenant_id)
    ]

    # Enrolment through M3's own seal, which needs the installation key made above.
    await h.enrol_two_factor(session)
    sealed = h.su.execute("SELECT installation_key_version FROM m01_identity.two_factor").fetchall()
    assert sealed == [(1,)]
    await h.setup.record_step("done", 1, ctx=ctx)
    await h.setup.record_step("done", 2, ctx=ctx)

    # Step 3: the existing key's status, not a second key, and done once the backup is confirmed.
    status, code, reply = await _call(app, "POST", "/v1/setup/master-key", session)
    assert (status, code) == (200, None), reply
    assert (reply["key_id"], reply["backup_confirmed"]) == (key_id, False)
    passphrase = SecretStr("planted-backup-passphrase")
    backup = await keys.export_sealed_backup(ctx, key_id, passphrase)
    await keys.confirm_backup(ctx, backup, passphrase)
    await h.setup.record_step("done", 3, ctx=ctx)
    again = await _call(app, "POST", "/v1/setup/master-key", session)
    assert again[:2] == (409, "setup.master_key_exists")
    assert _active_master_key(h) == key_id

    value = SecretValue(kind="api_key", fields={"api_key": SecretStr("planted-first-secret")})
    meta = await h.m02.m03.real.create_secret(ctx, "first", value)
    used = await h.m02.m03.real.for_module("M4").use_secret(ctx, meta.id, "key_test")
    assert used.fields["api_key"].get_secret_value() == "planted-first-secret"


async def test_without_the_key_on_the_first_admin_enrolment_cannot_seal(
    first_boot: RealM17Harness,
) -> None:
    """Negative control for the test above: ``createFirstAdmin`` made to skip the key, as before
    the ruling. The admin is written, no master key exists, and enrolment fails at M3's seal with
    ``vault.unavailable`` -- the step 2 / step 3 deadlock the ruling removed, caught here because
    the seal is the real one."""
    h = first_boot
    entries: list[AuditEntry] = []
    keys, key_jobs = _real_keys(h, entries)
    app = _app_with(h, _NoKeyOnTheFirstAdmin(keys), key_jobs)
    _seal_with_m3(h)

    session = await _first_admin_through(h, app)
    assert _active_master_key(h) is None
    assert _first_workspace(h) == ("setup", "pending_key", 1, 0)
    with pytest.raises(ApiError) as caught:
        await h.enrol_two_factor(session)
    assert caught.value.code == "vault.unavailable"


async def _first_boot_prints_the_link(h: RealM17Harness, tmp_path: Path) -> SecretStr:
    """``oaf-admin first-boot`` itself, as the install's one-shot runs it, under ``oaf_firstboot``.

    The harness plants a first-run link as the superuser, which is what kept every earlier test
    from seeing that nothing recorded step 1: it is removed here so the link and the step are both
    first boot's own. No token directory is mounted, so the run registers nothing and mints.
    """
    h.su.execute(
        "UPDATE m17_setup.setup_state SET setup_token_hash = NULL, token_created_at = NULL, "
        "token_expires_at = NULL, token_purpose = NULL WHERE id = 1"
    )
    h.su.commit()
    out = io.StringIO()
    settings = Settings(
        env="dev",
        database_url=SecretStr(h.install.url(FIRSTBOOT, h.database)),
        database_name=h.database,
    )
    report = await fb.first_boot(
        settings, tokens_root=tmp_path / "no-token-volumes", require_mounts=False, out=out
    )
    assert report.link == "minted"
    lines = [ln for ln in out.getvalue().splitlines() if ln.startswith(fb.LINK_PREFIX)]
    # The count and never the output: printing it would put a live link into the test log.
    assert len(lines) == 1, f"first-boot printed {len(lines)} setup links, expected 1"
    return SecretStr(lines[0].rsplit("#", 1)[1])


async def test_first_boot_records_step_1_so_the_first_admin_can_complete_step_2(
    first_boot: RealM17Harness, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real first run, from the one-shot to step 2, with nothing recorded for it.

    ``first-boot`` mints the link; ``getSetupStatus`` then answers step 1 done, which is what the
    UI's wizard reads and does not offer to complete. The first admin is made with the printed
    link, enrols, and records step 2 through ``completeSetupStep`` -- which A34 refused as
    ``setup.step_out_of_order`` while step 1 was pending, so setup could not finish on a real
    install at all.
    """
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, UI_ORIGIN)
    monkeypatch.delenv(ADMIN_URL_ENV, raising=False)
    h = first_boot
    h._link = await _first_boot_prints_the_link(h, tmp_path)

    status = await h.setup_status()
    assert status.open
    assert status.steps == {1: "done", **{n: "pending" for n in range(2, 8)}}

    entries: list[AuditEntry] = []
    keys, key_jobs = _real_keys(h, entries)
    app = _app_with(h, keys, key_jobs)
    _seal_with_m3(h)
    session = await _first_admin_through(h, app)
    await h.enrol_two_factor(session)

    headers = {"Authorization": f"Bearer {session.access_token.get_secret_value()}"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        reply = await client.post("/v1/setup/steps/2", headers=headers, json={"state": "done"})
    assert reply.status_code == 200, reply.text
    steps = {int(row["step"]): row["state"] for row in reply.json()["steps"]}
    assert steps == {1: "done", 2: "done", **{n: "pending" for n in range(3, 8)}}
    assert (await h.setup_status()).steps == steps


# ------------------------------------------------------------------- the first-admin gate (P2-5)


async def test_the_first_admin_session_is_admitted_only_to_enrolment_until_it_enrols(
    first_boot: RealM17Harness,
) -> None:
    """M01 section 2, the first-admin exception, through the real resolver: ``getCurrentUser`` and
    ``getSetupStatus`` answer, ``listMyMemberships`` and the operator gate answer
    ``auth.two_factor_enrolment_required``, and confirming enrolment lifts all of it at once."""
    h = first_boot
    session = await _admin_session(h)
    app = _app_with(h)
    assert (await _call(app, "GET", "/v1/me", session))[:2] == (200, None)
    assert (await _call(app, "GET", "/v1/setup", session))[:2] == (200, None)
    refused = "auth.two_factor_enrolment_required"
    assert (await _call(app, "GET", "/v1/me/memberships", session))[:2] == (403, refused)
    assert (await _call(app, "POST", "/v1/setup/master-key", session))[:2] == (403, refused)
    with pytest.raises(ApiError) as caught:
        await h.require_operator(session)
    assert caught.value.code == refused

    await h.enrol_two_factor(session)
    assert (await _call(app, "GET", "/v1/me/memberships", session))[:2] == (200, None)
    await h.require_operator(session)


async def test_a_recovered_operator_is_admitted_only_to_enrolment_again(
    h: RealM17Harness,
) -> None:
    """The same gate after ``recoverOperatorAccess``, which deletes the enrolment: the operator was
    enrolled and admitted everywhere, and the recovered session is held to enrolling again."""
    session = await _admin_session(h)
    await h.enrol_two_factor(session)
    app = _app_with(h)
    assert (await _call(app, "GET", "/v1/me/memberships", session))[:2] == (200, None)
    _finish(h)
    link = await h.setup_link()
    status, body, _ = await h._request(
        "recoverOperatorAccess", setup_token=link, body=_recovery_body()
    )
    assert status == 200, body
    recovered = await h.complete_login(SecretStr(str(body["handoff_code"])), "v-9")
    refused = "auth.two_factor_enrolment_required"
    assert (await _call(app, "GET", "/v1/me", recovered))[:2] == (200, None)
    assert (await _call(app, "GET", "/v1/me/memberships", recovered))[:2] == (403, refused)
    with pytest.raises(ApiError) as caught:
        await h.require_operator(recovered)
    assert caught.value.code == refused
    await h.enrol_two_factor(recovered)
    assert (await _call(app, "GET", "/v1/me/memberships", recovered))[:2] == (200, None)


# ---------------------------------------------------------- A132 spends the link on any address


async def test_a_wrong_address_spends_the_recovery_link(h: RealM17Harness) -> None:
    """Ruled on oaf-api#277: A132 consumes before it looks the address up, and an address that is
    not the operator's commits that consume. So one link tests one address."""
    await _admin_session(h)
    _finish(h)
    link = await h.setup_link()
    status, body, _ = await h._request(
        "recoverOperatorAccess", setup_token=link, body=_recovery_body("nobody@example.com")
    )
    assert (status, h._error_code(body)) == (404, "auth.user_not_found")
    assert _link_live(h) is False
    again, again_body, _ = await h._request(
        "recoverOperatorAccess", setup_token=link, body=_recovery_body()
    )
    assert (again, h._error_code(again_body)) == (401, "setup.token_invalid")
    # Nothing else was written: the operator's old password still works.
    await h.login(OPERATOR, PASSWORD)


async def test_a_recovery_link_is_refused_while_setup_is_open(h: RealM17Harness) -> None:
    """A135 for ``recovery`` requires ``completed_at``, so a recovery link on an open install --
    which ``setup-link`` never prints, so it is planted -- is refused without being spent."""
    await _admin_session(h)
    link = h._issue(SecretStr("planted-recovery-link-open"), "recovery")
    status, body, _ = await h._request(
        "recoverOperatorAccess", setup_token=link, body=_recovery_body()
    )
    assert (status, h._error_code(body)) == (401, "setup.token_invalid")
    assert _link_live(h) is True


# ------------------------------------------- the link replaced mid-transaction (P2-3, finding 6)


class _ReplacedBeforeTheOriginWrite:
    """M17's service, with the real ``oaf-admin setup-link`` run just before A35.

    That is the interleaving finding 6 was about: the command replaces the link without taking
    the first-run transaction's advisory lock, after that transaction has read the link and before
    A35 validates it against the row. Everything else is the real service.
    """

    def __init__(self, h: RealM17Harness) -> None:
        self._h = h
        self._inner = h.setup
        self.replaced: SecretStr | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def write_origins(self, *args: Any, **kwargs: Any) -> Any:
        self.replaced = await self._h.setup_link()
        return await self._inner.write_origins(*args, **kwargs)


async def test_a_link_replaced_mid_transaction_answers_token_invalid_and_writes_nothing(
    h: RealM17Harness,
) -> None:
    """A35 refuses inside its definer (``42501``); ``PostgresSetup._rows`` turns that into a 500
    ``ApiError`` before it leaves, and the re-read after the rollback answers
    ``setup.token_invalid`` because the presented link is gone. The replacing link then works."""
    presented = h.first_run_token()
    replacing = _ReplacedBeforeTheOriginWrite(h)
    real, h.hooks = h.hooks, PostgresSetupHooks(h.engine, h.m02.tenancy, replacing)
    try:
        status, body, _ = await h._request("createFirstAdmin", setup_token=presented, body=_body())
    finally:
        h.hooks = real
    assert (status, h._error_code(body)) == (401, "setup.token_invalid")
    assert _rows(h) == (0, 0, 0, 0)
    assert replacing.replaced is not None
    retried, _, _ = await h._request(
        "createFirstAdmin", setup_token=replacing.replaced, body=_body()
    )
    assert retried == 201


async def test_the_mid_transaction_answer_is_the_re_read_s(
    h: RealM17Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The negative control for the test above: with the re-read answering "still live", the same
    interleaving is the 500 it used to be. So the 401 above is the re-read's answer and not a
    refusal that would have happened anyway."""

    async def still_live(self: PostgresSetupHooks, setup_token: SecretStr) -> bool:
        return True

    monkeypatch.setattr(PostgresSetupHooks, "_link_still_live", still_live)
    replacing = _ReplacedBeforeTheOriginWrite(h)
    real, h.hooks = h.hooks, PostgresSetupHooks(h.engine, h.m02.tenancy, replacing)
    try:
        status, _, _ = await h._request(
            "createFirstAdmin", setup_token=h.first_run_token(), body=_body()
        )
    finally:
        h.hooks = real
    assert status == 500
    assert _rows(h) == (0, 0, 0, 0)


# ------------------------------------------------------ two first admins at once (P2-4)


class _Barrier:
    """Wraps one awaitable step: counts who is inside it and holds them there until released."""

    def __init__(self) -> None:
        self.inside = 0
        self.most_inside = 0
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def hold(self, step: Callable[[], Awaitable[Any]]) -> Any:
        self.inside += 1
        self.most_inside = max(self.most_inside, self.inside)
        self.entered.set()
        try:
            await asyncio.wait_for(self.release.wait(), timeout=30)
            return await step()
        finally:
            self.inside -= 1


class _HeldTenancy:
    """M2's tenancy with ``create_personal_tenant`` behind a barrier: step 2 of five, after the
    Python lock and the re-read, before A131."""

    def __init__(self, inner: Any, barrier: _Barrier) -> None:
        self._inner = inner
        self._barrier = barrier

    def joined(self, conn: Any) -> Any:
        return self._inner.joined(conn)

    async def create_personal_tenant(self, *args: Any, **kwargs: Any) -> Any:
        return await self._barrier.hold(lambda: self._inner.create_personal_tenant(*args, **kwargs))


class _HeldOrigins:
    """M17's service with A35 behind a barrier: step 4, after A131 has run and taken its lock."""

    def __init__(self, inner: Any, barrier: _Barrier) -> None:
        self._inner = inner
        self._barrier = barrier

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def write_origins(self, *args: Any, **kwargs: Any) -> Any:
        return await self._barrier.hold(lambda: self._inner.write_origins(*args, **kwargs))


async def _advisory_waiters(h: RealM17Harness, expected: int) -> int:
    """How many backends of this database wait on an advisory lock, polled until ``expected`` is
    seen or two seconds pass. Each read is its own transaction: inside one, Postgres serves the
    activity view from a snapshot and a wait that began later would never appear."""
    seen = 0
    for _ in range(40):
        row = h.su.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND wait_event_type = 'Lock' AND wait_event = 'advisory'"
        ).fetchone()
        h.su.rollback()
        seen = int(row[0]) if row is not None else 0
        if seen >= expected:
            return seen
        await asyncio.sleep(0.05)
    return seen


async def _two_first_admins(
    h: RealM17Harness, hooks: PostgresSetupHooks, barrier: _Barrier
) -> tuple[list[Any], int]:
    """Both calls started together; once the first is inside the barrier, how many backends wait
    on an advisory lock; then release, and both outcomes."""
    token = h.first_run_token()

    async def one(email: str) -> Any:
        return await hooks.create_first_admin(
            email,
            SecretStr(PASSWORD),
            "Operator",
            "en",
            hashlib.sha256(b"v-1").hexdigest(),
            setup_token=token,
            ui_origin=UI_ORIGIN,
        )

    calls = [asyncio.create_task(one("a@example.com")), asyncio.create_task(one("b@example.com"))]
    try:
        await asyncio.wait_for(barrier.entered.wait(), timeout=30)
        waiting = await _advisory_waiters(h, 1)
        # A moment more, so a second caller that is *not* blocked has time to reach the barrier.
        await asyncio.sleep(0.3)
    finally:
        barrier.release.set()
    outcomes = await asyncio.wait_for(asyncio.gather(*calls, return_exceptions=True), timeout=60)
    return list(outcomes), waiting


def _one_admin_and_one_refusal(outcomes: list[Any]) -> None:
    codes = sorted(o.code if isinstance(o, ApiError) else "created" for o in outcomes)
    assert codes == ["created", "setup.token_invalid"], outcomes


async def test_two_first_admins_at_once_serialise_on_the_link_lock(h: RealM17Harness) -> None:
    """The Python lock (``_LOCK_LINK``) is the first statement, so the second caller waits on it
    holding nothing: while the first is inside step 2, the second is an advisory-lock waiter and
    has not reached step 2. Released, one admin is created and the other answers
    ``setup.token_invalid`` -- not a 500."""
    barrier = _Barrier()
    hooks = PostgresSetupHooks(h.engine, _HeldTenancy(h.m02.tenancy, barrier), h.setup)
    outcomes, waiting = await _two_first_admins(h, hooks, barrier)
    assert waiting == 1
    assert barrier.most_inside == 1
    _one_admin_and_one_refusal(outcomes)
    assert _rows(h) == (1, 1, 1, 1)


async def test_without_the_link_lock_both_reach_step_2_together(
    h: RealM17Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Negative control for the test above: the Python lock replaced by a statement that takes
    none, and both callers are inside step 2 at once with no advisory waiter. So the test above is
    measuring that lock, and would go red without it."""
    monkeypatch.setattr(first_admin, "_LOCK_LINK", text("SELECT CAST(:token AS text)"))
    barrier = _Barrier()
    hooks = PostgresSetupHooks(h.engine, _HeldTenancy(h.m02.tenancy, barrier), h.setup)
    outcomes, waiting = await _two_first_admins(h, hooks, barrier)
    assert waiting == 0
    assert barrier.most_inside == 2
    # A131's own lock and A32's row lock still let only one through.
    _one_admin_and_one_refusal(outcomes)
    assert _rows(h) == (1, 1, 1, 1)


async def test_a131_takes_the_link_lock_itself(
    h: RealM17Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A131's own ``pg_advisory_xact_lock`` is a wall of its own, for a caller that did not take
    the Python lock first. With that lock removed from Python, the first caller held inside step 4
    (after A131) leaves the second waiting on the advisory lock **inside A131**, short of step 4."""
    monkeypatch.setattr(first_admin, "_LOCK_LINK", text("SELECT CAST(:token AS text)"))
    barrier = _Barrier()
    hooks = PostgresSetupHooks(h.engine, h.m02.tenancy, _HeldOrigins(h.setup, barrier))
    outcomes, waiting = await _two_first_admins(h, hooks, barrier)
    assert waiting == 1
    assert barrier.most_inside == 1
    _one_admin_and_one_refusal(outcomes)


async def test_without_a131_s_lock_the_second_caller_passes_a131(
    h: RealM17Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Negative control for the test above: A131 planted without its ``PERFORM
    pg_advisory_xact_lock`` (as the cluster administrator, keeping owner and grants), and the
    second caller is no longer an advisory waiter -- it passes A131 and reaches step 4 as well.
    The link still admits one admin: A35 and A32 lock ``setup_state`` and re-check the link."""
    module = importlib.import_module(
        "oaf_api.m01_identity.migrations.versions.0019_first_admin_rows"
    )
    unlocked = module.CREATE_FIRST_ADMIN.replace(
        "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1
    ).replace("  PERFORM pg_advisory_xact_lock(3, hashtext(p_token_hash));\n", "", 1)
    assert "pg_advisory_xact_lock" not in unlocked
    h.su.execute(unlocked)
    h.su.commit()
    monkeypatch.setattr(first_admin, "_LOCK_LINK", text("SELECT CAST(:token AS text)"))
    barrier = _Barrier()
    hooks = PostgresSetupHooks(h.engine, h.m02.tenancy, _HeldOrigins(h.setup, barrier))
    outcomes, waiting = await _two_first_admins(h, hooks, barrier)
    assert waiting == 0
    assert barrier.most_inside == 2
    assert sorted(o.code if isinstance(o, ApiError) else "created" for o in outcomes)[0] == (
        "created"
    )
