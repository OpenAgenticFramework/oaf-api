# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``register_service_identity`` against the real definer and ``oaf.verify_service_token``.

oaf-api#154. Every admission is paired with a refusal, so a check that admits anything cannot pass:
a token registered through the operation is admitted and one never registered is refused; a token
registered for one service resolves to that service and never to another, and also fails an
internal operation that admits only the other; and the registering path is refused **by the
database** to every login but ``oaf_maint``, ``oaf_app`` first among them.

Tokens here are generated per test and live only in memory; nothing writes one to a file or a log.
"""

import hashlib
import logging
import threading
import time
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta
from typing import Protocol

import httpx2 as httpx
import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.db import create_engine
from oaf_kernel.internal.contract import contract, operation
from oaf_kernel.internal.identity import AUTHORIZATION
from psycopg import errors
from pydantic import BaseModel, SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.bootstrap import roster
from oaf_api.db.guard.manifest import APPLICATION_ROLES, MAINT, SWEEPER
from oaf_api.internal_app import build_internal_app
from oaf_api.m01_identity.service_identity import (
    SERVICE_TOKEN_OVERLAP,
    ServiceIdentities,
    ServiceIdentityRefused,
    generate_service_token,
    service_token_hash,
)
from oaf_api.scheduler.jobs import SERVICE_TOKEN_SWEEP, service_token_sweep
from oaf_api.scheduler.loop import advisory_lock, run_once
from oaf_api.settings import Settings

from .conftest import Install, admin, url_for

REGISTER = "oaf.register_service_identity(text, text)"
REVOKE = "oaf.revoke_service_identity(text, text)"
SWEEP = "oaf.sweep_expired_service_identities()"


def _maint_password(install: Install) -> str:
    """Bootstrap prints the maintenance password once, as its last line, and writes it nowhere."""
    install.ensure()
    lines = [ln for ln in install.operator_output.splitlines() if ln.strip()]
    return lines[-1].strip()


@pytest.fixture
async def maint(install: Install, fresh_db: str) -> AsyncIterator[AsyncEngine]:
    engine = create_engine(url_for(MAINT, _maint_password(install), fresh_db))
    yield engine
    await engine.dispose()


@pytest.fixture
def registry(maint: AsyncEngine) -> ServiceIdentities:
    return ServiceIdentities(maint)


@pytest.fixture
def app_db(install: Install, fresh_db: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(install.url("oaf_app", fresh_db), autocommit=True) as conn:
        yield conn


@pytest.fixture
def su(fresh_db: str) -> Iterator[psycopg.Connection]:
    with admin(fresh_db) as conn:
        yield conn


def _verify(conn: psycopg.Connection, token: SecretStr | None) -> str | None:
    value = None if token is None else token.get_secret_value()
    row = conn.execute("SELECT oaf.verify_service_token(%s)", (value,)).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def _hashes(su: psycopg.Connection, service: str) -> set[str]:
    rows = su.execute(
        "SELECT token_hash FROM oaf.service_identities WHERE service = %s", (service,)
    ).fetchall()
    return {r[0] for r in rows}


# ------------------------------------------------------------------- the hash the reader expects


def test_the_hash_is_what_verify_service_token_computes(su: psycopg.Connection) -> None:
    token = generate_service_token()
    row = su.execute(
        "SELECT encode(sha256(convert_to(%s, 'UTF8')), 'hex')", (token.get_secret_value(),)
    ).fetchone()
    assert row == (service_token_hash(token),)
    # 256 random bits, and never the same twice.
    assert len(token.get_secret_value()) == 43
    assert generate_service_token().get_secret_value() != token.get_secret_value()


# ------------------------------------------------------------------- admitted only when registered


async def test_a_registered_token_is_admitted_and_an_unregistered_one_refused(
    registry: ServiceIdentities, app_db: psycopg.Connection
) -> None:
    token = generate_service_token()
    stranger = generate_service_token()
    assert _verify(app_db, token) is None  # before: refused, so "after" below means something
    await registry.register_service_identity("api", service_token_hash(token))
    assert _verify(app_db, token) == "api"
    assert _verify(app_db, stranger) is None
    assert _verify(app_db, None) is None
    # Presenting the stored hash instead of the token is not the token.
    assert _verify(app_db, SecretStr(service_token_hash(token))) is None


async def test_a_token_registered_for_one_service_never_resolves_to_another(
    registry: ServiceIdentities, app_db: psycopg.Connection, su: psycopg.Connection
) -> None:
    auth_token, worker_token = generate_service_token(), generate_service_token()
    await registry.register_service_identity("auth", service_token_hash(auth_token))
    await registry.register_service_identity("worker", service_token_hash(worker_token))
    assert _verify(app_db, auth_token) == "auth"
    assert _verify(app_db, worker_token) == "worker"
    # Nor can one service's hash be registered again for another: it is refused, not moved.
    with pytest.raises(ServiceIdentityRefused) as refused:
        await registry.register_service_identity("worker", service_token_hash(auth_token))
    assert service_token_hash(auth_token) not in str(refused.value)
    assert "auth" not in str(refused.value)
    assert _verify(app_db, auth_token) == "auth"
    assert _hashes(su, "worker") == {service_token_hash(worker_token)}


# ---------------------------------------------- the same property at the internal listener's door


class Ping(BaseModel):
    note: str


@contract(module="m98_probe", major=1)
class OnlyApi(Protocol):
    @operation(callers=frozenset({"api"}), kinds=None, mutating=False, errors=())
    async def ping(self, request: Ping) -> Ping: ...


class _OnlyApi:
    def __init__(self) -> None:
        self.runs = 0

    async def ping(self, request: Ping) -> Ping:
        self.runs += 1
        return request


async def _no_credential_expected(*_: object) -> TenantContext:
    raise AssertionError("a no-tenant operation resolves no credential")


async def test_the_internal_listener_admits_only_the_service_the_token_was_registered_for(
    registry: ServiceIdentities, install: Install, fresh_db: str
) -> None:
    engine = create_engine(install.url("oaf_app", fresh_db))
    probe = _OnlyApi()
    app = build_internal_app(
        Settings(database_url=None, database_password_file=None, env="dev"),
        engine=engine,
        context_resolver=_no_credential_expected,
        cache_refresh_for=None,
    )
    app.state.internal.mount("m98_probe", 1, probe, OnlyApi)
    api_token, auth_token = generate_service_token(), generate_service_token()
    await registry.register_service_identity("api", service_token_hash(api_token))
    await registry.register_service_identity("auth", service_token_hash(auth_token))

    async def call(token: SecretStr) -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://internal.test"
        ) as client:
            reply = await client.post(
                "/internal/m98_probe/v1/ping",
                headers={AUTHORIZATION: f"Service {token.get_secret_value()}"},
                json={"note": "n"},
            )
        return reply.status_code

    try:
        assert await call(api_token) == 200
        assert probe.runs == 1
        # Registered, but for a service the operation does not admit.
        assert await call(auth_token) == 403
        # Never registered.
        assert await call(generate_service_token()) == 401
        assert probe.runs == 1
    finally:
        await engine.dispose()


# ------------------------------------------------------------------------- re-registration


async def test_rotation_keeps_the_two_newest_and_refuses_the_oldest(
    registry: ServiceIdentities, app_db: psycopg.Connection, su: psycopg.Connection
) -> None:
    first, second, third = (generate_service_token() for _ in range(3))
    await registry.register_service_identity("runner", service_token_hash(first))
    await registry.register_service_identity("runner", service_token_hash(second))
    # The overlap: both valid.
    assert _verify(app_db, first) == "runner"
    assert _verify(app_db, second) == "runner"
    await registry.register_service_identity("runner", service_token_hash(third))
    assert _verify(app_db, first) is None
    assert _verify(app_db, second) == "runner"
    assert _verify(app_db, third) == "runner"
    assert _hashes(su, "runner") == {service_token_hash(second), service_token_hash(third)}


async def test_registering_a_held_hash_again_changes_nothing(
    registry: ServiceIdentities, su: psycopg.Connection
) -> None:
    old, new = generate_service_token(), generate_service_token()
    await registry.register_service_identity("api", service_token_hash(old))
    await registry.register_service_identity("api", service_token_hash(new))
    before = su.execute(
        "SELECT id, token_hash, created_at FROM oaf.service_identities ORDER BY id"
    ).fetchall()
    # A retried registration of either held hash: no new row, and the older is not pushed out.
    await registry.register_service_identity("api", service_token_hash(new))
    await registry.register_service_identity("api", service_token_hash(old))
    after = su.execute(
        "SELECT id, token_hash, created_at FROM oaf.service_identities ORDER BY id"
    ).fetchall()
    assert after == before


async def test_an_expired_row_is_neither_kept_through_rotation_nor_revived(
    registry: ServiceIdentities, app_db: psycopg.Connection, su: psycopg.Connection
) -> None:
    stale, live, newest = (generate_service_token() for _ in range(3))
    await registry.register_service_identity("api", service_token_hash(stale))
    su.execute(
        "UPDATE oaf.service_identities SET expires_at = now() - interval '1 minute' "
        "WHERE token_hash = %s",
        (service_token_hash(stale),),
    )
    assert _verify(app_db, stale) is None
    # Registering an expired hash again does not make it valid.
    with pytest.raises(ServiceIdentityRefused):
        await registry.register_service_identity("api", service_token_hash(stale))
    assert _verify(app_db, stale) is None
    await registry.register_service_identity("api", service_token_hash(live))
    await registry.register_service_identity("api", service_token_hash(newest))
    assert _hashes(su, "api") == {service_token_hash(live), service_token_hash(newest)}


def test_concurrent_registrations_are_serialised_and_never_leave_more_than_two(
    install: Install, fresh_db: str, app_db: psycopg.Connection, su: psycopg.Connection
) -> None:
    """Three registrations for one service, open at once. Without serialisation each sees no
    other row, deletes nothing, and three stay valid; with it the later two wait for the first."""
    url = url_for(MAINT, _maint_password(install), fresh_db)
    tokens = [generate_service_token() for _ in range(3)]
    first = psycopg.connect(url)
    first.execute(
        "SELECT oaf.register_service_identity('worker', %s)", (service_token_hash(tokens[0]),)
    )

    def register(token: SecretStr) -> None:
        with psycopg.connect(url) as conn:
            conn.execute(
                "SELECT oaf.register_service_identity('worker', %s)", (service_token_hash(token),)
            )
            conn.commit()

    later = [threading.Thread(target=register, args=(t,)) for t in tokens[1:]]
    try:
        for thread in later:
            thread.start()
        # Both later registrations are waiting on the first one's table lock, read from the
        # server rather than inferred from a sleep: a thread still connecting is not waiting.
        deadline = time.monotonic() + 10
        while True:
            row = su.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND usename = %s AND wait_event_type = 'Lock'",
                (MAINT,),
            ).fetchone()
            if row == (2,):
                break
            assert time.monotonic() < deadline, f"waiting on the lock: {row}"
            time.sleep(0.05)
        assert all(thread.is_alive() for thread in later)
        first.commit()
        for thread in later:
            thread.join(timeout=10)
        assert not any(thread.is_alive() for thread in later)
    finally:
        first.close()
    assert len(_hashes(su, "worker")) == 2
    assert sum(_verify(app_db, t) == "worker" for t in tokens) == 2
    assert _verify(app_db, tokens[0]) is None


def test_a_snapshot_taken_before_the_lock_is_refused(
    install: Install, fresh_db: str, su: psycopg.Connection
) -> None:
    """Under REPEATABLE READ a waiter's snapshot predates the lock and would miss the row the
    previous holder committed, so the definer refuses it rather than serialise nothing."""
    digest = service_token_hash(generate_service_token())
    with psycopg.connect(url_for(MAINT, _maint_password(install), fresh_db)) as conn:
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        with pytest.raises(errors.InvalidTransactionState):
            conn.execute("SELECT oaf.register_service_identity('api', %s)", (digest,))
    assert su.execute("SELECT count(*) FROM oaf.service_identities").fetchone() == (0,)


async def test_malformed_arguments_are_refused_at_both_layers(
    registry: ServiceIdentities, su: psycopg.Connection
) -> None:
    good = service_token_hash(generate_service_token())
    for service, digest in (
        ("Api", good),
        ("oaf-api", good.upper()),
        ("", good),
        ("api", good[:-1]),
        ("api", "z" * 64),
        (None, good),
        ("api", None),
    ):
        with pytest.raises(ServiceIdentityRefused):
            await registry.register_service_identity(service, digest)  # type: ignore[arg-type]
        with su.transaction(), pytest.raises(errors.InvalidParameterValue):
            with su.transaction():
                su.execute("SET LOCAL ROLE oaf_maint")
                su.execute("SELECT oaf.register_service_identity(%s, %s)", (service, digest))
    assert su.execute("SELECT count(*) FROM oaf.service_identities").fetchone() == (0,)


# ----------------------------------------------------- refused at the database to everyone else


def test_only_oaf_maint_can_execute_the_writer(su: psycopg.Connection) -> None:
    can = {
        r.name
        for r in roster()
        if su.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (r.name, REGISTER)
        ).fetchone()
        == (True,)
    }
    # oaf_owner owns the function; oaf_maint is granted it. No application role, no other login.
    #
    # **This set is deliberately not widened**, and oaf-api#133 is why it is worth saying so here.
    # First boot also has to register a service identity, and it runs under a login whose password
    # sits on the secrets volume -- so it reaches this writer through M17's own
    # ``oaf.first_boot_register_service``, which refuses once setup is finished. Granting this
    # function to that login instead would have been one line and would have handed anyone holding
    # that volume the ability to register a chosen token's hash for an admitted service on a
    # running installation, which the rotation overlap of ADR 0020 point 3 then honours alongside
    # the real one. The set is the guard; see tests/db/test_m17_first_boot_writer.py.
    assert can == {"oaf_owner", MAINT}
    assert not (can & APPLICATION_ROLES)


async def test_oaf_app_is_refused_by_the_database(
    install: Install, fresh_db: str, app_db: psycopg.Connection, su: psycopg.Connection
) -> None:
    token = generate_service_token()
    digest = service_token_hash(token)
    # Through the definer, as the public API's own login: refused by the database.
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute("SELECT oaf.register_service_identity(%s, %s)", ("api", digest))
    # And around it: no privilege on the table either.
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            ("api", digest),
        )
    # Every other application login, through the same Python path the operator command uses.
    for role in sorted(APPLICATION_ROLES):
        engine = create_engine(install.url(role, fresh_db))
        try:
            with pytest.raises(ServiceIdentityRefused, match="42501"):
                await ServiceIdentities(engine).register_service_identity("api", digest)
        finally:
            await engine.dispose()
    assert su.execute("SELECT count(*) FROM oaf.service_identities").fetchone() == (0,)
    assert _verify(app_db, token) is None


# ------------------------------------------------------------------------------ no token logged


async def test_no_token_or_hash_reaches_a_log_or_an_error(
    registry: ServiceIdentities,
    install: Install,
    fresh_db: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    token = generate_service_token()
    digest = service_token_hash(token)
    caplog.set_level(logging.DEBUG)
    await registry.register_service_identity("api", digest)
    with pytest.raises(ServiceIdentityRefused) as other:
        await registry.register_service_identity("auth", digest)
    engine = create_engine(install.url("oaf_app", fresh_db))
    try:
        with pytest.raises(ServiceIdentityRefused) as denied:
            await ServiceIdentities(engine).register_service_identity("api", digest)
    finally:
        await engine.dispose()
    for refusal in (other.value, denied.value):
        assert refusal.__cause__ is None
        assert refusal.__context__ is None
        assert digest not in str(refusal)
        assert digest not in repr(refusal)
    assert token.get_secret_value() not in caplog.text
    assert digest not in caplog.text
    assert hashlib.sha256(token.get_secret_value().encode()).hexdigest() == digest


# --------------------------------------------- the overlap ends, and a token can be revoked (#172)


def _expiry(su: psycopg.Connection, token: SecretStr) -> datetime | None:
    row = su.execute(
        "SELECT expires_at FROM oaf.service_identities WHERE token_hash = %s",
        (service_token_hash(token),),
    ).fetchone()
    assert row is not None, "no row for that token"
    return row[0]  # type: ignore[no-any-return]


def _db_now(su: psycopg.Connection) -> datetime:
    row = su.execute("SELECT clock_timestamp()").fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def _window_passes(su: psycopg.Connection, token: SecretStr) -> None:
    """The overlap's hour, elapsed: the row's own expiry moved into the past, nothing else."""
    su.execute(
        "UPDATE oaf.service_identities SET expires_at = now() - interval '1 second' "
        "WHERE token_hash = %s AND expires_at IS NOT NULL",
        (service_token_hash(token),),
    )


class _Door:
    """The internal listener, with the one probe operation only ``api`` may call."""

    def __init__(self, app: object, probe: _OnlyApi) -> None:
        self.app = app
        self.probe = probe

    async def status(self, token: SecretStr) -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),  # type: ignore[arg-type]
            base_url="http://internal.test",
        ) as client:
            reply = await client.post(
                "/internal/m98_probe/v1/ping",
                headers={AUTHORIZATION: f"Service {token.get_secret_value()}"},
                json={"note": "n"},
            )
        return reply.status_code


@pytest.fixture
async def listener(install: Install, fresh_db: str) -> AsyncIterator[_Door]:
    engine = create_engine(install.url("oaf_app", fresh_db))
    probe = _OnlyApi()
    app = build_internal_app(
        Settings(database_url=None, database_password_file=None, env="dev"),
        engine=engine,
        context_resolver=_no_credential_expected,
        cache_refresh_for=None,
    )
    app.state.internal.mount("m98_probe", 1, probe, OnlyApi)
    try:
        yield _Door(app, probe)
    finally:
        await engine.dispose()


@pytest.fixture
async def sweeper(install: Install, fresh_db: str) -> AsyncIterator[AsyncEngine]:
    """``oaf_sweeper`` with the password file bootstrap wrote for it: the scheduled job's login."""
    engine = create_engine(install.url(SWEEPER, fresh_db))
    yield engine
    await engine.dispose()


async def test_the_overlap_is_one_hour_and_the_new_token_never_expires(
    registry: ServiceIdentities, su: psycopg.Connection
) -> None:
    """The artifact, not the symptom: the previous row carries an expiry one hour after the
    rotation, and the current one carries none."""
    assert SERVICE_TOKEN_OVERLAP == timedelta(hours=1)
    old, new = generate_service_token(), generate_service_token()
    await registry.register_service_identity("api", service_token_hash(old))
    assert _expiry(su, old) is None  # a first registration has nothing to overlap with
    before = _db_now(su)
    await registry.register_service_identity("api", service_token_hash(new))
    after = _db_now(su)
    expires = _expiry(su, old)
    assert expires is not None, "the previous token is still unbounded"
    assert before + SERVICE_TOKEN_OVERLAP <= expires <= after + SERVICE_TOKEN_OVERLAP
    assert _expiry(su, new) is None


async def test_a_second_rotation_inside_the_window_never_lengthens_it(
    registry: ServiceIdentities, su: psycopg.Connection
) -> None:
    first, second, third = (generate_service_token() for _ in range(3))
    await registry.register_service_identity("worker", service_token_hash(first))
    await registry.register_service_identity("worker", service_token_hash(second))
    # Pretend the second rotation's window started 50 minutes ago: 10 minutes are left.
    su.execute(
        "UPDATE oaf.service_identities SET expires_at = now() + interval '10 minutes' "
        "WHERE token_hash = %s",
        (service_token_hash(first),),
    )
    # Re-registering the expiring hash is still a no-op, and does not revive it.
    await registry.register_service_identity("worker", service_token_hash(first))
    bounded = _expiry(su, first)
    assert bounded is not None and bounded <= _db_now(su) + timedelta(minutes=10)
    # A third rotation: `second` becomes the previous token, with its own hour; `first` is gone.
    await registry.register_service_identity("worker", service_token_hash(third))
    assert _hashes(su, "worker") == {service_token_hash(second), service_token_hash(third)}
    kept = _expiry(su, second)
    assert kept is not None and kept <= _db_now(su) + SERVICE_TOKEN_OVERLAP
    assert _expiry(su, third) is None


async def test_a_rotation_that_keeps_an_already_expiring_row_does_not_extend_it(
    registry: ServiceIdentities, su: psycopg.Connection
) -> None:
    """The one path where the kept row already has an expiry: A, then B, B revoked, then C keeps
    A. A plain ``now() + 1 hour`` would hand A a fresh hour; the window must stay A's own."""
    a, b, c = (generate_service_token() for _ in range(3))
    await registry.register_service_identity("worker", service_token_hash(a))
    await registry.register_service_identity("worker", service_token_hash(b))
    su.execute(
        "UPDATE oaf.service_identities SET expires_at = now() + interval '10 minutes' "
        "WHERE token_hash = %s",
        (service_token_hash(a),),
    )
    assert await registry.revoke_service_identity("worker", service_token_hash(b)) is True
    await registry.register_service_identity("worker", service_token_hash(c))
    assert _hashes(su, "worker") == {service_token_hash(a), service_token_hash(c)}
    kept = _expiry(su, a)
    assert kept is not None and kept <= _db_now(su) + timedelta(minutes=10)
    assert _expiry(su, c) is None


async def test_after_the_window_the_previous_token_is_refused_and_its_row_is_gone(
    registry: ServiceIdentities,
    listener: _Door,
    sweeper: AsyncEngine,
    su: psycopg.Connection,
) -> None:
    """Both halves of oaf-api#172's done-when, at the listener's door and in the table. The new
    token keeps working throughout, but that half alone would pass with the defect untouched."""
    old, new = generate_service_token(), generate_service_token()
    await registry.register_service_identity("api", service_token_hash(old))
    await registry.register_service_identity("api", service_token_hash(new))
    # Inside the overlap: both are admitted.
    assert await listener.status(old) == 200
    assert await listener.status(new) == 200
    # Nothing is swept while the window is open.
    first = await run_once(service_token_sweep(sweeper), advisory_lock(sweeper))
    assert first.error is None and first.count == 0
    assert _hashes(su, "api") == {service_token_hash(old), service_token_hash(new)}
    _window_passes(su, old)
    # The listener's normal refusal for a token it does not know, and the current one still works.
    assert await listener.status(old) == 401
    assert await listener.status(new) == 200
    # The scheduled sweep, under its own login, removes the row; the current one stays.
    outcome = await run_once(service_token_sweep(sweeper), advisory_lock(sweeper))
    assert outcome.name == SERVICE_TOKEN_SWEEP
    assert outcome.error is None and outcome.count == 1
    assert _hashes(su, "api") == {service_token_hash(new)}
    assert await listener.status(old) == 401
    assert await listener.status(new) == 200
    assert listener.probe.runs == 4  # every 200 above, and no 401 reached the operation


async def test_revoking_the_previous_token_refuses_it_at_once(
    registry: ServiceIdentities, listener: _Door, su: psycopg.Connection
) -> None:
    """A rotation after a suspected leak: register the new hash, revoke the old one, and the old
    one is refused from that commit, not at the end of the hour."""
    leaked, new = generate_service_token(), generate_service_token()
    await registry.register_service_identity("api", service_token_hash(leaked))
    await registry.register_service_identity("api", service_token_hash(new))
    assert await listener.status(leaked) == 200  # the control: inside the overlap, admitted
    assert await registry.revoke_service_identity("api", service_token_hash(leaked)) is True
    assert await listener.status(leaked) == 401
    assert await listener.status(new) == 200
    assert _hashes(su, "api") == {service_token_hash(new)}
    # Again: nothing is held, and the answer says so.
    assert await registry.revoke_service_identity("api", service_token_hash(leaked)) is False


async def test_revoke_touches_only_the_named_service_and_hash(
    registry: ServiceIdentities, app_db: psycopg.Connection, su: psycopg.Connection
) -> None:
    auth_token, worker_token = generate_service_token(), generate_service_token()
    await registry.register_service_identity("auth", service_token_hash(auth_token))
    await registry.register_service_identity("worker", service_token_hash(worker_token))
    # Another service's hash, named under the wrong service: not removed, and reported as such.
    assert await registry.revoke_service_identity("worker", service_token_hash(auth_token)) is False
    # A hash nobody holds.
    stranger = service_token_hash(generate_service_token())
    assert await registry.revoke_service_identity("auth", stranger) is False
    assert _verify(app_db, auth_token) == "auth"
    assert _verify(app_db, worker_token) == "worker"
    assert su.execute("SELECT count(*) FROM oaf.service_identities").fetchone() == (2,)


async def test_the_sweep_leaves_every_live_row(
    registry: ServiceIdentities, sweeper: AsyncEngine, su: psycopg.Connection
) -> None:
    """The negative control for the sweep: an unbounded row and one whose hour is still running
    both stay; only the row whose expiry has passed goes."""
    current, overlapping, other = (generate_service_token() for _ in range(3))
    await registry.register_service_identity("runner", service_token_hash(overlapping))
    await registry.register_service_identity("runner", service_token_hash(current))
    await registry.register_service_identity("auth", service_token_hash(other))
    outcome = await run_once(service_token_sweep(sweeper), advisory_lock(sweeper))
    assert outcome.error is None and outcome.count == 0
    assert su.execute("SELECT count(*) FROM oaf.service_identities").fetchone() == (3,)
    _window_passes(su, overlapping)
    outcome = await run_once(service_token_sweep(sweeper), advisory_lock(sweeper))
    assert outcome.error is None and outcome.count == 1
    assert _hashes(su, "runner") == {service_token_hash(current)}
    assert _hashes(su, "auth") == {service_token_hash(other)}


async def test_revoke_refuses_malformed_arguments_at_both_layers(
    registry: ServiceIdentities, su: psycopg.Connection
) -> None:
    good = service_token_hash(generate_service_token())
    await registry.register_service_identity("api", good)
    for service, digest in (("Api", good), ("api", good.upper()), (None, good), ("api", None)):
        with pytest.raises(ServiceIdentityRefused):
            await registry.revoke_service_identity(service, digest)  # type: ignore[arg-type]
        with su.transaction(), pytest.raises(errors.InvalidParameterValue):
            with su.transaction():
                su.execute("SET LOCAL ROLE oaf_maint")
                su.execute("SELECT oaf.revoke_service_identity(%s, %s)", (service, digest))
    assert _hashes(su, "api") == {good}


def _who_can_execute(su: psycopg.Connection, signature: str) -> set[str]:
    return {
        r.name
        for r in roster()
        if su.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (r.name, signature)
        ).fetchone()
        == (True,)
    }


def _granted_to(su: psycopg.Connection, signature: str) -> set[str]:
    """The roles named in the function's own ACL, not counting its owner: what this revision
    granted, as opposed to what a role reaches through membership."""
    return {
        row[0]
        for row in su.execute(
            "SELECT pg_get_userbyid(a.grantee) FROM pg_proc p, aclexplode(p.proacl) a "
            "WHERE p.oid = %s::regprocedure AND a.privilege_type = 'EXECUTE' "
            "AND a.grantee <> p.proowner",
            (signature,),
        ).fetchall()
    }


def test_only_oaf_maint_can_revoke_and_only_oaf_sweeper_can_sweep(su: psycopg.Connection) -> None:
    """The revoker is the writer's twin: a grant to an application role would let code running in
    that process drop the services' tokens. The sweep is the scheduled job's alone.

    ``oaf_maint`` also reaches the sweep, and not through a grant: it inherits ``oaf_owner``, which
    owns the function (contract M01, ADR 0010 point 7a; every owner role since oaf-api#134), as it
    reaches every definer. So the effective set names it, and the ACL is asserted separately: the
    only role this revision grants the sweep to is ``oaf_sweeper``, and the revoker to
    ``oaf_maint``."""
    assert _who_can_execute(su, REVOKE) == {"oaf_owner", MAINT}
    assert _who_can_execute(su, SWEEP) == {"oaf_owner", MAINT, SWEEPER}
    assert _granted_to(su, REVOKE) == {MAINT}
    assert _granted_to(su, SWEEP) == {SWEEPER}


async def test_oaf_app_cannot_revoke_or_sweep(
    install: Install, fresh_db: str, app_db: psycopg.Connection, su: psycopg.Connection
) -> None:
    token = generate_service_token()
    digest = service_token_hash(token)
    engine = create_engine(url_for(MAINT, _maint_password(install), fresh_db))
    try:
        await ServiceIdentities(engine).register_service_identity("api", digest)
    finally:
        await engine.dispose()
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute("SELECT oaf.revoke_service_identity(%s, %s)", ("api", digest))
    with pytest.raises(errors.InsufficientPrivilege):
        app_db.execute("SELECT oaf.sweep_expired_service_identities()")
    for role in sorted(APPLICATION_ROLES):
        engine = create_engine(install.url(role, fresh_db))
        try:
            with pytest.raises(ServiceIdentityRefused, match="42501"):
                await ServiceIdentities(engine).revoke_service_identity("api", digest)
        finally:
            await engine.dispose()
    assert _verify(app_db, token) == "api"


async def test_a_refused_revocation_carries_no_hash(
    registry: ServiceIdentities, install: Install, fresh_db: str
) -> None:
    digest = service_token_hash(generate_service_token())
    engine = create_engine(install.url("oaf_app", fresh_db))
    try:
        with pytest.raises(ServiceIdentityRefused) as denied:
            await ServiceIdentities(engine).revoke_service_identity("api", digest)
    finally:
        await engine.dispose()
    assert denied.value.__cause__ is None
    assert denied.value.__context__ is None
    assert digest not in str(denied.value)
    assert digest not in repr(denied.value)
