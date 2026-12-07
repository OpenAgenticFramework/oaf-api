# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who may call the run-credential and broker-token definers, and who may not (oaf-api#290).

The operation-level behaviour is in ``tests/m01/test_run_credentials.py``. What is here is the
half no service test can see: which **database role** reaches each of the six functions
``m01_identity/0022_run_credentials`` creates, read from the catalogue and measured by calling
them as the logins that exist.

A13 ``oaf.mint_run_credential`` is the one that matters most. Nothing in this repository calls it
-- minting is deferred with the rest of P2-0 -- so no service test would notice it being granted
to the API's login, and a run credential minted by code running in the API process is a run that
reaches whatever scope that code chose to record. The grant is therefore asserted both ways: the
six functions' whole grantee set, and a real call refused as each application login.
"""

import threading
import time
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors
from sqlalchemy.engine import Connection

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import (
    APP,
    APPLICATION_ROLES,
    CURRENT_PHASE,
    DEFINERS,
    M09_DEFINER,
    MAINT,
    MANIFEST,
    ROLES,
)
from tests.dbsupport import admin

from .conftest import Install

REVISION = "m01_identity/0022_run_credentials"
TENANT = str(uuid.UUID(int=0x4A))
RUN = str(uuid.UUID(int=0x4B))
USER = str(uuid.UUID(int=0x4C))

# The six functions that revision creates, with the role each is granted to, written out rather
# than derived from the pins -- the control below is what ties this list to them, and a list
# derived from the thing it checks checks nothing.
GRANTED_TO = {
    "oaf.mint_run_credential(uuid,timestamp with time zone)": M09_DEFINER,
    "oaf.resolve_broker_token(text)": APP,
    "oaf.issue_broker_token(text,uuid)": APP,
    "oaf.bind_broker_token(uuid,text)": APP,
    "oaf.revoke_broker_tokens(uuid)": APP,
    "oaf.revoke_current_run_credential()": APP,
}
MINT = "SELECT oaf.mint_run_credential(%s, now() + interval '1 hour')"
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
RUN_CREDENTIAL = "4" * 64


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """A run of ``TENANT`` with a recorded scope and a live run credential.

    A recorded scope, because A13 reads it for the tenant: without one the refusals below would
    all be "no such run" and would say nothing about who may call the function.
    """
    superuser.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (TENANT,)
    )
    superuser.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by) "
        "VALUES (%s, %s, 'agent:agt_t5:1', %s)",
        (TENANT, RUN, USER),
    )
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, 'run', %s, now() + interval '1 hour')",
        (RUN_CREDENTIAL, TENANT, RUN),
    )
    return superuser


@pytest.fixture
def app_login(install: Install, fresh_db: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(install.url("oaf_app", fresh_db)) as conn:
        yield conn


def test_mint_run_credential_not_executable_by_application_roles(
    superuser: psycopg.Connection, seeded: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """A13 is A12's owner's alone: no login a service runs as may call it.

    Two measurements, because either alone is satisfied by the wrong thing. The catalogue says no
    application role holds ``EXECUTE``; the calls say the refusal is a **privilege** refusal and
    not the function happening to fail for these callers -- which is what would be left if the
    grant were widened and the body refused them for some other reason.
    """
    holders = {
        role
        for (role,) in superuser.execute(
            "SELECT r.rolname FROM pg_roles r, pg_proc p JOIN pg_namespace n "
            "ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'oaf' AND p.proname = 'mint_run_credential' "
            "AND has_function_privilege(r.rolname, p.oid, 'EXECUTE') AND NOT r.rolsuper"
        ).fetchall()
    }
    assert holders & APPLICATION_ROLES == set(), sorted(holders & APPLICATION_ROLES)
    # "Executable only by A12's owner": the grantee and no one else -- not A13's own owner, which
    # holds EXECUTE on its function until it revokes it, and so not the operator's login either,
    # which inherits the owner role. The cluster administrator is out of the query (``rolsuper``),
    # not out of the expectation: a superuser reaches everything and saying so here would hide the
    # day a non-superuser was added.
    #
    # The one exception is that login reaching it **as a member of the grantee**: ``oaf_maint``
    # is an inheriting member of every owner role (ADR 0010 point 7a, ruled on oaf-api#134), A12's
    # owner among them. Read from the roster, so it is named rather than filtered out.
    maint = next(r for r in ROLES if r.name == MAINT)
    assert maint.inherit and M09_DEFINER in maint.member_of
    assert holders == {M09_DEFINER, MAINT}, sorted(holders)

    # Every login ``bootstrap`` wrote a password for, less the migrate login that creates the
    # function: that is wider than ``APPLICATION_ROLES`` on purpose, so a login added to the
    # roster is swept without this list being edited. ``oaf_maint`` is not among them -- it is the
    # operator's own login, held outside the installation, and it inherits the owner roles anyway.
    logins = sorted(set(install.passwords) - {"oaf_owner"})
    assert APPLICATION_ROLES <= set(logins), sorted(APPLICATION_ROLES - set(logins))
    for role in logins:
        with psycopg.connect(install.url(role, fresh_db)) as conn:
            conn.execute(SCOPE, (RUN_CREDENTIAL, TENANT))
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(MINT, (RUN,))
            conn.rollback()

    # The control: as the grantee, the same call succeeds and mints the run's credential. Without
    # it "refused for everyone" would pass against a function nobody can call at all, which is a
    # different (and silent) defect -- EXECUTE in that state is dead letter.
    # No credential is set in scope: A12's caller holds none, so A13 must mint without one and
    # take the tenant from the run scope (oaf-api#298).
    superuser.autocommit = False
    try:
        superuser.execute(f"SET LOCAL ROLE {M09_DEFINER}")
        minted = superuser.execute(MINT, (RUN,)).fetchone()
        assert minted is not None
        value = minted[0]
    finally:
        superuser.rollback()
        superuser.autocommit = True
    # The value is in the bearer format of a run credential, with this tenant's boundary id: a
    # value with any other tenant part hashes to a row the resolver would never admit.
    assert value.startswith(f"oafr_ten_{uuid.UUID(TENANT).hex}_")
    assert len(value) == 106


def test_the_six_definers_are_granted_to_exactly_these_roles(
    superuser: psycopg.Connection,
) -> None:
    """Every grantee of all six, from the catalogue, in one assertion.

    The whole set rather than per-function spot checks: a grant nobody wrote down is as much a
    finding as a missing one, and this is the shape that reports both.
    """
    held = {
        f"{sig}:{role}"
        for sig, role in superuser.execute(
            "SELECT p.oid::regprocedure::text, r.rolname FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace, pg_roles r "
            "WHERE n.nspname = 'oaf' AND p.proname IN "
            "('mint_run_credential', 'resolve_broker_token', 'issue_broker_token', "
            " 'bind_broker_token', 'revoke_broker_tokens', 'revoke_current_run_credential') "
            "AND has_function_privilege(r.rolname, p.oid, 'EXECUTE') "
            "AND NOT r.rolsuper"
        ).fetchall()
    }
    # A13's owner revoked its own EXECUTE (``0022``), so the owner reach is due for the other five.
    owners = {
        sig: p.owner
        for sig in GRANTED_TO
        for p in DEFINERS
        if p.signature == sig and not sig.startswith("oaf.mint_run_credential(")
    }
    due = {f"{sig}:{role}" for sig, role in GRANTED_TO.items()} | {
        f"{sig}:{owner}" for sig, owner in owners.items()
    }
    # ``oaf_maint`` is an inheriting member of both owner roles here (the roster), so it reaches
    # all six. Read from the roster rather than written out, and named rather than filtered out of
    # the query: it is a real reach -- the operator's own login -- and it belongs in the answer.
    maint = next(r for r in ROLES if r.name == MAINT)
    assert maint.inherit and {"oaf_owner", "oaf_minting"} <= maint.member_of
    due |= {f"{sig}:{MAINT}" for sig, owner in owners.items() if owner in maint.member_of}
    # And through a grantee it is a member of: since oaf-api#134 that is every owner role, so
    # A13 -- granted to A12's owner alone -- reaches it that way.
    due |= {f"{sig}:{MAINT}" for sig, role in GRANTED_TO.items() if role in maint.member_of}
    assert held == due, sorted(held ^ due)


def test_the_guard_is_clean_at_phase_1_and_notices_one_of_these_missing(
    owner_conn: Connection, superuser: psycopg.Connection
) -> None:
    """The coordinator's ruling asked for this: the guard job is green at phase 1 with all six
    installed. ``test_guard_passes_clean_install`` makes the same assertion over the whole
    manifest; what is added here is the **sentinel** -- with one of the six dropped the guard
    reports it, so a clean run is a measurement of these pins and not of their absence.

    Dropped as the cluster administrator, because the pins' own owners are the only roles that
    could otherwise drop them and the point is to plant the fault, not to prove who may.
    """
    assert check(owner_conn, MANIFEST, phase=CURRENT_PHASE) == []
    owner_conn.rollback()  # the check's snapshot, so the drop below is visible to the next one
    superuser.execute("DROP FUNCTION oaf.revoke_current_run_credential()")
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    assert [f for f in findings if "revoke_current_run_credential" in f] == [
        f"definer oaf.revoke_current_run_credential(): missing (its migration {REVISION} has run)"
    ], findings


def test_the_enumeration_above_matches_the_manifest() -> None:
    """The control for that literal: it is what the pins say, not a list that drifted from them.

    Without this the test above keeps passing after a pin changes grantee -- the database and the
    literal would be wrong together, which is the one way an enumeration fails quietly.
    """
    pinned = {
        p.signature: sorted(p.executable_by)
        for p in DEFINERS
        # A13 and A9 have been replaced in place since (0023, oaf-api#298; 0025, oaf-api#26).
        if REVISION in (p.migration, p.replaces, *p.replaces_earlier) and p.phase == 1
    }
    assert pinned == {sig: [role] for sig, role in GRANTED_TO.items()}


RESOLVE = (
    "SELECT tenant_id, bound_source, tenant_state, run_credential_hash "
    "FROM oaf.resolve_broker_token(%s)"
)
TOKEN = "5" * 64


def test_resolve_broker_token_returns_the_run_hash_only_past_its_guards(
    superuser: psycopg.Connection, seeded: psycopg.Connection, app_login: psycopg.Connection
) -> None:
    """A9 called directly by its grantee, the API's login, with the service out of the way.

    The run credential's hash is a bearer value, and ``oaf_app`` is the login the public API runs
    as, so the SQL layer must not hand it out for a token the service would refuse. Measured here,
    where nothing above the function can filter its answer: an unbound token answers no row at all
    (as an unknown one does), a suspended or deleted workspace and an ended run answer no hash. The
    rows are planted as the cluster administrator so that none of them carries the property under
    test; the control -- the bound, live, active case -- is what shows the function answers at all.

    Since oaf-api#26 an unbound token answers its row, with ``bound_source`` NULL, so the service
    can refuse it with ``auth.broker_token_unbound`` -- and still **no hash**, even for an active
    workspace and a live run credential, which is what keeps it worth nothing.
    """
    superuser.execute(
        "INSERT INTO oaf.broker_tokens (hash, tenant_id, run_id, expires_at) "
        "VALUES (%s, %s, %s, now() + interval '1 hour')",
        (TOKEN, TENANT, RUN),
    )

    def resolve(token: str) -> list[tuple[object, ...]]:
        rows = app_login.execute(RESOLVE, (token,)).fetchall()
        app_login.rollback()
        return rows

    assert resolve(TOKEN) == [(uuid.UUID(TENANT), None, "active", None)]  # unbound: no hash
    assert resolve("6" * 64) == []  # never issued
    superuser.execute(
        "UPDATE oaf.broker_tokens SET bound_source = 'box:10.4.0.7' WHERE hash = %s", (TOKEN,)
    )
    assert resolve(TOKEN) == [(uuid.UUID(TENANT), "box:10.4.0.7", "active", RUN_CREDENTIAL)]
    for state in ("suspended", "deleted"):
        superuser.execute(
            "UPDATE oaf.tenant_links SET state = %s WHERE tenant_id = %s", (state, TENANT)
        )
        assert resolve(TOKEN) == [(uuid.UUID(TENANT), "box:10.4.0.7", state, None)], state
    superuser.execute(
        "UPDATE oaf.tenant_links SET state = 'active' WHERE tenant_id = %s", (TENANT,)
    )
    superuser.execute(
        "UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (RUN_CREDENTIAL,)
    )
    assert resolve(TOKEN) == [(uuid.UUID(TENANT), "box:10.4.0.7", "active", None)]  # ended run


def _mint_as_grantee(superuser: psycopg.Connection, run: str) -> str:
    """A13 called as its one grantee, with no credential in scope -- how A12 calls it."""
    superuser.autocommit = False
    try:
        superuser.execute(f"SET LOCAL ROLE {M09_DEFINER}")
        row = superuser.execute(MINT, (run,)).fetchone()
        assert row is not None
        return str(row[0])
    finally:
        superuser.rollback()
        superuser.autocommit = True


def test_mint_run_credential_takes_the_tenant_from_the_run_scope(
    superuser: psycopg.Connection, seeded: psycopg.Connection
) -> None:
    """A12's worker claims runs of every tenant and holds no credential (oaf-api#298).

    So A13 resolves the tenant from the scope recorded for the run, and the credential it mints is
    that tenant's: the row's tenant and the bearer's tenant part both name it.
    """
    # The row is read in the mint's own transaction, which is rolled back after.
    superuser.autocommit = False
    try:
        superuser.execute(f"SET LOCAL ROLE {M09_DEFINER}")
        minted = superuser.execute(MINT, (RUN,)).fetchone()
        assert minted is not None
        superuser.execute("RESET ROLE")
        row = superuser.execute(
            "SELECT tenant_id, kind, subject_id FROM oaf.credentials "
            "WHERE hash = encode(sha256(convert_to(%s, 'UTF8')), 'hex')",
            (minted[0],),
        ).fetchone()
    finally:
        superuser.rollback()
        superuser.autocommit = True
    assert minted[0].startswith(f"oafr_ten_{uuid.UUID(TENANT).hex}_")
    assert row == (uuid.UUID(TENANT), "run", uuid.UUID(RUN))


def test_mint_run_credential_refuses_a_run_with_no_single_scope(
    superuser: psycopg.Connection, seeded: psycopg.Connection
) -> None:
    """No recorded scope, or the same run id recorded under two tenants: refused, not guessed.

    The control is the seeded run minting, so the refusals are about the scope and not about the
    caller.
    """
    _mint_as_grantee(superuser, RUN)
    with pytest.raises(errors.InsufficientPrivilege, match="no single recorded scope"):
        _mint_as_grantee(superuser, str(uuid.UUID(int=0x4D)))
    other = str(uuid.UUID(int=0x4E))
    superuser.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (other,)
    )
    superuser.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by) "
        "VALUES (%s, %s, 'agent:agt_t5:1', %s)",
        (other, RUN, USER),
    )
    with pytest.raises(errors.InsufficientPrivilege, match="no single recorded scope"):
        _mint_as_grantee(superuser, RUN)


# --- one claim, one credential (oaf-api#26) -----------------------------------------------------

RENEW = "SELECT oaf.renew_run_credential(%s, now() + %s * interval '1 second')"
RENEW_SIG = "oaf.renew_run_credential(uuid,timestamp with time zone)"


def _as_grantee(superuser: psycopg.Connection, sql: str, params: tuple[object, ...]) -> object:
    """One call as A12's (and A74's) owner, committed: how M9's definers reach M1."""
    with superuser.transaction():
        superuser.execute(f"SET LOCAL ROLE {M09_DEFINER}")
        row = superuser.execute(sql, params).fetchone()
    assert row is not None
    return row[0]


def _credential(superuser: psycopg.Connection, hash_: str) -> tuple[object, ...]:
    row = superuser.execute(
        "SELECT revoked, expires_at FROM oaf.credentials WHERE hash = %s", (hash_,)
    ).fetchone()
    assert row is not None
    return tuple(row)


def _token(superuser: psycopg.Connection, hash_: str) -> tuple[object, ...]:
    row = superuser.execute(
        "SELECT revoked, expires_at FROM oaf.broker_tokens WHERE hash = %s", (hash_,)
    ).fetchone()
    assert row is not None
    return tuple(row)


def test_a_claim_revokes_the_runs_earlier_credentials_and_broker_tokens(
    superuser: psycopg.Connection, seeded: psycopg.Connection
) -> None:
    """A13 ends every earlier claim of the run, **expired or not**, and touches nothing else.

    The seeded credential is live; a second, already expired, stands for a claim whose lease
    lapsed, which is the normal case when a run is claimed again -- the revoked flag is what an
    expiry never sets. The control rows are another run's credential and token in the same tenant,
    and the run's own token in another tenant's name would be refused by A13's tenant read anyway.
    """
    expired = "7" * 64
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, 'run', %s, now() - interval '1 second')",
        (expired, TENANT, RUN),
    )
    superuser.execute(
        "INSERT INTO oaf.broker_tokens (hash, tenant_id, run_id, bound_source, expires_at) "
        "VALUES (%s, %s, %s, 'box:10.4.0.7', now() + interval '1 hour')",
        (TOKEN, TENANT, RUN),
    )
    other_run, other_credential, other_token = str(uuid.UUID(int=0x4F)), "8" * 64, "9" * 64
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, 'run', %s, now() + interval '1 hour')",
        (other_credential, TENANT, other_run),
    )
    superuser.execute(
        "INSERT INTO oaf.broker_tokens (hash, tenant_id, run_id, expires_at) "
        "VALUES (%s, %s, %s, now() + interval '1 hour')",
        (other_token, TENANT, other_run),
    )

    value = _as_grantee(superuser, MINT, (RUN,))
    minted = superuser.execute(
        "SELECT encode(sha256(convert_to(%s, 'UTF8')), 'hex')", (value,)
    ).fetchone()
    assert minted is not None

    assert _credential(superuser, RUN_CREDENTIAL)[0] is True
    assert _credential(superuser, expired)[0] is True
    assert _token(superuser, TOKEN)[0] is True
    # The new claim's own credential is live, and the other run's rows are untouched.
    assert _credential(superuser, minted[0])[0] is False
    assert _credential(superuser, other_credential)[0] is False
    assert _token(superuser, other_token)[0] is False


def test_renew_run_credential_follows_the_lease_and_never_revives(
    superuser: psycopg.Connection, seeded: psycopg.Connection
) -> None:
    """The heartbeat's M1 half: the live credential and its live tokens move to the new expiry.

    Each refusal is a distinct property: a shorter expiry does not shorten, an expired credential
    is not brought back, a revoked one is not either, and an expiry past A13's own 24-hour bound
    is refused outright. The extension itself is the control for all four.
    """
    superuser.execute(
        "UPDATE oaf.credentials SET expires_at = now() + interval '30 seconds' WHERE hash = %s",
        (RUN_CREDENTIAL,),
    )
    superuser.execute(
        "INSERT INTO oaf.broker_tokens (hash, tenant_id, run_id, bound_source, expires_at) "
        "VALUES (%s, %s, %s, 'box:10.4.0.7', now() + interval '30 seconds')",
        (TOKEN, TENANT, RUN),
    )
    renewed = _as_grantee(superuser, RENEW, (RUN, 600))
    assert renewed is not None
    assert _credential(superuser, RUN_CREDENTIAL) == (False, renewed)
    assert _token(superuser, TOKEN) == (False, renewed)

    # Never shortens: a heartbeat answering an earlier expiry leaves the later one in place.
    assert _as_grantee(superuser, RENEW, (RUN, 60)) == renewed
    assert _credential(superuser, RUN_CREDENTIAL)[1] == renewed

    with pytest.raises(errors.InvalidParameterValue):
        _as_grantee(superuser, RENEW, (RUN, 25 * 3600))

    # A lapsed credential stays lapsed: a late heartbeat cannot bring a claim back.
    superuser.execute(
        "UPDATE oaf.credentials SET expires_at = now() - interval '1 second' WHERE hash = %s",
        (RUN_CREDENTIAL,),
    )
    assert _as_grantee(superuser, RENEW, (RUN, 600)) is None
    assert _credential(superuser, RUN_CREDENTIAL)[1] != renewed
    # Nor a revoked one, even with time left on it.
    superuser.execute(
        "UPDATE oaf.credentials SET expires_at = now() + interval '30 seconds', revoked = true "
        "WHERE hash = %s",
        (RUN_CREDENTIAL,),
    )
    assert _as_grantee(superuser, RENEW, (RUN, 600)) is None


def test_renew_run_credential_not_executable_by_application_roles(
    superuser: psycopg.Connection, seeded: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """As A13: the catalogue names A74's owner (and ``oaf_maint`` through it) and nobody else, a
    real call is a privilege refusal for every login, and the grantee's call is the control."""
    holders = {
        role
        for (role,) in superuser.execute(
            "SELECT r.rolname FROM pg_roles r, pg_proc p JOIN pg_namespace n "
            "ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'oaf' AND p.proname = 'renew_run_credential' "
            "AND has_function_privilege(r.rolname, p.oid, 'EXECUTE') AND NOT r.rolsuper"
        ).fetchall()
    }
    assert holders == {M09_DEFINER, MAINT}, sorted(holders)
    for role in sorted(set(install.passwords) - {"oaf_owner"}):
        with psycopg.connect(install.url(role, fresh_db)) as conn:
            conn.execute(SCOPE, (RUN_CREDENTIAL, TENANT))
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(RENEW, (RUN, 60))
            conn.rollback()
    assert _as_grantee(superuser, RENEW, (RUN, 7200)) is not None
    # And the pin says the same, so the guard holds it after this test is gone.
    [pin] = [p for p in DEFINERS if p.signature == RENEW_SIG]
    assert (pin.executable_by, pin.phase) == (frozenset({M09_DEFINER}), 2)


def _live_run_credentials(superuser: psycopg.Connection, run: str) -> int:
    row = superuser.execute(
        "SELECT count(*) FROM oaf.credentials WHERE kind = 'run' AND subject_id = %s "
        "AND NOT revoked AND expires_at > clock_timestamp()",
        (run,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_concurrent_mints_of_one_run_leave_one_live_credential(
    superuser: psycopg.Connection, seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Two claims minting for one run at once (review round 1 on oaf-api#376).

    The first mint is held open; the second starts on another connection while it is. Without a
    per-run lock the second revokes before the first's insert is visible and both commit live. With
    it, the second waits, then revokes the first's credential: exactly one live credential.
    """
    first, second = admin(fresh_db), admin(fresh_db)
    first.autocommit = second.autocommit = False
    done: list[BaseException | None] = []

    def mint_second() -> None:
        try:
            second.execute(f"SET LOCAL ROLE {M09_DEFINER}")
            second.execute(MINT, (RUN,))
            second.commit()
            done.append(None)
        except BaseException as exc:  # reported below, not swallowed
            second.rollback()
            done.append(exc)

    try:
        first.execute(f"SET LOCAL ROLE {M09_DEFINER}")
        first.execute(MINT, (RUN,))
        worker = threading.Thread(target=mint_second)
        worker.start()
        time.sleep(1.5)  # long enough for the second mint to run its revoke, or to block
        first.commit()
        worker.join(timeout=30)
        assert not worker.is_alive(), "the second mint never finished"
        assert done == [None], done
    finally:
        first.close()
        second.close()
    assert _live_run_credentials(superuser, RUN) == 1


def test_renewal_that_waited_past_the_real_expiry_does_not_revive(
    superuser: psycopg.Connection, seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A credential that expires while the renewing transaction is open stays expired (review
    round 1). The transaction's ``now()`` is fixed at its start, before the expiry; only the wall
    clock says the credential is already dead when the renewal runs."""
    superuser.execute(
        "UPDATE oaf.credentials SET expires_at = clock_timestamp() + interval '1 second' "
        "WHERE hash = %s",
        (RUN_CREDENTIAL,),
    )
    late = admin(fresh_db)
    late.autocommit = False
    try:
        late.execute(f"SET LOCAL ROLE {M09_DEFINER}")
        late.execute("SELECT now()")  # the transaction's clock starts here
        time.sleep(2)
        row = late.execute(RENEW, (RUN, 600)).fetchone()
        late.commit()
    finally:
        late.close()
    assert row is not None and row[0] is None
    assert _live_run_credentials(superuser, RUN) == 0


def test_an_unbound_token_of_an_ended_run_answers_no_row(
    superuser: psycopg.Connection, seeded: psycopg.Connection, app_login: psycopg.Connection
) -> None:
    """An unbound token answers its row only while its run credential is live (review round 1):
    once the run has ended it is the "no such token" answer, so the service says
    ``auth.broker_token_invalid``. The live case is the control."""
    superuser.execute(
        "INSERT INTO oaf.broker_tokens (hash, tenant_id, run_id, expires_at) "
        "VALUES (%s, %s, %s, now() + interval '1 hour')",
        (TOKEN, TENANT, RUN),
    )
    assert app_login.execute(RESOLVE, (TOKEN,)).fetchall() == [
        (uuid.UUID(TENANT), None, "active", None)
    ]
    app_login.rollback()
    superuser.execute(
        "UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (RUN_CREDENTIAL,)
    )
    assert app_login.execute(RESOLVE, (TOKEN,)).fetchall() == []


def test_renewal_queued_behind_a_lock_holder_past_the_expiry_does_not_revive(
    superuser: psycopg.Connection, seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Review round 2: another transaction holds the credential row ``FOR UPDATE`` without
    changing it while the credential expires; the renewal waiting behind it must not extend it.
    Postgres does not re-evaluate the WHERE after such a wait, so only the explicit check after the
    lock refuses it."""
    superuser.execute(
        "UPDATE oaf.credentials SET expires_at = clock_timestamp() + interval '1 second' "
        "WHERE hash = %s",
        (RUN_CREDENTIAL,),
    )
    holder, renewer = admin(fresh_db), admin(fresh_db)
    holder.autocommit = renewer.autocommit = False
    answer: list[object] = []

    def renew() -> None:
        try:
            renewer.execute(f"SET LOCAL ROLE {M09_DEFINER}")
            row = renewer.execute(RENEW, (RUN, 600)).fetchone()
            renewer.commit()
            answer.append(None if row is None else row[0])
        except BaseException as exc:  # reported below, not swallowed
            renewer.rollback()
            answer.append(exc)

    try:
        holder.execute(
            "SELECT 1 FROM oaf.credentials WHERE hash = %s FOR UPDATE", (RUN_CREDENTIAL,)
        )
        worker = threading.Thread(target=renew)
        worker.start()
        time.sleep(2)  # the renewal is queued on the row lock; the credential expires meanwhile
        holder.commit()
        worker.join(timeout=30)
        assert not worker.is_alive(), "the renewal never finished"
    finally:
        holder.close()
        renewer.close()
    assert answer == [None], answer
    assert _live_run_credentials(superuser, RUN) == 0
