# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the runner's login may ask the authority schema (oaf-api#275, for oaf-runner#18).

``oaf-runner`` logs in as ``oaf_worker`` and asks who is calling on every request, so that login
needs ``oaf.current_subject()`` and ``oaf.current_credential_id()`` -- which ``oaf/0001`` granted
to ``oaf_app`` alone. ``oaf/0016`` grants them, and this file is the pair of claims that matters:
the two calls answer as that login, and **those two and no third** were added to what it may
execute in ``oaf``.

Red without ``oaf/0016``: the two calls raise ``InsufficientPrivilege``, and the enumeration below
reports the two signatures as missing.
"""

import hashlib
import importlib
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors

from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    DEFINERS,
    EXTERNAL_MODULES,
    PHASE_HEADS,
    WORKER,
)
from oaf_api.db.guard.migration_text import module_scripts

from .conftest import Install

# The revision this file is the test for. Imported **inside** the one test that reads it, not at
# module level: with the revision reverted a module-level import is a collection error, and a
# collection error is the only kind of red that takes the other five tests of this file with it --
# so the file would stop saying which claim the missing revision breaks.
REVISION = "oaf_api.db.migrations.oaf.versions.0016_worker_subject_grants"

TENANT = str(uuid.UUID(int=0x2A))
USER = str(uuid.UUID(int=0x2B))
SESSION = hashlib.sha256(b"t5-worker-subject").hexdigest()
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"

# Everything ``oaf_worker`` may execute in the authority schema at the current phase, enumerated
# rather than derived, so widening it is an edit to this line and not a silent consequence of one
# elsewhere. The first five are ``oaf/0001`` and ``oaf/0003``; the last two are this ticket's.
# Several later-phase pins name this role as well (M9's and M11's job definers); they are not here
# because they are not installed at phase 1, and the control below reads ``CURRENT_PHASE`` rather
# than a literal so this list and that one move together when the phase does.
#
# The broker-token and run-credential definers were in that sentence until oaf-api#290. They are
# phase 1 now and they are **still not here**, for a different reason: their grantee is the API's
# login and not this one. ``oaf-runner`` is the broker and it does connect as ``oaf_worker``, but
# it calls those four as M1 *operations*, through the internal listener (ADR 0020) -- the SQL runs
# in oaf-api's process, as oaf-api's login. A grant here would be the runner reading M1's
# authority storage directly, which is the thing rule 4 forbids.
WORKER_MAY_EXECUTE_IN_OAF = {
    "oaf.current_tenant()",
    "oaf.current_installations()",
    "oaf.current_credential_kind()",
    "oaf.dequeue_job()",
    # The module event worker's queue (oaf-api#14).
    "oaf.dequeue_event_job(text)",
    "oaf.finish_event_job(uuid,boolean)",
    # Not the firing-job dequeue or finish (oaf-api#421): those moved to the trigger service's own
    # login at oaf/0027 (oaf-triggers#24), since every service on this login could take a firing.
    "oaf.verify_service_token(text)",
    "oaf.current_subject()",
    "oaf.current_credential_id()",
    # M18's two job tables (README C5) are walled on it (m01_identity/0029, oaf-api#29); under the
    # worker's job credential it answers no row.
    "oaf.current_file_link()",
    # M18's files wall reads the job binding too (m01_identity/0044, oaf-api#65); under the
    # sweep's plain job it answers an unbound row, under any other kind none.
    "oaf.current_job_binding()",
    # ADR 0006 A3: M9's scheduler queues the live tenants' file sweeps (m18_files/0004,
    # oaf-api#30); it takes no argument and answers a count.
    "oaf.enqueue_sweep_jobs()",
    # A19 and A82 (m05_tools/0006, oaf-api#39): the OAuth refresh jobs, one connection on demand
    # and every connection expiring within 10 minutes, keyed on the connection row (R6).
    "oaf.enqueue_oauth_refresh(uuid)",
    "oaf.enqueue_due_oauth_refreshes()",
    # An alert's workflow delivery job (oaf/0031, m13_observability/0015; oaf-api#64): queued in
    # the alert's transaction, taken with a credential bound to the rule, finished by that one.
    "oaf.enqueue_alert_job(uuid)",
    "oaf.dequeue_alert_job()",
    "oaf.finish_alert_job(uuid,boolean)",
}
NEW_IN_0016 = {"oaf.current_subject()", "oaf.current_credential_id()"}


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """One live session credential of ``TENANT``, whose subject is ``USER``."""
    superuser.execute(
        "INSERT INTO m01_identity.users (id, email, name) "
        "VALUES (%s, 't5-worker@example.com', 't5-worker')",
        (USER,),
    )
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, 'session', %s, now() + interval '1 hour')",
        (SESSION, TENANT, USER),
    )
    return superuser


@pytest.fixture
def worker(install: Install, fresh_db: str) -> Iterator[psycopg.Connection]:
    """A connection as ``oaf_worker``: the login oaf-runner has (oaf-runner#18)."""
    with psycopg.connect(install.url("oaf_worker", fresh_db)) as conn:
        yield conn


def test_the_worker_login_reads_the_subject_and_the_credential_in_its_own_scope(
    worker: psycopg.Connection, seeded: psycopg.Connection
) -> None:
    """The grant oaf-runner PR #25 made by hand, now in the chain.

    Not merely "does not raise": the two values are the seeded credential's own, so a function
    that answered ``NULL`` for every caller would fail here. ``credential_id`` is read back from
    the row rather than restated, because it is generated and is not the hash.
    """
    row = seeded.execute(
        "SELECT credential_id, subject_id FROM oaf.credentials WHERE hash = %s", (SESSION,)
    ).fetchone()
    assert row is not None
    credential_id, subject = row

    worker.execute(SCOPE, (SESSION, TENANT))
    assert worker.execute("SELECT oaf.current_subject()").fetchone() == (subject,)
    assert worker.execute("SELECT oaf.current_credential_id()").fetchone() == (credential_id,)
    worker.rollback()


def test_the_worker_login_gets_null_from_both_outside_a_scope(
    worker: psycopg.Connection, seeded: psycopg.Connection
) -> None:
    """The grant is the privilege to ask, not an answer: with no credential in scope both are
    ``NULL``, and a hash of another tenant's is ``NULL`` too.

    This is the half that says the grant widened nothing. Without it the test above would pass
    just as well against a pair of functions that ignored the scope entirely.
    """
    assert worker.execute("SELECT oaf.current_subject()").fetchone() == (None,)
    assert worker.execute("SELECT oaf.current_credential_id()").fetchone() == (None,)
    # The right hash under the wrong tenant: the credential exists and this scope is not it.
    worker.execute(SCOPE, (SESSION, str(uuid.UUID(int=0x2C))))
    assert worker.execute("SELECT oaf.current_subject()").fetchone() == (None,)
    assert worker.execute("SELECT oaf.current_credential_id()").fetchone() == (None,)
    worker.rollback()


def test_the_worker_login_executes_exactly_these_functions_in_the_authority_schema(
    superuser: psycopg.Connection,
) -> None:
    """``and nothing more``, read from the catalogue.

    Both directions in one assertion: a missing signature is ``oaf/0016`` not delivered, and an
    extra one is a grant nobody wrote down. Scoped to ``oaf`` because that is the schema this
    revision touches -- the worker's reach into the module schemas is each module's own test.

    **Every** function of the schema, not only the ``SECURITY DEFINER`` ones. Filtering on
    ``prosecdef`` would have been the natural thing, because the manifest pins definers and the
    control below is over those pins -- and it would have left a plain function granted to this
    login invisible to both halves. Measured on this tree: of the seven this login may execute
    here, all seven are definers, so the wider query costs nothing today and is the one that
    notices the eighth if it is not one.
    """
    held = {
        sig
        for (sig,) in superuser.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'oaf' "
            "AND has_function_privilege('oaf_worker', p.oid, 'EXECUTE')"
        ).fetchall()
    }
    assert held == WORKER_MAY_EXECUTE_IN_OAF, sorted(held ^ WORKER_MAY_EXECUTE_IN_OAF)


def _landed(module: str, phase: int) -> bool:
    head = PHASE_HEADS.get(module, {}).get(phase)
    if head is None:
        return True
    scripts = module_scripts(module)
    return scripts is not None and head in scripts.revisions


def _shipped(migration: str) -> bool:
    module, _, revision = migration.partition("/")
    scripts = module_scripts(module)
    return scripts is not None and revision in scripts.revisions


def test_the_enumeration_above_matches_the_manifest_for_this_schema() -> None:
    """The control for that literal: it is what the pins say, not a list that drifted from them.

    Without this the test above would keep passing after a pin lost ``oaf_worker`` -- the database
    and the literal would simply be wrong together, which is the one way an enumeration fails
    quietly.
    """
    pinned = {
        p.signature
        for p in DEFINERS
        if WORKER in p.executable_by
        and p.phase <= CURRENT_PHASE
        and p.signature.startswith("oaf.")
        # Another repository's chain creates these and this database never runs it (A12, A74,
        # A20), so the live grants cannot hold them; the guard compares them where that chain ran.
        and p.migration.partition("/")[0] not in EXTERNAL_MODULES
        # A pin held back by the landing rule until its module lands (oaf-api#25). M1 lands at
        # phase 2 in this tree (and oaf-api#29's worker grant on A98 is one of its pins), so the
        # question is whether this tree ships the module's landing revision.
        and _landed(p.migration.partition("/")[0], p.phase)
        # And its own revision is one this tree ships: a landed module's later pins (M18's sweep
        # enqueue, ``m18_files/phase2``) are owed only once their revision exists.
        and _shipped(p.migration)
    }
    assert pinned == WORKER_MAY_EXECUTE_IN_OAF, sorted(pinned ^ WORKER_MAY_EXECUTE_IN_OAF)


def test_the_two_new_grants_are_the_statements_oaf_0016_executes() -> None:
    """The pins' attribution: ``oaf/0016`` really runs these two grants.

    A pin naming the wrong revision is wrong silently in both directions (a later one postpones
    enforcement, an earlier one reports a missing grant during a legitimate upgrade), so the
    revision's own SQL is read rather than trusted.
    """
    statements = {s.strip() for s in importlib.import_module(REVISION).GRANTS}
    assert statements == {
        f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_worker" for sig in NEW_IN_0016
    }, sorted(statements)


def test_the_worker_login_still_cannot_ask_whether_the_caller_is_the_operator(
    worker: psycopg.Connection, seeded: psycopg.Connection
) -> None:
    """The blast radius, as a refusal at runtime rather than a privilege bit.

    A46 is the function in this schema closest to the two granted here -- the egress definers call
    it in their own bodies, and oaf-api#275 asked whether their owner needed it granted too (it
    does not: it has held it since ``m01_identity/0008``). A grant on a reader is not a grant on
    it, and the control is a real call, so this fails if ``has_function_privilege`` and the
    executor ever disagree about what the enumeration above asserts.
    """
    worker.execute(SCOPE, (SESSION, TENANT))
    with pytest.raises(errors.InsufficientPrivilege):
        worker.execute("SELECT oaf.current_credential_is_operator()")
    worker.rollback()
    # And it cannot read the credentials table the two granted readers read on its behalf: the
    # grant is the privilege to ask a bounded question, not to see the rows behind it.
    with pytest.raises(errors.InsufficientPrivilege):
        worker.execute("SELECT count(*) FROM oaf.credentials")
    worker.rollback()
