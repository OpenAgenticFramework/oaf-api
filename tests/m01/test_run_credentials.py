# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Run credentials, run scopes and broker tokens on a real database (oaf-api#290, slice S2).

The three claims the thin slice turns on, each measured against the real module:

* a run credential reaches what its recorded scope names and nothing else;
* a broker token is worth exactly nothing at the platform API -- over **every** operation of
  ``openapi/v1.json``, not a sample;
* the broker's lookup refuses an unbound token (with its own code since oaf-api#26), a token
  presented from the wrong source, and a token whose run is over.

Red without the migration: every test here fails on ``oaf.issue_broker_token`` not existing.
"""

import json
from collections.abc import Mapping
from typing import Any

import httpx2 as httpx
from fastapi import FastAPI
from oaf_kernel.contracts.m01_identity import ActionSpec, BrokerBinding, RunScope, Target, TargetRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m01_identity.bearer import bearer_hash
from oaf_api.m12_outside_doors.openapi_document import checked_in_text
from oaf_api.settings import Settings
from tests.m01.harness import RealM01Harness

BOX = BrokerBinding(box_address="10.4.0.7")
OTHER_BOX = BrokerBinding(box_address="10.4.0.8")
RUNNER = BrokerBinding(runner_id="10.4.0.7")  # the same string, as a runner id: a different source

# Two actions declared for these tests alone: one a run reaches inside its own run, one no run
# credential ever reaches. Both are needed -- with only the first, "the run scope admits it" and
# "step 1 admits every run" would look the same.
OWN_RUN = ActionSpec(name="run.event.append", min_role="viewer", run_scope="own_run")
NOT_A_RUN_ACTION = ActionSpec(name="team.read", min_role="viewer")


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _refusal(step: object) -> tuple[str, int] | None:
    """The code and the HTTP status a refusal carries: both are what a caller can observe."""
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code, exc.status
    return None


def _scope(started_by: str, *, providers: frozenset[str] = frozenset()) -> RunScope:
    """A published agent version's scope, in the form the slice names: ``agent:<id>:<v>``."""
    return RunScope(
        version_ref=f"agent:{new_id('agt')}:3",
        started_by=started_by,
        bound_connection_ids=frozenset(),
        providers=providers,
        child_refs=frozenset(),
    )


async def _run(harness: RealM01Harness, tenant: str, starter: str) -> tuple[str, Any, RunScope]:
    """A run with a recorded scope and a live run credential: its id, its context, its scope."""
    run_id = new_id("run")
    scope = _scope(starter, providers=frozenset({new_id("prv")}))
    starter_ctx = await harness.member_context("ana@example.com", tenant)
    await harness.record_run_scope(starter_ctx, run_id, scope)
    value = await harness.bearer("run", tenant, subject=run_id)
    return run_id, await harness.resolve_bearer(value), scope


# --- the run scope -------------------------------------------------------------------------------


async def test_run_credential_admitted_only_for_its_scope(harness: RealM01Harness) -> None:
    """``authorize`` step 1 for a ``run``: its own run, and nothing else.

    The four refusals are each a different reason, and a single "forbidden" assertion would not
    tell them apart: another run of the same tenant, an action no run scope names, a run whose
    scope was never recorded, and the read of another run's scope.
    """
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    await harness.declare_actions([OWN_RUN, NOT_A_RUN_ACTION])
    mine, ctx, scope = await _run(harness, "A", ana)
    theirs, _, _ = await _run(harness, "A", ana)

    own = Target(ref=TargetRef(kind="run", id=mine))
    other = Target(ref=TargetRef(kind="run", id=theirs))
    assert await _code(harness.authorizer.authorize(ctx, OWN_RUN.name, own)) is None
    assert await _code(harness.authorizer.authorize(ctx, OWN_RUN.name, other)) == "auth.forbidden"
    assert (
        await _code(harness.authorizer.authorize(ctx, NOT_A_RUN_ACTION.name, own))
        == "auth.forbidden"
    )
    # A run credential whose scope nobody recorded reaches nothing at all, including its own run.
    unrecorded = new_id("run")
    stray = await harness.resolve_bearer(await harness.bearer("run", "A", subject=unrecorded))
    nothing = Target(ref=TargetRef(kind="run", id=unrecorded))
    assert await _code(harness.authorizer.authorize(stray, OWN_RUN.name, nothing)) == (
        "auth.forbidden"
    )

    # And the scope read itself (ruling R37): its own, with the providers it was recorded with.
    assert (await harness.run_scope(ctx, mine)).providers == scope.providers
    assert (await harness.run_scope(ctx, mine)).version_ref == scope.version_ref
    assert await _code(harness.run_scope(ctx, theirs)) == "auth.forbidden"
    session = await harness.member_context("ana@example.com", "A")
    assert await _code(harness.run_scope(session, mine)) == "auth.forbidden"


async def test_run_scope_is_recorded_once_and_not_by_a_job(harness: RealM01Harness) -> None:
    """The scope every later decision reads cannot be rewritten under a running run, and a
    credential the contract does not name cannot write one at all."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    session = await harness.member_context("ana@example.com", "A")
    run_id = new_id("run")
    await harness.record_run_scope(session, run_id, _scope(ana))
    assert await _code(harness.record_run_scope(session, run_id, _scope(ana))) == (
        "auth.run_scope_exists"
    )
    job = await harness.resolve_bearer(await harness.bearer("job", "A", subject=new_id("job")))
    assert await _code(harness.record_run_scope(job, new_id("run"), _scope(ana))) == (
        "auth.credential_kind_not_accepted"
    )


async def test_revoke_run_credential_reaches_only_the_credential_in_scope(
    harness: RealM01Harness,
) -> None:
    """At run end the run's own credential stops being live, and no other credential moves."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    _, ctx, _ = await _run(harness, "A", ana)
    _, other, _ = await _run(harness, "A", ana)
    session = await harness.member_context("ana@example.com", "A")
    assert await harness.is_live(ctx) is True
    await harness.revoke_run_credential(ctx)
    assert await harness.is_live(ctx) is False
    assert await harness.is_live(other) is True
    assert await harness.is_live(session) is True
    # A second revocation never reaches the definer: ``scoped_transaction`` refuses a credential
    # the database no longer admits before the body runs, which is the same refusal every other
    # operation of a revoked credential gets.
    assert await _code(harness.revoke_run_credential(ctx)) == "auth.unauthenticated"


# --- broker tokens -------------------------------------------------------------------------------


async def test_resolve_broker_token_refuses_unbound_wrong_source_and_ended_run(
    harness: RealM01Harness,
) -> None:
    """The broker's lookup, refusal by refusal.

    The bound case in the middle is the control: without it every assertion here is satisfied by a
    lookup that refuses everything, which is exactly what a missing scope read would produce.
    """
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    run_id, ctx, scope = await _run(harness, "A", ana)
    digest = bearer_hash((await harness.issue_broker_token(ctx, run_id)).get_secret_value())

    # Unbound: a real token that is not usable yet (ADR 0019 rule 2), refused with the contract's
    # own code (section 5, oaf-api#26) -- from any source, since nothing is bound to compare
    # against. A token that was never issued is still the plain invalid answer.
    unknown = bearer_hash("never issued")
    for source in (BOX, OTHER_BOX, RUNNER):
        assert await _refusal(harness.resolve_broker_token(digest, source)) == (
            "auth.broker_token_unbound",
            403,
        ), source
    assert await _refusal(harness.resolve_broker_token(unknown, BOX)) == (
        "auth.broker_token_invalid",
        401,
    )
    # An unbound token of a run that has ended is the plain invalid answer (review round 1 on
    # oaf-api#376): only a live run's token is told it is unbound. A second run, so the bound
    # path below keeps its own.
    ended_id, ended_ctx, _ = await _run(harness, "A", ana)
    ended = bearer_hash((await harness.issue_broker_token(ended_ctx, ended_id)).get_secret_value())
    await harness.revoke_run_credential(ended_ctx)
    assert await _refusal(harness.resolve_broker_token(ended, BOX)) == (
        "auth.broker_token_invalid",
        401,
    )
    await harness.bind_broker_token(ctx, run_id, BOX)
    grant = await harness.resolve_broker_token(digest, BOX)
    assert (grant.tenant_id, grant.run_id) == (harness.tenant("A"), run_id)
    assert grant.version_ref == scope.version_ref
    assert grant.providers == scope.providers
    assert grant.run_credential_hash.get_secret_value() == (ctx.credential_hash.get_secret_value())
    # The token's own expiry (oaf-runner#4, oaf-kernel#150): its row's, which the broker caps its
    # grant cache at, and never past the run credential it was issued under. Read from the row
    # rather than compared with "some future time", so a grant carrying the credential's expiry
    # or a constant would fail once the two differ.
    token_expiry = harness.su.execute(
        "SELECT expires_at FROM oaf.broker_tokens WHERE hash = %s", (digest,)
    ).fetchone()
    assert token_expiry is not None and grant.expires_at == token_expiry[0]
    assert grant.expires_at <= await harness.credential_expires_at(ctx)
    harness.su.execute(
        "UPDATE oaf.broker_tokens SET expires_at = expires_at - interval '1 minute' "
        "WHERE hash = %s",
        (digest,),
    )
    moved = await harness.resolve_broker_token(digest, BOX)
    assert moved.expires_at is not None and grant.expires_at is not None
    assert (grant.expires_at - moved.expires_at).total_seconds() == 60

    # The wrong source, and a runner id that is the box's address spelled the same way: the kind
    # is part of what is stored, so the two are different sources and not one.
    assert await _code(harness.resolve_broker_token(digest, OTHER_BOX)) == (
        "auth.broker_token_invalid"
    )
    assert await _code(harness.resolve_broker_token(digest, RUNNER)) == "auth.broker_token_invalid"
    # A binding is set once.
    assert await _code(harness.bind_broker_token(ctx, run_id, OTHER_BOX)) == (
        "auth.broker_token_already_bound"
    )
    # An unknown token is the same answer as a wrong source: neither is an oracle.
    assert await _code(harness.resolve_broker_token(unknown, BOX)) == "auth.broker_token_invalid"

    # The ended run: the token row is untouched and the run's credential is gone, which is what
    # makes the second of the two resolutions fail.
    await harness.revoke_run_credential(ctx)
    assert (
        harness.su.execute(
            "SELECT revoked FROM oaf.broker_tokens WHERE hash = %s", (digest,)
        ).fetchone()
    ) == (False,)
    assert await _code(harness.resolve_broker_token(digest, BOX)) == "auth.broker_token_invalid"


async def test_broker_token_refuses_a_suspended_and_a_deleted_workspace(
    harness: RealM01Harness,
) -> None:
    """6.2: the tenant's state is read on every lookup, not at issue."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    run_id, ctx, _ = await _run(harness, "A", ana)
    digest = bearer_hash((await harness.issue_broker_token(ctx, run_id)).get_secret_value())
    await harness.bind_broker_token(ctx, run_id, BOX)
    assert (await harness.resolve_broker_token(digest, BOX)).run_id == run_id
    for state, code in (("suspended", "tenant.suspended"), ("deleted", "tenant.deleted")):
        harness.su.execute(
            "UPDATE oaf.tenant_links SET state = %s WHERE tenant_id = %s",
            (state, to_uuid(harness.tenant("A"), "ten")),
        )
        assert await _code(harness.resolve_broker_token(digest, BOX)) == code, state


async def test_broker_tokens_are_issued_and_revoked_for_the_runs_own_credential(
    harness: RealM01Harness,
) -> None:
    """Issue, bind and revoke all name a run, and all refuse a run that is not the caller's.

    The revocation writes ``identity.broker_token.revoked`` in its own transaction, which is what a
    broker cache reads; a committed revocation with no event would leave the token being served.
    """
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    mine, ctx, _ = await _run(harness, "A", ana)
    theirs, other_ctx, _ = await _run(harness, "A", ana)
    for step in (
        harness.issue_broker_token(ctx, theirs),
        harness.bind_broker_token(ctx, theirs, BOX),
        harness.revoke_broker_tokens(ctx, theirs),
    ):
        assert await _code(step) == "auth.forbidden"
    session = await harness.member_context("ana@example.com", "A")
    assert await _code(harness.issue_broker_token(session, mine)) == "auth.forbidden"

    digest = bearer_hash((await harness.issue_broker_token(ctx, mine)).get_secret_value())
    await harness.bind_broker_token(ctx, mine, BOX)
    await harness.revoke_broker_tokens(ctx, mine)
    assert await _code(harness.resolve_broker_token(digest, BOX)) == "auth.broker_token_invalid"
    events = harness.su.execute(
        "SELECT type, payload FROM m01_identity.outbox WHERE tenant_id = %s "
        "AND type = 'identity.broker_token.revoked'",
        (to_uuid(harness.tenant("A"), "ten"),),
    ).fetchall()
    assert [(t, p["run_id"]) for t, p in events] == [("identity.broker_token.revoked", mine)]
    # A revoked run may be issued a new token: the one-live-token rule is about the live case.
    await harness.issue_broker_token(ctx, mine)
    # The other run is untouched by any of it.
    await harness.issue_broker_token(other_ctx, theirs)


async def test_one_live_broker_token_per_run(harness: RealM01Harness) -> None:
    """``bind`` and ``revoke`` address a token by its run, so two live tokens for one run would
    make either call ambiguous. The database is what refuses the second, not the service."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    run_id, ctx, _ = await _run(harness, "A", ana)
    await harness.issue_broker_token(ctx, run_id)
    assert await _code(harness.issue_broker_token(ctx, run_id)) == "auth.forbidden"
    assert (
        harness.su.execute(
            "SELECT count(*) FROM oaf.broker_tokens WHERE run_id = %s", (to_uuid(run_id, "run"),)
        ).fetchone()
    ) == (1,)


# --- the whole public document -------------------------------------------------------------------


def _operations() -> list[tuple[str, str, str]]:
    """Every ``(operationId, method, path template)`` of the checked-in document."""
    document: Mapping[str, Any] = json.loads(checked_in_text("v1"))
    out: list[tuple[str, str, str]] = []
    for template, item in sorted(document["paths"].items()):
        for verb, op in item.items():
            if verb in ("get", "post", "put", "patch", "delete", "head", "options", "trace"):
                out.append((str(op["operationId"]), verb, template))
    return out


def _path_of(template: str) -> str:
    """The template with every ``{placeholder}`` filled; the values name nothing on purpose."""
    path = template
    while "{" in path:
        start = path.index("{")
        end = path.index("}", start)
        path = f"{path[:start]}{new_id('ten')}{path[end + 1 :]}"
    return path


def _app(harness: RealM01Harness) -> FastAPI:
    """The real application over this test's database, with the forwards off.

    ``create_app`` and not the harness's hand-built app: the claim is about every operation of the
    document, and the hand-built app mounts four routers. With the forwards off, the paths other
    processes serve answer 404 -- which is the same answer with and without a credential, so they
    are still part of the comparison below rather than excluded from it.
    """
    return create_app(
        Settings(
            env="dev",
            database_url=SecretStr(harness.install.url("oaf_app", harness.database)),
            rate_limit_per_address=10_000,
            rate_limit_per_api_key=10_000,
            rate_limit_per_tenant=10_000,
        ),
        forwards=False,
    )


async def test_broker_token_never_accepted_by_platform_api(harness: RealM01Harness) -> None:
    """A live, bound broker token buys **nothing** at the public API, over every operation.

    The assertion is that each operation answers a bound broker token exactly what it answers a
    request with no credential at all: same status, same error code. That is a sharper claim than
    "401 somewhere", which a blanket refusal of every request would satisfy, and it needs no list
    of which operations are public -- a public one answers 200 both times and is still measured.

    The two controls stop it going vacuous: the operation count is reconciled against the document,
    so an operation silently skipped fails the test, and a real session is admitted to one of the
    operations in the same app, so "everything is 401 here" cannot pass for a clean sweep.
    """
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "owner")
    # The real M2 this app builds reads the tenant's own workspace row, and this harness plants
    # only the authority one (``tests/m01/test_app_wiring.py`` says why). Without it the control
    # below answers 404 and the sweep would be measuring a database nothing can reach.
    harness.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind) VALUES (%s, 'A', 'standard')",
        (to_uuid(harness.tenant("A"), "ten"),),
    )
    run_id, ctx, _ = await _run(harness, "A", ana)
    token = (await harness.issue_broker_token(ctx, run_id)).get_secret_value()
    await harness.bind_broker_token(ctx, run_id, BOX)
    # Live and usable at the one door that accepts it, so the value under test is a working token
    # and not a string that nothing would have accepted anyway.
    assert (await harness.resolve_broker_token(bearer_hash(token), BOX)).run_id == run_id

    operations = _operations()
    assert len(operations) >= 40, len(operations)
    app = _app(harness)
    transport = httpx.ASGITransport(app=app)
    refused = 0
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        for operation_id, method, template in operations:
            path = _path_of(template)
            anonymous = await client.request(method, path, json={})
            presented = await client.request(
                method, path, json={}, headers={"Authorization": f"Bearer {token}"}
            )
            assert (presented.status_code, _error_of(presented)) == (
                anonymous.status_code,
                _error_of(anonymous),
            ), operation_id
            if presented.status_code == 401:
                assert _error_of(presented) == "auth.unauthenticated", operation_id
                refused += 1
        # The control: a real credential is admitted by this very app, so the sweep above is
        # measuring the token and not a database nothing can reach.
        session = await harness.login("ana@example.com", "A")
        admitted = await client.get(
            "/v1/roles",
            headers={"Authorization": f"Bearer {session.access_token.get_secret_value()}"},
        )
    assert admitted.status_code == 200, admitted.text
    assert refused >= 20, refused


def _error_of(reply: httpx.Response) -> str | None:
    try:
        body = reply.json()
    except ValueError:
        return None
    return body.get("error", {}).get("code") if isinstance(body, dict) else None


async def test_current_run_on_behalf_of_names_the_user_a_run_acts_for(
    harness: RealM01Harness,
) -> None:
    """OpenAgenticFramework#627: a service that resolves a forwarded run credential itself named
    the meta assistant's run as the actor, where M01 names the user it acts for, and M13 refused
    its audit entries. ``oaf.current_run_on_behalf_of()`` answers that user for the credential in
    scope, and nothing for a run that acts for nobody or for any other credential."""
    from oaf_kernel.db import scoped_transaction
    from sqlalchemy import text

    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    session = await harness.member_context("ana@example.com", "A")
    assistant_run = new_id("run")
    scope = _scope(ana).model_copy(update={"on_behalf_of_user_id": ana})
    await harness.record_run_scope(session, assistant_run, scope)
    assistant = await harness.resolve_bearer(
        await harness.bearer("run", "A", subject=assistant_run)
    )
    _, plain_run, _ = await _run(harness, "A", ana)

    async def answer(ctx: Any) -> object:
        async with scoped_transaction(harness.engine, ctx) as conn:
            return (await conn.execute(text("SELECT oaf.current_run_on_behalf_of()"))).scalar()

    assert assistant.actor.id == ana  # M01's own answer, the one the definer must agree with
    assert await answer(assistant) == ana
    assert await answer(plain_run) is None
    assert await answer(session) is None
