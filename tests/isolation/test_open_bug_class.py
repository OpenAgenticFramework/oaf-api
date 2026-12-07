# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One named test per row of ADR 0014's *open bug class* that phase 1 can reach.

The ADR lists the places a tenant wall made of row-level security does not reach by itself —
anywhere a tenant is carried in memory rather than read from the database — and says each row has
an owner and a required test. This file is that inventory, and ``ROWS`` below is the part that
matters: every row is either a test here, a test named elsewhere in the repository, or a deferral
with the ticket that will close it. ``test_every_row_of_the_open_bug_class_is_accounted_for``
resolves each reference, so a renamed or deleted test fails here rather than leaving a row
silently uncovered — which is the failure mode this inventory exists to prevent.
"""

import asyncio
import importlib
from dataclasses import dataclass

import pytest
from oaf_kernel.db import scoped_transaction
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from sqlalchemy import text

from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from tests.isolation.conftest import World


@dataclass(frozen=True)
class Row:
    """One row of the open bug class: where it is tested, or why it is not yet."""

    covered_by: str | None  # "module::test_name", resolved by the totality test
    deferred_to: str | None  # the issue that will cover it
    note: str


ROWS: dict[str, Row] = {
    "request context": Row(
        covered_by="tests.isolation.test_open_bug_class::"
        "test_request_context_never_leaks_between_tenants_under_concurrency",
        deferred_to=None,
        note=(
            "the bound credential is a ContextVar and the connection comes from a shared pool, "
            "so the test reads both halves: what the database says the scope is, and what the "
            "ContextVar says the bound credential is"
        ),
    ),
    "caches": Row(
        covered_by="tests.isolation.test_open_bug_class::"
        "test_the_admission_cache_never_answers_for_another_tenant",
        deferred_to=None,
        note="M01's admission cache is keyed in memory, not read from the database each time",
    ),
    "event fan-out": Row(
        covered_by="tests.isolation.test_event_definers::"
        "test_a_tenant_session_reaches_no_event_of_either_tenant",
        deferred_to=None,
        note=(
            "a tenant's session can neither read the event outbox nor queue a job from another "
            "tenant's event: each enqueue_event_job is the event worker's alone (oaf-api#460)"
        ),
    ),
    "oaf-auth": Row(
        covered_by="tests.isolation.test_db_layer::"
        "test_the_authentication_login_reads_no_tenant_table_but_m2s_tenants",
        deferred_to=None,
        note="a process reachable without a credential; its blast radius is its grants",
    ),
    "internal callees": Row(
        covered_by="tests.m13.test_guards::"
        "test_a_joined_connection_opened_by_another_credential_is_refused",
        deferred_to=None,
        note=(
            "a module joining the internal adapter's transaction inherits its scope; the guard "
            "is that the joined connection's credential is the one the callee was handed"
        ),
    ),
    "each BYPASSRLS owner role": Row(
        covered_by="tests.isolation.test_negative_controls::"
        "test_every_crossing_of_the_wall_reachable_from_the_api_is_named",
        deferred_to=None,
        note="with its complement, test_the_other_bypassrls_definers_are_out_of_the_apis_reach_"
        "entirely, the two cover every such definer in the database",
    ),
    "worker lifetimes": Row(
        covered_by=None,
        deferred_to="oaf-api#14 (the module event worker) and P1-39 (the scheduled-job runner)",
        note=(
            "neither process exists on main, so there is no lifetime to test: a job's credential "
            "is minted by the worker, and the worker is the thing that has not been built. The "
            "definer side of it is covered — oaf.enqueue_event_job_row takes the tenant from the "
            "event row — but the process that dequeues and runs under it is not here."
        ),
    ),
    "the broker": Row(
        covered_by=None,
        deferred_to="P2-2b",
        note="the ADR assigns this row to phase 2; named here so the inventory is the whole list",
    ),
}


def test_every_row_of_the_open_bug_class_is_accounted_for() -> None:
    """Each row names a test that exists, or a ticket. A reference that has rotted fails here.

    The reason this is a test and not a comment: an inventory of test names is the one kind of
    documentation that goes stale without anything failing, and a row whose test was renamed away
    reads exactly like a row that is covered.
    """
    assert len(ROWS) == 8, sorted(ROWS)
    for name, row in ROWS.items():
        assert (row.covered_by is None) != (row.deferred_to is None), name
        assert row.note.strip(), name
        if row.covered_by is None:
            continue
        module_name, _, test_name = row.covered_by.partition("::")
        module = importlib.import_module(module_name)
        assert hasattr(module, test_name), f"{name}: {row.covered_by} does not exist"


async def test_request_context_never_leaks_between_tenants_under_concurrency(
    world: World,
) -> None:
    """Both tenants' transactions open at once, on one engine and one pool, interleaved.

    The scope is transaction-local and the bound credential is a ``ContextVar``, so a tenant
    carried on the wrong task or a connection handed back with its scope still set would show up
    as a transaction reading somebody else's tenant. Each body asks the database whose tenant it
    is in and compares it with the credential it opened under.
    """
    engine = world.observability.engine
    assert current_tenant_context.get() is None, "a credential is bound before the test starts"

    async def whose_tenant(label: str) -> tuple[str, str, str]:
        tenant = getattr(world, label)
        async with scoped_transaction(engine, tenant.session) as conn:
            # Yield inside the transaction, so the tasks really are interleaved rather than
            # merely submitted together.
            await asyncio.sleep(0)
            seen = (await conn.execute(text("SELECT oaf.current_tenant()"))).scalar_one()
            await asyncio.sleep(0)
            # The in-memory half, read in the same body as the database half. Without it, a bound
            # credential shared between tasks would pass every assertion here: the scope is
            # transaction-local and is set from the context explicitly, so SQL would still answer
            # correctly while anything reading the ContextVar — an audit entry's actor, a
            # no-credential transaction's refusal — saw the other tenant.
            bound = current_tenant_context.get()
            assert bound is not None, label
            assert bound.tenant_id == tenant.tenant_id, (label, bound.tenant_id)
            assert bound.credential_hash is tenant.session.credential_hash, label
            again = (await conn.execute(text("SELECT oaf.current_tenant()"))).scalar_one()
        assert seen == again, (label, seen, again)
        # And it is reset on the way out, so nothing is left bound to this task for the next one.
        assert current_tenant_context.get() is None, label
        return label, str(seen), bound.tenant_id

    order = ["a", "b", "b", "a", "a", "b", "a", "b"]
    answers = await asyncio.gather(*(whose_tenant(label) for label in order))
    expected = {
        "a": (str(world.a.uuid), world.a.tenant_id),
        "b": (str(world.b.uuid), world.b.tenant_id),
    }
    assert [(label, *expected[label]) for label in order] == list(answers)
    assert current_tenant_context.get() is None


async def test_the_admission_cache_never_answers_for_another_tenant(world: World) -> None:
    """M01's admission cache, asked for one tenant's credential under the other tenant's name.

    The cache is keyed on ``(hash, tenant_id)`` and lives in the process, so this is the question
    the key has to answer: a credential hash that is live for A, presented for B, must be refused
    and must not be served out of A's own cached admission. Driven on a resolver with a real
    time-to-live, because the resolver the other suites use is built with ``ttl=0`` and so has no
    cache to poison.
    """
    resolver = PostgresContextResolver(
        world.observability.engine,
        world.observability.m01.tenancy,
        # Real rather than a stand-in: nothing here drives a poll, but the parameter has no default
        # on purpose, so a caller states what it is handing over (oaf-api#145).
        tenancy_events=TenancyOutbox(world.observability.engine),
        # Nothing polls here either, so the cache's events login is not built (oaf-api#460).
        events_engine=None,
        ttl=60.0,
    )

    admitted = await resolver.resolve_credential(world.a.session.credential_hash, world.a.tenant_id)
    assert admitted.tenant_id == world.a.tenant_id

    with pytest.raises(ApiError) as refused:
        await resolver.resolve_credential(world.a.session.credential_hash, world.b.tenant_id)
    assert refused.value.code == "auth.unauthenticated"

    # And the other way round, so the refusal is not an artefact of which one was cached first.
    await resolver.resolve_credential(world.b.session.credential_hash, world.b.tenant_id)
    with pytest.raises(ApiError) as refused_back:
        await resolver.resolve_credential(world.b.session.credential_hash, world.a.tenant_id)
    assert refused_back.value.code == "auth.unauthenticated"

    # The control: A's own credential still resolves, so the two refusals above are about the
    # tenant in the key and not about a resolver that has stopped admitting anybody.
    still = await resolver.resolve_credential(world.a.session.credential_hash, world.a.tenant_id)
    assert still.tenant_id == world.a.tenant_id
