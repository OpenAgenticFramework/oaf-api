# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which transaction scope a queued message is written in, and which templates each sender takes.

Before the contract's 2026-11-02 split, ``send_email`` opened a ``no_tenant_transaction`` and
**ignored ``ctx`` entirely**: a credential the database had never heard of queued mail just the
same, and a message queued for a change that then rolled back outlived it. The split made the
no-credential path its own operation, which is what let this one be fixed — so these tests are
about the scope, not about the templates, and the template pair at the end is the other half.

``tests/m13/harness.py``'s ``record_then_roll_back`` is the same measurement for the audit log, and
its lesson is copied here: **the row is observed inside the transaction before the rollback.**
Without that, a sender that quietly queued nothing would leave exactly the state a rollback test
looks for, and the test would pass having measured an inert write.
"""

import logging
from typing import Any, Literal, get_args

import pytest
from oaf_kernel.contracts.m13_observability import TenantedEmailTemplate, UntenantedEmailTemplate
from oaf_kernel.db import bind_credential, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from tests.m13.harness import RealObservabilityHarness

_COUNT = text("SELECT count(*) FROM m13_observability.outgoing_email")
_LINK = {"link": "https://oaf.example.test/i#tok-PLANT"}
# A hash of the right shape that no credential has: 64 hex characters the stub never stored.
UNKNOWN_HASH = "ab" * 32


async def _queued(conn: AsyncConnection) -> int:
    return int((await conn.execute(_COUNT)).scalar_one())


async def test_a_tenanted_send_is_atomic_with_the_callers_transaction(
    harness: RealObservabilityHarness,
) -> None:
    """A message queued for a change that rolls back must not outlive it.

    The connection is published the way the internal adapter publishes it — the credential bound
    first, then the connection — so the sender joins this transaction instead of opening a second
    one beside it. The count is taken **inside**, which is what makes the rollback assertion mean
    something: a sender that queued nothing would satisfy the second count on its own.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")

    class _Rolled(Exception):
        pass

    with pytest.raises(_Rolled):
        async with scoped_transaction(harness.engine, ctx) as conn:
            before = await _queued(conn)
            with bind_credential(ctx):
                token = current_connection.set(conn)
                try:
                    result = await harness.email.send_email(
                        ctx, "invitation", "ana@example.test", "en", dict(_LINK)
                    )
                finally:
                    current_connection.reset(token)
            assert result.status == "queued"
            assert await _queued(conn) == before + 1, "the send did not write on this transaction"
            raise _Rolled

    async with scoped_transaction(harness.engine, ctx) as conn:
        assert await _queued(conn) == 0, "the queued message outlived the transaction it was for"


async def test_a_tenanted_send_refuses_a_context_that_is_not_the_open_scopes_tenant(
    harness: RealObservabilityHarness,
) -> None:
    """``audit.py:203``'s assertion, for the email path.

    Joining a connection whose scope belongs to another tenant would write one tenant's mail inside
    another's transaction — and this table keeps no tenant column, so nothing downstream could ever
    notice. ``platform.internal`` rather than a ``notify.*`` code: the contract declares none for
    this, and a caller that hands in one tenant while holding another's scope open is a programming
    error, not a domain outcome.
    """
    await harness.configure_email(True)
    a = await harness.context("a", "session", "admin")
    b = await harness.context("b", "session", "admin")

    async with scoped_transaction(harness.engine, a) as conn:
        before = await _queued(conn)
        with bind_credential(a):
            token = current_connection.set(conn)
            try:
                with pytest.raises(ApiError) as refused:
                    await harness.email.send_email(
                        b, "invitation", "bea@example.test", "en", dict(_LINK)
                    )
            finally:
                current_connection.reset(token)
        assert refused.value.code == "platform.internal"
        assert await _queued(conn) == before, "the refused send queued a message anyway"
    assert harness.outbox() == []


async def test_a_tenanted_send_with_no_open_transaction_opens_its_own(
    harness: RealObservabilityHarness,
) -> None:
    """The caller that is not inside a transaction still works, and its message persists.

    This is the in-process path every caller in this repository uses today: M1 closes its own
    scoped transaction before it asks for mail, so there is no connection to join. Breaking it
    would be the obvious cost of the fix above, which is why it is asserted rather than assumed.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")

    result = await harness.email.send_email(
        ctx, "invitation", "cris@example.test", "en", dict(_LINK)
    )

    assert result.status == "queued"
    async with scoped_transaction(harness.engine, ctx) as conn:
        assert await _queued(conn) == 1
    assert [(m.to, m.sender, m.tenant_id) for m in harness.outbox()] == [
        ("cris@example.test", "send_email", ctx.tenant_id)
    ]


async def test_a_tenanted_send_under_a_credential_the_database_does_not_know_is_refused(
    harness: RealObservabilityHarness,
) -> None:
    """The sharpest statement that the write now goes through the tenant's own door.

    ``scoped_transaction`` asks the database which credential the hash is and refuses before any
    statement of ours runs. Under the old ``no_tenant_transaction`` this call queued the message,
    because nothing in the path ever looked at ``ctx``. So this is the test that fails if the fix is
    reverted, and it needs no tenant column to be true.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")
    unknown = ctx.model_copy(update={"credential_hash": SecretStr(UNKNOWN_HASH)})

    with pytest.raises(ApiError) as refused:
        await harness.email.send_email(
            unknown, "invitation", "dani@example.test", "en", dict(_LINK)
        )

    assert refused.value.code == "auth.unauthenticated"
    async with scoped_transaction(harness.engine, ctx) as conn:
        assert await _queued(conn) == 0
    assert harness.outbox() == []


@pytest.mark.parametrize(
    ("sender", "template"),
    [("send_email", "verify_email"), ("send_untenanted_email", "invitation")],
)
async def test_each_sender_refuses_a_template_outside_its_own_subset(
    harness: RealObservabilityHarness, sender: str, template: Any
) -> None:
    """Both directions, and neither is vacuous: ``verify_email`` is untenanted-only and
    ``invitation`` tenanted-only, so each call below names a template its sender must not send.

    The types say this and nothing enforces them at run time; over the listener the request model
    refuses it with 422 before the module is reached, so this is the in-process half.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")

    with pytest.raises(ApiError) as refused:
        if sender == "send_email":
            await harness.email.send_email(ctx, template, "eva@example.test", "en", dict(_LINK))
        else:
            await harness.email.send_untenanted_email(
                template, "eva@example.test", "en", dict(_LINK)
            )

    assert refused.value.code == "platform.internal"
    async with scoped_transaction(harness.engine, ctx) as conn:
        assert await _queued(conn) == 0
    assert harness.outbox() == []


@pytest.mark.parametrize("language", ["en", "es"])
async def test_password_reset_is_accepted_by_both_senders(
    harness: RealObservabilityHarness, language: Literal["en", "es"]
) -> None:
    """The overlap, which is the reason the test above says *outside its own subset* rather than
    *from the other subset*: ``password_reset`` is in **both**, because self-service reset forwards
    no credential while an admin-triggered reset link carries a session.

    A rule read the other way would have the pair above pick this template and assert a refusal the
    contract requires not to happen.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")

    tenanted = await harness.email.send_email(
        ctx, "password_reset", f"t-{language}@example.test", language, dict(_LINK)
    )
    untenanted = await harness.email.send_untenanted_email(
        "password_reset", f"u-{language}@example.test", language, dict(_LINK)
    )

    assert (tenanted.status, untenanted.status) == ("queued", "queued")
    assert [(m.sender, m.tenant_id) for m in harness.outbox()] == [
        ("send_email", ctx.tenant_id),
        ("send_untenanted_email", None),
    ]
    # The claim the test name rests on, from the contract's own two aliases.
    assert "password_reset" in get_args(TenantedEmailTemplate)
    assert "password_reset" in get_args(UntenantedEmailTemplate)


# ------------------------------------------------- the three guards a review round found missing


async def test_the_untenanted_sender_refuses_to_write_inside_a_tenants_scope(
    harness: RealObservabilityHarness,
) -> None:
    """It joined any published connection, including a tenant's, and wrote the message there.

    A caller holding a credential is a caller that should be using ``send_email``: the untenanted
    sender exists for paths that forward none. Joining a bound connection anyway put one tenant's
    transaction behind a message that is installation-scoped by design — and this table keeps no
    tenant column, so nothing afterwards could show it had happened.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")

    async with scoped_transaction(harness.engine, ctx) as conn:
        before = await _queued(conn)
        with bind_credential(ctx):
            token = current_connection.set(conn)
            try:
                with pytest.raises(ApiError) as refused:
                    await harness.email.send_untenanted_email(
                        "password_reset", "fran@example.test", "en", {}
                    )
            finally:
                current_connection.reset(token)
        assert refused.value.code == "platform.internal"
        assert await _queued(conn) == before
    assert harness.outbox() == []


async def test_a_joined_send_whose_credential_is_not_the_open_scopes_is_refused(
    harness: RealObservabilityHarness,
) -> None:
    """Matching tenants was not enough, and this is the hole it left.

    Joining a connection skips ``scoped_transaction``, which is the only thing that asks the
    database whether a hash is a live credential at all. So a context with the right tenant and an
    unknown credential queued mail on the strength of a scope somebody else had opened — the
    unknown-credential test above could not see it, because it exercises the branch where no
    connection is published.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")
    unknown = ctx.model_copy(update={"credential_hash": SecretStr(UNKNOWN_HASH)})

    async with scoped_transaction(harness.engine, ctx) as conn:
        before = await _queued(conn)
        with bind_credential(ctx):
            token = current_connection.set(conn)
            try:
                with pytest.raises(ApiError) as refused:
                    await harness.email.send_email(
                        unknown, "invitation", "gabi@example.test", "en", {}
                    )
            finally:
                current_connection.reset(token)
        assert refused.value.code == "platform.internal"
        assert await _queued(conn) == before
    assert harness.outbox() == []


async def test_the_subset_refusal_does_not_log_the_value_it_refused(
    harness: RealObservabilityHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """The guard logged the template it was given, verbatim.

    The parameter is typed, so a value outside the subset is a programming error — but the runtime
    guard exists precisely because nothing enforces the type, and a caller that put a link token or
    a credential hash in that slot had it copied into the log by the guard that refused it. Rule 6:
    never logged.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")
    planted = "tok-PLANT-secret-in-the-template-slot"

    with caplog.at_level(logging.ERROR):
        with pytest.raises(ApiError):
            await harness.email.send_email(ctx, planted, "hugo@example.test", "en", {})  # type: ignore[arg-type]

    assert planted not in caplog.text
    assert "send_email" in caplog.text, "the refusal must still say which sender it was"
