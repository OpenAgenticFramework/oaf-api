# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The refusals and the races, each one a defect this change had and a test it did not (oaf-api#9).

Every test here was written for a finding from the adversarial round. They are grouped by the
property they hold rather than by the file they touch, because each one is a claim the module makes
about what it will not do.
"""

import asyncio
from datetime import UTC, datetime

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m13_observability import AuditFilter
from oaf_kernel.db import bind_credential, no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import PageParams
from sqlalchemy import text

from oaf_api.m13_observability import email as email_module
from oaf_api.m13_observability.audit import SYSTEM_ACTOR_KIND
from oaf_api.m13_observability.email import _FAILED, _RETRY, _SENT
from tests.m13.harness import RealObservabilityHarness


def _installation_entry(actor: Actor, *, source: str = "api") -> AuditEntry:
    return AuditEntry(
        scope="installation",
        tenant_id=None,
        actor=actor,
        source=source,  # type: ignore[arg-type]
        action="email_delivery.configured",
        target_kind="email_delivery",
        target_id="sec_" + "d" * 32,
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id="req_" + "e" * 32,
    )


def _tenant_entry(ctx: TenantContext) -> AuditEntry:
    return AuditEntry(
        scope="tenant",
        tenant_id=ctx.tenant_id,
        actor=ctx.actor,
        source=ctx.source,
        action="identity.team.created",
        target_kind="team",
        target_id="tem_" + "a" * 32,
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id=ctx.request_id,
    )


# --- attribution ---------------------------------------------------------------------------------


async def test_a_credentialless_caller_cannot_file_a_row_attributed_to_a_person(
    harness: RealObservabilityHarness,
) -> None:
    """Maintenance has no actor to borrow. Overriding only the source left the caller's actor in
    place, so a purge or a sweeper could file a row that reads as a named user's doing."""
    await harness.audit.record_installation_audit(
        None, _installation_entry(Actor(kind="user", id="usr_" + "f" * 32), source="ui")
    )
    rows = harness.installation_entries()
    assert len(rows) == 1
    # The kind is the installation's, not the one the caller claimed.
    assert rows[0].actor.kind == SYSTEM_ACTOR_KIND
    assert rows[0].source == "system"
    # The id is kept: it names which maintenance job wrote the row.
    assert rows[0].actor.id == "usr_" + "f" * 32


# --- the entry's scope must be the operation's (oaf-api#156) ------------------------------------
#
# Every test here calls the shared writer directly. None goes through the internal listener, whose
# own scope check would answer first and leave the writer's untested.


async def test_a_tenant_entry_to_the_installation_writer_is_refused_and_written_nowhere(
    harness: RealObservabilityHarness,
) -> None:
    """The measured defect: a ``scope="tenant"`` entry sent to ``record_installation_audit`` was
    accepted, stored in the operator stream with its tenant dropped, and absent from the tenant's
    own log. Asserted for each way of calling it, and for both streams afterwards."""
    ctx = await harness.context("a", "session", "admin")
    operator = await harness.operator_context()
    wrong = _tenant_entry(ctx)
    for caller in (None, operator, ctx):
        with pytest.raises(ApiError) as refused:
            await harness.audit.record_installation_audit(caller, wrong)
        assert (refused.value.code, refused.value.status) == ("audit.scope_mismatch", 400)
    assert harness.installation_entries() == [], "a tenant entry reached the operator stream"
    assert harness.entries("a") == [], "the refusal wrote to the tenant stream"


async def test_an_installation_entry_to_the_tenant_writer_is_refused_and_written_nowhere(
    harness: RealObservabilityHarness,
) -> None:
    """The reverse direction, asserted on its own: an installation entry must never land in a
    tenant's log, and the refusal is the scope's, not an accident of ``tenant_id`` being null."""
    ctx = await harness.context("a", "session", "admin")
    wrong = _installation_entry(ctx.actor, source=ctx.source)
    with pytest.raises(ApiError) as refused:
        await harness.audit.record_audit(ctx, wrong)
    assert (refused.value.code, refused.value.status) == ("audit.scope_mismatch", 400)
    assert harness.entries("a") == []
    assert harness.installation_entries() == []


async def test_the_refusal_reads_the_scope_and_not_whether_the_tenant_is_null(
    harness: RealObservabilityHarness,
) -> None:
    """Each entry below is right in every field but ``scope``. A writer that refused on
    ``tenant_id`` being present or absent would pass the two tests above and accept both."""
    ctx = await harness.context("a", "session", "admin")
    tenant_looking = _tenant_entry(ctx).model_copy(update={"scope": "installation"})
    installation_looking = _installation_entry(ctx.actor, source=ctx.source).model_copy(
        update={"scope": "tenant"}
    )
    with pytest.raises(ApiError) as refused:
        await harness.audit.record_audit(ctx, tenant_looking)
    assert refused.value.code == "audit.scope_mismatch"
    with pytest.raises(ApiError) as refused:
        await harness.audit.record_installation_audit(None, installation_looking)
    assert refused.value.code == "audit.scope_mismatch"
    assert harness.entries("a") == []
    assert harness.installation_entries() == []


async def test_a_scope_mismatch_is_refused_on_a_joined_connection_with_no_partial_write(
    harness: RealObservabilityHarness,
) -> None:
    """In a caller's own transaction the refusal must leave that transaction's earlier work alone
    and write nothing of its own: the write happens on the caller's connection, so a check placed
    after it would have left a row behind to be committed."""
    ctx = await harness.context("a", "session", "admin")
    good = _tenant_entry(ctx)
    async with scoped_transaction(harness.engine, ctx) as conn:
        token = current_connection.set(conn)
        try:
            with bind_credential(ctx):
                await harness.audit.record_audit(ctx, good)
                with pytest.raises(ApiError) as refused:
                    await harness.audit.record_audit(
                        ctx, _installation_entry(ctx.actor, source=ctx.source)
                    )
                assert refused.value.code == "audit.scope_mismatch"
        finally:
            current_connection.reset(token)
    assert [e.target_id for e in harness.entries("a")] == [good.target_id]
    assert harness.installation_entries() == []


async def test_matching_scopes_are_still_recorded_and_the_context_still_decides_attribution(
    harness: RealObservabilityHarness,
) -> None:
    """The control for the three above: a refusal test passes against a writer that refuses
    everything. Each stream accepts its own scope, and source and actor still come from the call."""
    ctx = await harness.context("a", "session", "admin")
    await harness.audit.record_audit(ctx, _tenant_entry(ctx))
    await harness.audit.record_installation_audit(
        None, _installation_entry(Actor(kind="user", id="usr_" + "f" * 32), source="ui")
    )
    [mine] = harness.entries("a")
    assert (mine.source, mine.actor) == (ctx.source, ctx.actor)
    [op] = harness.installation_entries()
    assert (op.source, op.actor.kind) == ("system", SYSTEM_ACTOR_KIND)
    with pytest.raises(ApiError) as relabelled:
        await harness.audit.record_audit(
            ctx,
            _tenant_entry(ctx).model_copy(update={"source": "ui" if ctx.source != "ui" else "api"}),
        )
    assert relabelled.value.code == "audit.context_mismatch"


# --- the tenant wall on a joined connection ------------------------------------------------------


async def test_a_read_on_another_tenants_joined_connection_is_refused(
    harness: RealObservabilityHarness,
) -> None:
    """Joining the caller's transaction is what keeps an audit row from outliving its change, and
    it means reading under a scope somebody else set. If that scope is another tenant's, the rows
    would come from them while the caller believes it asked about itself."""
    mine = await harness.context("a", "session", "admin")
    theirs = await harness.context("b", "session", "admin")
    async with scoped_transaction(harness.engine, mine) as conn:
        token = current_connection.set(conn)
        try:
            with bind_credential(mine):
                # Same tenant: allowed, and it really reads.
                page = await harness.audit.query_audit(mine, AuditFilter(), PageParams())
                assert page.items == []
                with pytest.raises(ApiError) as refused:
                    await harness.audit.query_audit(theirs, AuditFilter(), PageParams())
                assert refused.value.code == "audit.tenant_mismatch"
        finally:
            current_connection.reset(token)


async def test_a_joined_connection_opened_by_another_credential_is_refused(
    harness: RealObservabilityHarness,
) -> None:
    """The same tenant is not the same scope: the credential has to match as well.

    The credential hash is what ``scoped_transaction`` sets and what the database derives the tenant
    from, so two contexts agreeing on the tenant while naming different credentials describe two
    different scopes — and joining one while believing the other means reading and writing inside a
    transaction somebody else's credential opened.

    **Latent, like the unbound case below, and measured rather than assumed** (oaf-api#168): the
    only publisher of this connection is the kernel's internal adapter, this process mounts only
    M13 on it, and that handler hands the module the context the adapter bound — so no caller can
    reach this today. The twin on the email path *was* reachable and was fixed as blocking in
    oaf-api#166. It is kept for the reason ``_joined_for``'s docstring opens with: the guarantee
    belongs to the adapter and the gateway, both outside this module, so it is re-checked here.

    ``platform.internal`` and not ``audit.tenant_mismatch``: the tenant does match, and naming the
    wrong field would send a reader looking for a tenant bug that is not there.
    """
    ctx = await harness.context("a", "session", "admin")
    # The same tenant and actor, a different credential: an api_key of the same workspace.
    other = await harness.context("a", "api_key", "admin")
    assert other.tenant_id == ctx.tenant_id
    assert other.credential_hash.get_secret_value() != ctx.credential_hash.get_secret_value()

    # A row exists, so a refused read is a refusal rather than an honestly empty page — and the
    # positive control below shows the same read works when the scope is the caller's own.
    await harness.audit.record_audit(ctx, _tenant_entry(ctx))
    before = len(harness.entries("a"))

    async with scoped_transaction(harness.engine, other) as conn:
        token = current_connection.set(conn)
        try:
            with bind_credential(other):
                # The scope belongs to ``other``; the module is handed ``ctx``.
                with pytest.raises(ApiError) as refused_write:
                    await harness.audit.record_audit(ctx, _tenant_entry(ctx))
                with pytest.raises(ApiError) as refused_read:
                    await harness.audit.query_audit(ctx, AuditFilter(), PageParams())
                # Both by code and status, not merely "an ApiError": a regression that read the
                # rows and then failed for an unrelated reason would satisfy a bare raises-check.
                for refused in (refused_write, refused_read):
                    assert (refused.value.code, refused.value.status) == ("platform.internal", 500)
                    assert refused.value.details == {"field": "credential"}
        finally:
            current_connection.reset(token)

    assert len(harness.entries("a")) == before, "the refused write left a row"
    # The control: the same read, under the scope that is actually the caller's, answers.
    page = await harness.audit.query_audit(ctx, AuditFilter(), PageParams())
    assert len(page.items) == before


async def test_a_tenant_read_on_an_unbound_joined_connection_is_refused(
    harness: RealObservabilityHarness,
) -> None:
    """The adapter publishes a connection on two paths and only the tenanted one binds a
    credential: an untenanted internal call runs in a ``no_tenant_transaction``, which the kernel
    refuses to open while anything is bound. So an unbound joined connection is an *untenanted*
    one, and joining it for a tenant read is not a cross-tenant read -- ``oaf.current_tenant()`` is
    NULL there, so the fail-closed policy matches no row. It is worse placed than that: the caller
    would be handed an empty page as though the tenant had no entries, with a cursor encoded
    against nothing. An absent binding has to be a refusal, not a pass.

    No adapter path reaches this today -- an untenanted operation has no tenant context to hand in
    -- so the guard is latent and this test constructs the state directly. It is kept because the
    cost of the branch being wrong later is a wrong answer that looks like an answer.
    """
    ctx = await harness.context("a", "session", "admin")
    # A row exists, so an empty page would be a wrong answer rather than an honest one.
    await harness.audit.record_audit(ctx, _tenant_entry(ctx))
    bound_page = await harness.audit.query_audit(ctx, AuditFilter(), PageParams())
    assert len(bound_page.items) == 1

    # The untenanted path: a connection with no credential bound to it, published as the adapter
    # publishes one. `no_tenant_transaction` would refuse to open if anything were bound.
    async with no_tenant_transaction(harness.engine) as conn:
        token = current_connection.set(conn)
        try:
            with pytest.raises(ApiError) as refused:
                await harness.audit.query_audit(ctx, AuditFilter(), PageParams())
            assert (refused.value.code, refused.value.status) == ("audit.tenant_mismatch", 400)
        finally:
            current_connection.reset(token)


# --- the operator stream's cursor ----------------------------------------------------------------


async def test_a_malformed_installation_cursor_is_a_bad_request_not_a_fault(
    harness: RealObservabilityHarness,
) -> None:
    """The definer casts the cursor to bigint. Left to the cast it raised a database error, which
    a caller receives as a 500 for what is a bad request."""
    operator = await harness.operator_context()
    with pytest.raises(ApiError) as refused:
        await harness.audit.list_installation_audit(operator, PageParams(cursor="not-a-number"))
    assert refused.value.code == "request.bad_cursor"
    assert refused.value.status == 400
    # A well-formed cursor still reads, so the check above refuses the shape and nothing else.
    page = await harness.audit.list_installation_audit(operator, PageParams(cursor="999999"))
    assert page.items == []


@pytest.mark.parametrize(
    "cursor",
    [
        pytest.param("9" * 30, id="wider-than-bigint"),
        pytest.param("\u0663", id="arabic-indic-digit"),
        pytest.param("\u00b2", id="superscript-two"),
        pytest.param("01", id="leading-zero"),
    ],
)
async def test_a_cursor_str_isdigit_accepts_is_still_a_bad_request(
    harness: RealObservabilityHarness, cursor: str
) -> None:
    """Each of these returns True from ``str.isdigit()`` and is refused by the ``bigint`` cast --
    one for range, two for syntax. The first check here was ``isdigit()``, so each of these
    reached the cast and came back to the caller as a 500.
    """
    assert cursor.isdigit() or cursor == "01"
    operator = await harness.operator_context()
    with pytest.raises(ApiError) as refused:
        await harness.audit.list_installation_audit(operator, PageParams(cursor=cursor))
    assert (refused.value.code, refused.value.status) == ("request.bad_cursor", 400)


# --- the email queue -----------------------------------------------------------------------------


async def test_send_email_answers_not_configured_even_for_a_template_it_cannot_render(
    harness: RealObservabilityHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``send_email`` never raises for an installation with no delivery set up. Rendering before
    the configuration was read broke that for exactly the templates a later phase adds."""
    await harness.configure_email(False)
    ctx = await harness.context("a", "session", "admin")
    # A template with no file on disk: every template the contract names ships now (oaf-api#63),
    # so the file read is what is taken away.
    monkeypatch.setattr(email_module, "template_text", lambda template, language: None)
    result = await harness.email.inner.send_email(ctx, "pending_action", "a@example.test", "en", {})
    assert result.status == "not_configured"
    assert await harness.queued_email_rows() == []
    # Configured, the same call is the error it always was: the fix changed the order, not the rule.
    await harness.configure_email(True)
    with pytest.raises(ApiError) as raised:
        await harness.email.inner.send_email(ctx, "pending_action", "a@example.test", "en", {})
    assert raised.value.code == "platform.internal"


async def test_two_delivery_passes_cannot_send_one_message_twice(
    harness: RealObservabilityHarness,
) -> None:
    """A queued message carries a one-time link. Two passes both selecting it would both open the
    seal and both deliver it, and a success racing a failure would record a delivered message as
    failed."""
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")
    sent = await harness.email.inner.send_email(
        ctx,
        "invitation",
        "invited@example.test",
        "en",
        {"link": "https://example.test/accept#token=one-time", "inviter": "ana"},
    )
    assert sent.status == "queued"

    first, second = await asyncio.gather(
        harness.email.inner.deliver_queued(), harness.email.inner.deliver_queued()
    )
    # Exactly one pass delivered it, and the mailbox saw it once.
    assert (first + second) == 1, (first, second)
    assert len(harness.mailbox.delivered) == 1
    rows = await harness.queued_email_rows()
    assert [r["state"] for r in rows] == ["sent"]
    # A settled message holds no claim and no live sealed link.
    assert rows[0]["claimed_at"] is None
    assert rows[0]["sealed_link"] is None
    assert rows[0]["attempts"] == 1


async def test_a_claim_is_released_when_a_message_is_retried(
    harness: RealObservabilityHarness,
) -> None:
    """A pass that fails to deliver must not leave the message claimed, or the next pass waits out
    the lease for nothing."""
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")
    await harness.email.inner.send_email(
        ctx, "invitation", "invited@example.test", "en", {"link": "https://x.test", "inviter": "a"}
    )
    harness.mailbox.fail = True
    assert await harness.email.inner.deliver_queued() == 0
    rows = await harness.queued_email_rows()
    assert rows[0]["state"] == "queued"
    assert rows[0]["attempts"] == 1
    assert rows[0]["claimed_at"] is None  # released, so the next pass takes it at once
    harness.mailbox.fail = False
    assert await harness.email.inner.deliver_queued() == 1


async def test_a_settle_from_a_superseded_claim_does_not_land(
    harness: RealObservabilityHarness,
) -> None:
    """The lease deliberately lets a second pass reclaim a message whose first pass is still
    running. The first pass would then settle a row it no longer owns -- releasing the new claim,
    or recording ``failed`` over a message the second pass had just delivered.

    This is the deterministic half of the concurrency property: the ``gather`` test above proves
    two passes racing in the same instant deliver once, but it cannot reach lease expiry, because
    nothing in it waits five minutes. Here the stale settle is issued directly, which is exactly
    what a slow pass does when it finally returns.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")
    await harness.email.inner.send_email(
        ctx, "invitation", "invited@example.test", "en", {"link": "https://x.test", "inviter": "a"}
    )

    # The claim the slow pass is holding, then the claim that supersedes it.
    async with no_tenant_transaction(harness.engine) as conn:
        row = (
            await conn.execute(
                text(
                    "UPDATE m13_observability.outgoing_email SET claimed_at = now() "
                    "RETURNING id, claimed_at"
                )
            )
        ).one()
        stale_claim = row.claimed_at
        fresh_claim = (
            await conn.execute(
                text(
                    "UPDATE m13_observability.outgoing_email "
                    "SET claimed_at = now() + interval '1 second' "
                    "WHERE id = :id RETURNING claimed_at"
                ),
                {"id": row.id},
            )
        ).scalar_one()
    assert stale_claim != fresh_claim

    # The slow pass settles with the claim it was handed. It owns nothing now, so nothing moves.
    async with no_tenant_transaction(harness.engine) as conn:
        for statement, parameters in (
            (_SENT, {"id": row.id, "claimed_at": stale_claim}),
            (_RETRY, {"id": row.id, "claimed_at": stale_claim, "error": "stale"}),
            (_FAILED, {"id": row.id, "claimed_at": stale_claim, "error": "stale"}),
        ):
            assert (await conn.execute(statement, parameters)).rowcount == 0

    rows = await harness.queued_email_rows()
    assert rows[0]["state"] == "queued"
    assert rows[0]["attempts"] == 0
    assert rows[0]["claimed_at"] == fresh_claim  # the live claim survived the stale settle

    # And the claim it does own settles normally, so the fence refuses staleness and nothing else.
    async with no_tenant_transaction(harness.engine) as conn:
        assert (await conn.execute(_SENT, {"id": row.id, "claimed_at": fresh_claim})).rowcount == 1


async def test_a_pass_that_cannot_send_claims_nothing(
    harness: RealObservabilityHarness,
) -> None:
    """Claiming before reading the configuration held a whole batch under the lease for an
    installation that could not send it, so a pass run before delivery was configured stranded
    those messages for the lease's length rather than leaving them for the next pass."""
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")
    await harness.email.inner.send_email(
        ctx, "invitation", "invited@example.test", "en", {"link": "https://x.test", "inviter": "a"}
    )
    await harness.configure_email(False)

    assert await harness.email.inner.deliver_queued() == 0
    rows = await harness.queued_email_rows()
    assert rows[0]["state"] == "queued"
    assert rows[0]["claimed_at"] is None, "an unsendable pass left the message claimed"

    # Configured again, the very next pass takes it: nothing had to wait out a lease.
    await harness.configure_email(True)
    assert await harness.email.inner.deliver_queued() == 1
