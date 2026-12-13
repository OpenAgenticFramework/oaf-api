# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's slice 2 connections: the secret, the repository, the tenant wall, the run-side reads and
``check_usable`` (oaf-api#307).

The names the ticket lists, plus the controls each one needs to mean anything: every refusal here
is paired with the same call admitted, so a check that refused everybody could not pass.
"""

import json
import logging
import uuid
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, TargetRef, serving_operation
from oaf_kernel.contracts.m15_assistant import ASSISTANT_ALLOWED_OPERATIONS
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.m05_tools.service import OPERATION_ACTIONS
from oaf_api.m05_tools.types import CreateOAuthAppRequest
from tests.m05.allowlist import assert_github_allowlist, leaked
from tests.m05.harness import RealConnectionsHarness, github_request

if TYPE_CHECKING:
    from oaf_api.m05_tools.types import (
        CreateConnectionRequest,
        ReplaceConnectionSecretRequest,
        UpdateConnectionRequest,
    )

TOKEN = "ghp_plantedS12TokenValue0123456789abcdefQRS"
REPOSITORY = "acme/website"


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


# ---------------------------------------------------------------- the secret


async def test_connection_secret_never_returned_or_logged(
    harness: RealConnectionsHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """The token goes to M3 and nowhere else: not into any answer of create, get, list or the
    internal read, not into the route specs, not into M5's row, not into M5's audit entries, not
    into a log record -- in any form the broker could inject (raw, ``Bearer``, the base64
    ``x-access-token`` pair, ``Basic``).

    The positive half is that it **is** in the vault, under the handle the connection names --
    otherwise "it appears nowhere" would also hold for a token that was simply dropped.
    """
    caplog.set_level(logging.DEBUG)
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, github_request(REPOSITORY, TOKEN))
    got = await harness.connections.get(ctx, created.id)
    listed = await harness.connections.list_connections(ctx, None, None, PageParams())
    info = await harness.connections.get_connection(ctx, created.id)

    assert created.status == "untested" and created.settings.repository == REPOSITORY
    assert [c.id for c in listed.items] == [created.id]
    run = await harness.run_context("t1", [created.id])
    specs = await harness.connections.route_specs(run, [created.id])
    answers = [created.model_dump_json(), got.model_dump_json(), listed.model_dump_json()]
    # The public answers carry no handle either; only the in-process ConnectionInfo does.
    assert all(info.secret_id not in a for a in answers)
    answers += [repr(created), repr(got), info.model_dump_json(), repr(info)]
    answers += [s.model_dump_json() for s in specs] + [repr(s) for s in specs]
    rows = [str(row) for row in harness.rows(ctx.tenant_id)]
    audit = harness.audit_rows(ctx.tenant_id)
    assert [a for a, _ in audit] == ["connection.create"]
    logs = [r.getMessage() for r in caplog.records] + [str(r.args) for r in caplog.records]
    assert len(specs) == 2 and rows  # logs may be empty: nothing here has to log
    for surface, texts in (
        ("answers", answers),
        ("rows", rows),
        ("audit", [row for _, row in audit]),
        ("logs", logs),
    ):
        assert (surface, leaked(TOKEN, texts)) == (surface, [])

    # The control: the token is in M3, under exactly the handle the connection names.
    assert harness.secret_names(ctx.tenant_id) == [f"connection:{created.id}"]
    assert await harness.vault_value(ctx, info) == TOKEN


async def test_create_needs_the_token(harness: RealConnectionsHarness) -> None:
    """``connection.secret_required`` for a missing or blank token, and nothing is stored."""
    ctx = await harness.context("t1", "session", "builder")
    for token in (None, "", "   \n"):
        refused = harness.connections.create(ctx, github_request(REPOSITORY, token))
        assert (token, await _code(refused)) == (token, "connection.secret_required")
    assert harness.rows(ctx.tenant_id) == [] and harness.secret_names(ctx.tenant_id) == []


async def test_unknown_kind_is_refused(harness: RealConnectionsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    body = github_request(REPOSITORY, TOKEN).model_copy(update={"kind": "smtp_relay"})
    assert await _code(harness.connections.create(ctx, body)) == "connection.kind_not_found"
    assert harness.secret_names(ctx.tenant_id) == []


#: S10-1's refusals, each one way of not being exactly one ``owner/name``.
BAD_REPOSITORIES: tuple[str | None, ...] = (
    None,
    "",
    "acme",
    "acme/",
    "/website",
    "acme/web/site",
    "acme/website.git",
    "acme/website.GIT",
    "../website",
    "acme/..",
    "acme/.",
    "acme/web site",
    "acme/web%2Fsite",
    "a" * 101 + "/website",
    "acme/" + "w" * 101,
)


async def test_repository_validated_on_create(harness: RealConnectionsHarness) -> None:
    """S10-1: exactly one ``owner/name``; anything else is ``connection.repository_invalid``, and
    it is refused **before** the token is stored, so a refusal leaves no secret behind."""
    ctx = await harness.context("t1", "session", "builder")
    for repository in BAD_REPOSITORIES:
        refused = harness.connections.create(ctx, github_request(repository, TOKEN))
        assert (repository, await _code(refused)) == (repository, "connection.repository_invalid")
    assert harness.rows(ctx.tenant_id) == []
    assert harness.secret_names(ctx.tenant_id) == []
    # The control: the longest valid parts are accepted, and so is the plain case.
    longest = "a" * 100 + "/" + "b.c-d_" * 16 + "e" * 4
    for good in (longest, REPOSITORY, "A-b_c.d/e.f-g_H"):
        created = await harness.connections.create(ctx, github_request(good, TOKEN))
        assert created.settings.repository == good


# ---------------------------------------------------------------- the tenant wall


async def test_other_workspace_cannot_read_connection(harness: RealConnectionsHarness) -> None:
    """Another workspace -- its owner, its admin key, and a run of its own -- cannot read, list,
    bind, route or delete a connection of this one. Each is answered as an id that names nothing,
    and under the other workspace's own transaction the row is not there at all (RLS)."""
    mine = await harness.context("t1", "session", "owner")
    created = await harness.connections.create(mine, github_request(REPOSITORY, TOKEN))

    owner = await harness.context("t2", "session", "owner")
    key = await harness.context("t2", "api_key", "admin")
    for other in (owner, key):
        assert await _code(harness.connections.get(other, created.id)) == "connection.not_found"
        assert await _code(harness.connections.get_connection(other, created.id)) == (
            "connection.not_found"
        )
        assert await _code(harness.connections.check_usable(other, [created.id], None)) == (
            "connection.not_found"
        )
        listed = await harness.connections.list_connections(other, None, None, PageParams())
        assert listed.items == []
        assert await _code(harness.connections.delete(other, created.id)) == (
            "connection.not_found"
        )
    # A run of the other workspace whose scope even names this connection's id reaches nothing.
    # Its broker read answers as for a bound connection that has been deleted (Gaps 12) -- and
    # exactly as for a bound id that never named anything -- so it is no oracle for another
    # workspace's ids.
    never = new_id("conn")
    run = await harness.run_context("t2", [created.id, never])
    for ids in ([created.id], [never]):
        assert await _code(harness.connections.route_specs(run, ids)) == (
            "connection.needs_attention"
        )
    assert await _code(harness.connections.get_connection(run, created.id)) == (
        "connection.not_found"
    )

    # The database's half: under t2's own credential the row is invisible and undeletable.
    async with scoped_transaction(harness.engine, owner) as conn:
        seen = (await conn.execute(text("SELECT count(*) FROM m05_tools.connections"))).scalar()
        gone = (await conn.execute(text("DELETE FROM m05_tools.connections RETURNING id"))).all()
    assert (seen, gone) == (0, [])

    # The control: the row is still there, still readable by its own workspace.
    assert (await harness.connections.get(mine, created.id)).id == created.id
    async with scoped_transaction(harness.engine, mine) as conn:
        seen = (await conn.execute(text("SELECT count(*) FROM m05_tools.connections"))).scalar()
    assert seen == 1


async def test_a_delegation_reads_but_never_writes_connections(
    harness: RealConnectionsHarness,
) -> None:
    """The wall refuses a delegation every write; only the read policy lets it see a row. Driven
    in SQL under a delegation's own credential, because no M5 route writes as one."""
    mine = await harness.context("t1", "session", "owner")
    await harness.connections.create(mine, github_request(REPOSITORY, TOKEN))
    delegation = await harness.context("t1", "delegation")
    async with scoped_transaction(harness.engine, delegation) as conn:
        seen = (await conn.execute(text("SELECT count(*) FROM m05_tools.connections"))).scalar()
        gone = (await conn.execute(text("DELETE FROM m05_tools.connections RETURNING id"))).all()
    assert (seen, gone) == (1, [])
    with pytest.raises(Exception, match="row-level security"):
        async with scoped_transaction(harness.engine, delegation) as conn:
            await conn.execute(
                text(
                    "INSERT INTO m05_tools.connections (tenant_id, name, kind, created_by) "
                    "VALUES ((SELECT oaf.current_tenant()), 'planted', 'github_token', 'x')"
                )
            )


# ---------------------------------------------------------------- the run-side reads


async def test_route_specs_refuses_unbound_connection(harness: RealConnectionsHarness) -> None:
    """A run reaches only the connections its recorded scope binds: one it is not bound to is
    ``auth.forbidden`` -- whether or not it exists -- and refuses the whole request."""
    owner = await harness.context("t1", "session", "builder")
    bound = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    unbound = await harness.create_github_connection(owner, "acme/other", TOKEN)
    run = await harness.run_context("t1", [bound])

    specs = await harness.connections.route_specs(run, [bound])  # the control: admitted
    assert {s.route for s in specs} == {f"{bound}.github_api", f"{bound}.github_git"}
    for ids in ([unbound], [bound, unbound], [new_id("conn")], ["not-a-connection-id"]):
        assert (ids, await _code(harness.connections.route_specs(run, ids))) == (
            ids,
            "auth.forbidden",
        )
    assert await _code(harness.connections.get_connection(run, unbound)) == "auth.forbidden"
    assert (await harness.connections.get_connection(run, bound)).repository == REPOSITORY
    # A person's credential is not a run's: route_specs is for the broker alone.
    assert await _code(harness.connections.route_specs(owner, [bound])) == (
        "auth.credential_kind_not_accepted"
    )


async def test_route_specs_carry_no_secret_value(harness: RealConnectionsHarness) -> None:
    """Each spec names the vault handle and the field to inject, never the value, and carries
    the S10-1 allowlist for the connection's own repository as exact entries."""
    owner = await harness.context("t1", "session", "builder")
    bound = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    run = await harness.run_context("t1", [bound])
    specs = {s.template: s for s in await harness.connections.route_specs(run, [bound])}
    info = await harness.connections.get_connection(owner, bound)
    assert set(specs) == {"github_api", "github_git"}
    for spec in specs.values():
        assert leaked(TOKEN, [spec.model_dump_json(), repr(spec)]) == []
        assert (spec.secret_id, spec.secret_field, spec.delivery) == (
            info.secret_id,
            "token",
            "brokered",
        )
    # The exact S10-1 allowlist for this connection's own repository, with its refusals.
    assert_github_allowlist(list(specs.values()), bound, REPOSITORY)
    # And the handle really is the token's: the vault answers it under that name.
    assert await harness.vault_value(owner, info) == TOKEN


# ------------------------------------------------------- imap_smtp (OpenAgenticFramework#668)


async def test_imap_smtp_route_specs_answer_both_mail_templates_brokered(
    harness: RealConnectionsHarness,
) -> None:
    """P4S-42: one mail ``RouteSpec`` per template, ``brokered``, carrying the host, the ``(port,
    tls)`` pair, the mailbox list and the M3 handle, never a value. The user name stays in the
    secret, so ``username`` and ``sender`` are ``None`` (M05 amendment of 2026-12-02)."""
    from oaf_kernel.contracts.m10_runner import MailRoute

    from tests.m05.harness import imap_request

    owner = await harness.context("t1", "session", "builder")
    mail = await harness.connections.create(
        owner, imap_request("mailer@example.test", "planted-mail-pw-668")
    )
    run = await harness.run_context("t1", [mail.id])
    specs = {s.template: s for s in await harness.connections.route_specs(run, [mail.id])}
    info = await harness.connections.get_connection(owner, mail.id)
    assert set(specs) == {"mail_read", "mail_send"}
    texts = [s.model_dump_json() for s in specs.values()] + [repr(s) for s in specs.values()]
    assert leaked("planted-mail-pw-668", texts) == []
    assert leaked("mailer@example.test", texts) == []  # the user name is in the secret too
    read, send = specs["mail_read"], specs["mail_send"]
    for spec in (read, send):
        assert (spec.delivery, spec.auth, spec.secret_id, spec.secret_field) == (
            "brokered",
            "api_key",
            info.secret_id,
            "password",
        )
        assert spec.base_url is None and spec.inject_header is None
    assert read.mail is not None and send.mail is not None
    assert (read.mail.protocol, read.mail.host, read.mail.port, read.mail.tls) == (
        "imap",
        "imap.example.test",
        993,
        "implicit",
    )
    assert read.mail.mailboxes == ("INBOX", "Sent")
    assert (send.mail.protocol, send.mail.host, send.mail.port, send.mail.tls) == (
        "smtp",
        "smtp.example.test",
        465,
        "implicit",
    )
    assert (read.mail.username, send.mail.username, send.mail.sender) == (None, None, None)
    assert [(a.method, a.path) for a in read.allowed] == [
        ("GET", "/mailboxes/{id}/messages"),
        ("GET", "/mailboxes/{id}/messages/{number}"),
        ("POST", "/mailboxes/{id}/messages/{number}/seen"),
    ]
    assert [(a.method, a.path) for a in send.allowed] == [("POST", "/messages")]
    assert isinstance(read.broker_route(), MailRoute)


async def test_imap_smtp_is_never_answered_as_an_injected_route(
    harness: RealConnectionsHarness,
) -> None:
    """The shortcut #713 warned about: no ``imap_smtp`` spec is ever ``injected``, so M9 never
    lists it in ``BoxSpec.injected`` and M10 never writes its secret into a box -- even for a
    connection that still carries an ``enters_box`` mark from before."""
    owner = await harness.context("t1", "session", "builder")
    mail = await harness.create_injectable_connection(owner)
    harness.su.execute(
        "UPDATE m05_tools.connections SET enters_box = true WHERE id = %s",
        (to_uuid(mail, "conn"),),
    )
    run = await harness.run_context("t1", [mail])
    specs = await harness.connections.route_specs(run, [mail])
    assert sorted((s.template, s.delivery) for s in specs) == [
        ("mail_read", "brokered"),
        ("mail_send", "brokered"),
    ]


async def test_a_mail_connection_never_reaches_a_box_end_to_end(
    harness: RealConnectionsHarness,
) -> None:
    """#713 end to end, for a connection still carrying an old ``enters_box`` mark: M9 builds
    ``BoxSpec.injected`` from the specs ``route_specs`` answers with any delivery but ``brokered``
    and ``minted`` (oaf-orchestrator ``spec_builder.connection_routes``), and M10 asks M03's way 3
    for each entry. Here there is no such spec, and M03 refuses even if asked."""
    from oaf_api.m01_identity.credentials import PostgresCredentials

    class _NoProviders:
        async def get_provider_secret_handle(self, *args: object) -> None:
            raise AssertionError("no provider here")

    owner = await harness.context("t1", "session", "builder")
    mail = await harness.create_injectable_connection(owner)
    harness.su.execute(
        "UPDATE m05_tools.connections SET enters_box = true WHERE id = %s",
        (to_uuid(mail, "conn"),),
    )
    run = await harness.run_context("t1", [mail])
    specs = await harness.connections.route_specs(run, [mail])
    # M9's rule, as spec_builder applies it: what is neither brokered nor minted is injected.
    injected = [s.route for s in specs if s.delivery not in ("brokered", "minted")]
    assert injected == []
    assert [s.route for s in specs if s.delivery == "brokered"] == [
        f"{mail}.mail_read",
        f"{mail}.mail_send",
    ]
    # And what M10 would ask, if anything ever listed it: M3 reads the mark through M5 and
    # refuses, so no value leaves the vault for a box.
    assert (await harness.connections.get_connection(run, mail)).enters_box is False
    harness.vault.use_run_credentials(
        identity=PostgresCredentials(harness.engine),
        providers=_NoProviders(),  # type: ignore[arg-type]
        connections=harness.connections,
    )
    reads = len(harness.vault_audit)
    refused = harness.vault.injection_for_run(run, mail, on_remote_runner=False)
    assert await _code(refused) == "vault.not_injectable"
    assert len(harness.vault_audit) == reads  # nothing was read


async def test_imap_smtp_cannot_enter_the_box_and_is_bindable_on_a_remote_runner(
    harness: RealConnectionsHarness,
) -> None:
    """Negative control for the superseded P3S-4: ``enters_box`` is
    ``connection.kind_cannot_enter_box``, and ``check_bindable_on_runner`` admits the kind for a
    remote target, even with a mark left from before."""
    builder = await harness.context("t1", "session", "builder")
    admin = await harness.context("t1", "session", "admin")
    mail = await harness.create_injectable_connection(builder)
    assert await _code(harness.connections.update(admin, mail, _update(enters_box=True))) == (
        "connection.kind_cannot_enter_box"
    )
    harness.su.execute(
        "UPDATE m05_tools.connections SET enters_box = true WHERE id = %s",
        (to_uuid(mail, "conn"),),
    )
    with serving_operation("publishWorkflow"):
        await harness.connections.check_bindable_on_runner(builder, [mail], True)


async def test_a_mail_connection_may_only_send(harness: RealConnectionsHarness) -> None:
    """oaf-api#99: with no IMAP server a connection has the sending route alone, from the address
    it names, and its password may go to the SMTP server alone."""
    from tests.m05.harness import send_only_request

    owner = await harness.context("t1", "session", "builder")
    relay = await harness.connections.create(
        owner, send_only_request("apikey", "planted-relay-key-99", sender=" news@example.test ")
    )
    assert relay.settings.imap_host is None
    assert relay.settings.sender == "news@example.test"
    assert relay.secret_hosts == ["smtp.example.test"]
    run = await harness.run_context("t1", [relay.id])
    [send] = await harness.connections.route_specs(run, [relay.id])
    assert send.template == "mail_send" and send.mail is not None
    assert (send.mail.host, send.mail.sender) == ("smtp.example.test", "news@example.test")


async def test_a_connection_that_only_sends_has_an_address_to_send_from(
    harness: RealConnectionsHarness,
) -> None:
    """A user name that is an address will do; one that is not needs a sender, when the connection
    is made and when its key is replaced. A refusal stores nothing."""
    from tests.m05.harness import imap_request, send_only_request

    owner = await harness.context("t1", "session", "builder")
    for refused in (
        send_only_request("apikey", "pw"),
        send_only_request("apikey", "pw", sender="not an address"),
        send_only_request("me@example.test", "pw", sender="a@example.test, b@example.test"),
        send_only_request("me@example.test", "pw", sender="a@example.test\r\nBcc: b@example.test"),
    ):
        assert await _code(harness.connections.create(owner, refused)) == "request.validation"
    assert harness.rows(owner.tenant_id) == [] and harness.secret_names(owner.tenant_id) == []

    plain = await harness.connections.create(owner, send_only_request("me@example.test", "pw"))
    named = await harness.connections.create(
        owner, send_only_request("apikey", "pw", sender="news@example.test")
    )
    new_key = _secret(username="apikey", password="pw2")
    assert await _code(harness.connections.replace_secret(owner, plain.id, new_key)) == (
        "request.validation"
    )
    assert await _vault_field(harness, owner, plain.id, "username") == "me@example.test"
    await harness.connections.replace_secret(owner, named.id, new_key)
    assert await _vault_field(harness, owner, named.id, "password") == "pw2"
    # A mailbox that also reads keeps taking any user name, as before.
    await harness.connections.create(owner, imap_request("mailer", "pw"))


# ---------------------------------------------------------------- the audit is the change's


class _FailingAudit:
    async def record_audit(self, ctx: object, entry: object) -> None:
        raise ApiError("platform.internal", status=500)


async def test_a_failed_audit_write_undoes_the_change(harness: RealConnectionsHarness) -> None:
    """The audit entry is written in the change's own transaction: when it cannot be written, a
    create leaves no row, no secret and no creator record, and a delete leaves the row."""
    from oaf_api.m05_tools.service import PostgresConnections

    ctx = await harness.context("t1", "session", "builder")
    kept = await harness.connections.create(ctx, github_request("acme/kept", TOKEN))
    broken = PostgresConnections(
        harness.engine, harness.vault, _FailingAudit(), harness.m01.authorizer
    )

    assert await _code(broken.create(ctx, github_request(REPOSITORY, TOKEN))) == (
        "platform.internal"
    )
    assert len(harness.rows(ctx.tenant_id)) == 1
    assert harness.secret_names(ctx.tenant_id) == [f"connection:{kept.id}"]
    resources = harness.su.execute(
        "SELECT count(*) FROM m01_identity.resources WHERE kind = 'connection'"
    ).fetchone()
    assert resources is not None and resources[0] == 1

    assert await _code(broken.delete(ctx, kept.id)) == "platform.internal"
    assert len(harness.rows(ctx.tenant_id)) == 1
    assert (await harness.connections.get(ctx, kept.id)).id == kept.id
    # The secret stays with the row: the connection still names a token that is there.
    assert harness.secret_names(ctx.tenant_id) == [f"connection:{kept.id}"]
    info = await harness.connections.get_connection(ctx, kept.id)
    assert await harness.vault_value(ctx, info) == TOKEN
    assert [a for a, _ in harness.audit_rows(ctx.tenant_id)] == ["connection.create"]


# ---------------------------------------------------------------- check_usable


async def test_check_usable_refuses_without_connection_use(
    harness: RealConnectionsHarness,
) -> None:
    """Publishing binds connections (6.1): another builder of the same workspace may not bind one
    it was not given ``connection.use`` on, and gains it by a share of exactly that action.

    A share of ``connection.read`` alone does not admit it: seeing a connection and using it are
    separate permissions.
    """
    creator = await harness.context("t1", "session", "builder")
    connection = await harness.create_github_connection(creator, REPOSITORY, TOKEN)
    await harness.connections.check_usable(creator, [connection], None)  # the control

    other_email = f"{new_id('usr')}@example.com"
    await harness.m01.member(other_email, "t1", "builder")
    other = await harness.m01.member_context(other_email, "t1")
    assert await _code(harness.connections.check_usable(other, [connection], None)) == (
        "connection.use_forbidden"
    )
    ref = TargetRef(kind="connection", id=connection)
    await harness.m01.share(ref, other.actor.id, ["connection.read"])
    assert (await harness.connections.get(other, connection)).id == connection
    assert await _code(harness.connections.check_usable(other, [connection], None)) == (
        "connection.use_forbidden"
    )
    await harness.m01.share(ref, other.actor.id, ["connection.use"])
    await harness.connections.check_usable(other, [connection], None)

    # A viewer is below the action's role, shared or not; an admin needs no share.
    viewer = await harness.context("t1", "session", "viewer")
    assert await _code(harness.connections.check_usable(viewer, [connection], None)) == (
        "connection.use_forbidden"
    )
    admin = await harness.context("t1", "session", "admin")
    await harness.connections.check_usable(admin, [connection], None)
    # One unusable connection refuses the whole list; one unknown id is not found.
    mine = await harness.create_github_connection(other, "acme/mine", TOKEN)
    await harness.connections.check_usable(other, [mine, connection], None)
    third = await harness.create_github_connection(creator, "acme/third", TOKEN)
    assert await _code(harness.connections.check_usable(other, [mine, third], None)) == (
        "connection.use_forbidden"
    )
    assert await _code(harness.connections.check_usable(creator, [new_id("conn")], None)) == (
        "connection.not_found"
    )


# ---------------------------------------------------------------- delete, listing, audit


async def test_delete_removes_the_secret_and_the_row(harness: RealConnectionsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, github_request(REPOSITORY, TOKEN))
    assert harness.secret_names(ctx.tenant_id) == [f"connection:{created.id}"]
    await harness.connections.delete(ctx, created.id)
    assert harness.rows(ctx.tenant_id) == [] and harness.secret_names(ctx.tenant_id) == []
    assert [a for a, _ in harness.audit_rows(ctx.tenant_id)] == [
        "connection.create",
        "connection.delete",
    ]
    assert await _code(harness.connections.get(ctx, created.id)) == "connection.not_found"
    assert await _code(harness.connections.delete(ctx, created.id)) == "connection.not_found"


async def test_another_builder_cannot_delete_or_read_a_connection_not_shared_with_them(
    harness: RealConnectionsHarness,
) -> None:
    creator = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(creator, github_request(REPOSITORY, TOKEN))
    other = await harness.context("t1", "api_key", "builder")
    assert await _code(harness.connections.get(other, created.id)) == "auth.forbidden"
    assert await _code(harness.connections.delete(other, created.id)) == "auth.forbidden"
    listed = await harness.connections.list_connections(other, None, None, PageParams())
    assert listed.items == []
    assert len(harness.rows(creator.tenant_id)) == 1
    viewer = await harness.context("t1", "session", "viewer")
    assert await _code(harness.connections.create(viewer, github_request(REPOSITORY, TOKEN))) == (
        "auth.forbidden"
    )


async def test_list_pages_and_filters(harness: RealConnectionsHarness) -> None:
    ctx = await harness.context("t1", "session", "admin")
    made = [
        (await harness.connections.create(ctx, github_request(f"acme/r{n}", TOKEN))).id
        for n in range(3)
    ]
    first = await harness.connections.list_connections(ctx, None, None, PageParams(limit=2))
    assert len(first.items) == 2 and first.next_cursor is not None
    rest = await harness.connections.list_connections(
        ctx, None, None, PageParams(limit=2, cursor=first.next_cursor)
    )
    assert [c.id for c in (*first.items, *rest.items)] == made and rest.next_cursor is None
    assert (
        await harness.connections.list_connections(ctx, "gmail", None, PageParams())
    ).items == []
    untested = await harness.connections.list_connections(ctx, None, "untested", PageParams())
    assert len(untested.items) == 3
    assert (await harness.connections.list_connections(ctx, None, "ok", PageParams())).items == []


async def test_operations_admit_only_their_credential_kinds(
    harness: RealConnectionsHarness,
) -> None:
    run = await harness.run_context("t1", [])
    for call in (
        harness.connections.create(run, github_request(REPOSITORY, TOKEN)),
        harness.connections.get(run, new_id("conn")),
        harness.connections.delete(run, new_id("conn")),
        harness.connections.check_usable(run, [new_id("conn")], None),
    ):
        assert await _code(call) == "auth.credential_kind_not_accepted"
    # The two list reads admit the assistant's run only (the test below): M1 refuses a plain one.
    for call in (
        harness.connections.list_connections(run, None, None, PageParams()),
        harness.connections.list_connection_kinds(run, PageParams()),
    ):
        assert await _code(call) == "auth.forbidden"
    # A delegation reads (section 3) and never writes: refused before any statement is sent.
    delegation = await harness.context("t1", "delegation")
    for call in (
        harness.connections.create(delegation, github_request(REPOSITORY, TOKEN)),
        harness.connections.delete(delegation, new_id("conn")),
        harness.connections.route_specs(delegation, [new_id("conn")]),
    ):
        assert await _code(call) == "auth.credential_kind_not_accepted"
    kinds = await harness.connections.list_connection_kinds(
        await harness.context("t1", "session", "viewer"), PageParams()
    )
    by_kind = {k.kind: k for k in kinds.items}
    assert set(by_kind) == {
        "github_oauth",
        "github_token",
        "gmail",
        "google_calendar",
        "http_api_key",
        "http_basic",
        "http_bearer",
        "imap_smtp",
        "serpapi",
        "yt2txt",
    }
    assert by_kind["github_token"].secret_fields == ["token"]
    assert by_kind["github_token"].can_enter_box is False
    # Brokered over the mail routes since OpenAgenticFramework#668: no kind enters the box.
    assert (by_kind["imap_smtp"].delivery, by_kind["imap_smtp"].can_enter_box) == (
        "brokered",
        False,
    )
    assert by_kind["http_api_key"].hosts_from == ["base_url"]
    assert by_kind["http_api_key"].optional_settings == ["header_name"]
    assert by_kind["imap_smtp"].optional_settings == ["imap_host", "sender"]
    assert by_kind["http_bearer"].optional_settings == []


# ================================================================ phase 3 (oaf-api#42)
#
# Each refusal below is paired with the same call admitted, and each security check was planted
# out once and the test seen to fail (the pull request lists them).

KEY = "wk_plantedPhase3ApiKey0123456789abcdefLMN"
BASE = "https://api.example.test/v2"


def _update(**fields: object) -> "UpdateConnectionRequest":
    from oaf_api.m05_tools.types import UpdateConnectionRequest

    return UpdateConnectionRequest.model_validate(fields)


def _secret(**fields: str) -> "ReplaceConnectionSecretRequest":
    from oaf_api.m05_tools.types import ReplaceConnectionSecretRequest

    return ReplaceConnectionSecretRequest.model_validate({"secret": fields})


async def _vault_field(
    harness: RealConnectionsHarness, ctx: object, connection_id: str, field: str
) -> str:
    info = await harness.connections.get_connection(ctx, connection_id)  # type: ignore[arg-type]
    value = await harness.vault.for_module("M5").use_secret(ctx, info.secret_id, "connection_test")  # type: ignore[arg-type]
    return value.fields[field].get_secret_value()


async def test_secret_trimmed_on_create_and_replace(harness: RealConnectionsHarness) -> None:
    """The phase 1 rule: a secret is stored trimmed of surrounding whitespace, on create and on
    replace; a blank one is ``connection.secret_required`` and leaves the stored value alone. A
    replace goes back to ``untested`` and answers no secret."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, github_request(REPOSITORY, f"  {TOKEN}\n"))
    assert await _vault_field(harness, ctx, created.id, "token") == TOKEN
    replaced = await harness.connections.replace_secret(ctx, created.id, _secret(token=f"\t{KEY} "))
    assert await _vault_field(harness, ctx, created.id, "token") == KEY
    assert replaced.status == "untested" and leaked(KEY, [replaced.model_dump_json()]) == []
    for blank in ("", "  \n"):
        refused = harness.connections.replace_secret(ctx, created.id, _secret(token=blank))
        assert await _code(refused) == "connection.secret_required"
    # A field of another kind is refused, and the value stays.
    refused = harness.connections.replace_secret(ctx, created.id, _secret(token=KEY, api_key=KEY))
    assert await _code(refused) == "request.validation"
    assert await _vault_field(harness, ctx, created.id, "token") == KEY
    # One secret for the connection: the replaced value was removed once the new one was in force.
    [name] = harness.secret_names(ctx.tenant_id)
    assert name.startswith(f"connection:{created.id}")


async def test_create_checks_each_kinds_settings_and_secret(
    harness: RealConnectionsHarness,
) -> None:
    """Each kind takes its own settings and secret fields; a refusal stores nothing. A new
    connection's ``secret_hosts`` start as the hosts its kind or its settings name (R29). An
    OAuth kind is created with no secret, and a pasted one is refused (its tokens come from the
    consent, oaf-api#43)."""
    from oaf_api.m05_tools.types import (
        ConnectionSecret,
        CreateConnectionRequest,
        NewConnectionSettings,
    )
    from tests.m05.harness import http_key_request, imap_request

    ctx = await harness.context("t1", "session", "builder")
    for bad in (
        http_key_request("http://api.example.test", KEY),
        http_key_request("https://user@api.example.test", KEY),
        http_key_request("https://api.example.test/?q=1", KEY),
        http_key_request(BASE, KEY, header_name="Host"),
        http_key_request(BASE, KEY, header_name="X-Forwarded-For"),
        http_key_request(BASE, KEY).model_copy(
            update={"settings": NewConnectionSettings(base_url=BASE, repository=REPOSITORY)}
        ),
        http_key_request(BASE, None).model_copy(
            update={"secret": ConnectionSecret(token=SecretStr(KEY))}
        ),
        imap_request("u", "p").model_copy(
            update={"settings": NewConnectionSettings(imap_host="imap.example.test")}
        ),
        CreateConnectionRequest(
            name="Mail", kind="gmail", secret=ConnectionSecret(token=SecretStr(KEY))
        ),
    ):
        assert (bad.kind, await _code(harness.connections.create(ctx, bad))) == (
            bad.kind,
            "request.validation",
        )
    blank = http_key_request(BASE, "   ")
    assert await _code(harness.connections.create(ctx, blank)) == "connection.secret_required"
    assert harness.rows(ctx.tenant_id) == [] and harness.secret_names(ctx.tenant_id) == []

    key = await harness.connections.create(ctx, http_key_request(BASE, KEY))
    assert (key.settings.base_url, key.settings.header_name) == (BASE, "X-API-Key")
    assert key.secret_hosts == ["api.example.test"] and key.limits == []
    mail = await harness.connections.create(ctx, imap_request("mailer", "pw"))
    assert mail.secret_hosts == ["imap.example.test", "smtp.example.test"]
    assert mail.enters_box is False  # only an admin marks it
    gmail = await harness.connections.create(
        ctx, CreateConnectionRequest(name="Mail", kind="gmail")
    )
    assert gmail.secret_hosts == ["gmail.googleapis.com"]
    assert harness.secret_names(ctx.tenant_id) == sorted(
        [f"connection:{key.id}", f"connection:{mail.id}"]
    )


async def test_connection_list_hides_unshared_from_builders(
    harness: RealConnectionsHarness,
) -> None:
    """Below admin a builder lists only what it created or was given ``connection.read`` on."""
    creator = await harness.context("t1", "session", "builder")
    first = await harness.create_github_connection(creator, REPOSITORY, TOKEN)
    second = await harness.create_github_connection(creator, "acme/second", TOKEN)
    other = await harness.context("t1", "session", "builder")

    async def ids(ctx: object) -> list[str]:
        page = await harness.connections.list_connections(ctx, None, None, PageParams())  # type: ignore[arg-type]
        return [c.id for c in page.items]

    assert await ids(other) == []
    await harness.m01.share(
        TargetRef(kind="connection", id=second), other.actor.id, ["connection.read"]
    )
    assert await ids(other) == [second]
    assert await ids(creator) == [first, second]
    assert await ids(await harness.context("t1", "session", "admin")) == [first, second]
    assert await ids(await harness.context("t1", "session", "viewer")) == []


async def _assistant_run(
    harness: RealConnectionsHarness, user: TenantContext, operations: frozenset[str]
) -> TenantContext:
    """The meta assistant's run on behalf of ``user`` (R12), as M9 records it at its start."""
    run_id = new_id("run")
    scope = RunScope(
        version_ref="assistant:assistant:1",
        started_by=user.actor.id,
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        child_refs=frozenset(),
        on_behalf_of_user_id=user.actor.id,
        allowed_operations=operations,
    )
    await harness.m01.record_run_scope(user, run_id, scope)
    return (await harness.m01.claim_run("t1", run_id)).ctx


async def test_the_assistants_run_lists_what_its_user_may_read_and_nothing_more(
    harness: RealConnectionsHarness,
) -> None:
    """OpenAgenticFramework#667: ``connections.list`` wraps ``listConnections`` and
    ``listConnectionKinds``. The run reads its user's own view, metadata only, each read under its
    own operation and only while the run's list holds it; it opens, uses, creates and changes
    nothing."""
    harness.m01.registry.declare_operations(OPERATION_ACTIONS)
    ana = await harness.context("t1", "session", "builder")
    bob = await harness.context("t1", "session", "builder")
    mine = await harness.create_github_connection(ana, REPOSITORY, TOKEN)
    await harness.create_github_connection(bob, "acme/second", TOKEN)
    run = await _assistant_run(harness, ana, ASSISTANT_ALLOWED_OPERATIONS)

    with serving_operation("listConnections"):
        page = await harness.connections.list_connections(run, None, None, PageParams())
    assert [c.id for c in page.items] == [mine]
    assert TOKEN not in page.model_dump_json()
    with serving_operation("listConnectionKinds"):
        kinds = await harness.connections.list_connection_kinds(run, PageParams())
    assert "gmail" in {k.kind for k in kinds.items}

    # Served under another operation, or held by none: refused.
    with serving_operation("createAgent"):
        assert (
            await _code(harness.connections.list_connections(run, None, None, PageParams()))
            == "auth.forbidden"
        )
    narrow = await _assistant_run(harness, ana, frozenset({"listAgents"}))
    with serving_operation("listConnections"):
        assert (
            await _code(harness.connections.list_connections(narrow, None, None, PageParams()))
            == "auth.forbidden"
        )
    # Nothing else of M05's connections admits it, whatever is being served.
    with serving_operation("listConnections"):
        for call in (
            harness.connections.get(run, mine),
            harness.connections.create(run, github_request(REPOSITORY, TOKEN)),
            harness.connections.delete(run, mine),
            harness.connections.test(run, mine),
            harness.connections.update(run, mine, _update(name="x")),
            harness.connections.check_usable(run, [mine], None),
        ):
            assert await _code(call) == "auth.credential_kind_not_accepted"
        assert await _code(harness.connections.get_connection(run, mine)) == "auth.forbidden"


async def test_connection_kinds_say_what_this_install_still_needs(
    harness: RealConnectionsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``setup_needed`` (OpenAgenticFramework#667): no OAuth app, an address the provider refuses,
    and the email kind's missing route; each goes when it is met, and a key kind needs nothing."""
    viewer = await harness.context("t1", "session", "viewer")
    admin = await harness.context("t1", "session", "admin")

    async def needed() -> dict[str, list[str]]:
        page = await harness.connections.list_connection_kinds(viewer, PageParams())
        return {k.kind: list(k.setup_needed) for k in page.items}

    private = PublicOrigins(
        api_public_origin="http://192.168.1.10:18000", ui_origins=[], warnings=[]
    )
    public = private.model_copy(update={"api_public_origin": "https://api.acme.com"})
    origins = {"now": private}

    async def read() -> PublicOrigins:
        return origins["now"]

    monkeypatch.setattr(harness.oauth._origins, "get_public_origins", read)
    first = await needed()
    assert first["gmail"] == ["oauth_app", "public_https_address"]
    assert first["github_oauth"] == ["oauth_app"]
    assert first["imap_smtp"] == []  # the mail route exists (OpenAgenticFramework#668)
    assert first["github_token"] == [] and first["http_api_key"] == []

    await harness.oauth.create_app(
        admin,
        CreateOAuthAppRequest(
            provider="google", client_id="client", client_secret=SecretStr("planted-secret")
        ),
    )
    assert (await needed())["gmail"] == ["public_https_address"]
    origins["now"] = public
    assert (await needed())["gmail"] == []
    # Another workspace's app is not this one's.
    other = await harness.context("t2", "session", "viewer")
    page = await harness.connections.list_connection_kinds(other, PageParams())
    assert {k.kind: list(k.setup_needed) for k in page.items}["gmail"] == ["oauth_app"]


async def test_hosts_and_limits_are_the_creators_or_an_admins(
    harness: RealConnectionsHarness,
) -> None:
    """R29: only the creator or a tenant admin changes ``secret_hosts`` or an HTTP kind's
    ``limits``. A builder holding a share of **every** action, ``connection.hosts`` included, may
    rename the connection and still not say where its key goes."""
    creator = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(creator, http_key_request_(BASE))
    other = await harness.context("t1", "session", "builder")
    every = ["connection.read", "connection.use", "connection.manage", "connection.hosts"]
    await harness.m01.share(TargetRef(kind="connection", id=created.id), other.actor.id, every)

    renamed = await harness.connections.update(other, created.id, _update(name="Renamed"))
    assert renamed.name == "Renamed"
    limits = [{"method": "GET", "path": "/forecast", "query_keys": ["city"]}]
    for change in (_update(secret_hosts=["attacker.example"]), _update(limits=limits)):
        assert await _code(harness.connections.update(other, created.id, change)) == (
            "connection.hosts_admin_only"
        )
    stored = await harness.connections.get(creator, created.id)
    assert stored.secret_hosts == ["api.example.test"] and stored.limits == []
    # The creator may, and so may an admin.
    await harness.connections.update(creator, created.id, _update(limits=limits))
    admin = await harness.context("t1", "session", "admin")
    hosts = ["api.example.test", "backup.example.test"]
    updated = await harness.connections.update(admin, created.id, _update(secret_hosts=hosts))
    assert updated.secret_hosts == hosts
    assert [(x.method, x.path, x.query_keys) for x in updated.limits] == [
        ("GET", "/forecast", ["city"])
    ]
    # Limits are an HTTP kind's own: another kind takes none.
    github = await harness.create_github_connection(creator, REPOSITORY, TOKEN)
    assert await _code(harness.connections.update(creator, github, _update(limits=limits))) == (
        "request.validation"
    )


def http_key_request_(base: str, header: str | None = None) -> "CreateConnectionRequest":
    from tests.m05.harness import http_key_request

    return http_key_request(base, KEY, header_name=header)


async def test_enters_box_is_a_tenant_admins_both_ways(harness: RealConnectionsHarness) -> None:
    """6.3 way 3: only a tenant admin marks a connection as entering the box -- and unmarks it --
    and only for a kind that can. Since OpenAgenticFramework#668 no shipped kind can: ``imap_smtp``
    is brokered, so marking it is ``connection.kind_cannot_enter_box``, and an admin may still
    clear a mark left from before."""
    builder = await harness.context("t1", "session", "builder")
    admin = await harness.context("t1", "session", "admin")
    mail = await harness.create_injectable_connection(builder)
    for value in (True, False):
        assert await _code(
            harness.connections.update(builder, mail, _update(enters_box=value))
        ) == ("connection.enters_box_admin_only")
    assert await _code(harness.connections.update(admin, mail, _update(enters_box=True))) == (
        "connection.kind_cannot_enter_box"
    )
    cleared = await harness.connections.update(admin, mail, _update(enters_box=False))
    assert cleared.enters_box is False
    key = await harness.connections.create(builder, http_key_request_(BASE))
    assert await _code(harness.connections.update(admin, key.id, _update(enters_box=True))) == (
        "connection.kind_cannot_enter_box"
    )


async def test_route_specs_name_only_routes_whose_host_is_in_secret_hosts(
    harness: RealConnectionsHarness,
) -> None:
    """R29 at run time: a route's base URL is always one of the connection's ``secret_hosts``.
    An HTTP kind's route carries exactly the connection's ``limits`` and its own header, and has
    no route until it has a limit; an ``imap_smtp`` connection has its two mail routes, each to
    one of its own hosts (OpenAgenticFramework#668)."""
    owner = await harness.context("t1", "session", "builder")
    github = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    key = await harness.connections.create(owner, http_key_request_(BASE, "X-Weather-Key"))
    mail = await harness.create_injectable_connection(owner)
    run = await harness.run_context("t1", [github, key.id, mail])
    harness.assign_for_run(run, key.id)  # created restricted (release 2)

    async def routes() -> dict[str, object]:
        specs = await harness.connections.route_specs(run, [github, key.id, mail])
        assert leaked(KEY, [s.model_dump_json() for s in specs]) == []
        assert leaked(TOKEN, [s.model_dump_json() for s in specs]) == []
        return {s.route: s for s in specs}

    mail_routes = {f"{mail}.mail_read", f"{mail}.mail_send"}
    assert set(await routes()) == {f"{github}.github_api", f"{github}.github_git", *mail_routes}
    limits = [{"method": "GET", "path": "/forecast", "query_keys": ["city"]}]
    await harness.connections.update(owner, key.id, _update(limits=limits))
    found = await routes()
    http = found[f"{key.id}.http"]
    assert (http.base_url, http.inject_header, http.inject_scheme, http.secret_field) == (  # type: ignore[attr-defined]
        BASE,
        "X-Weather-Key",
        None,
        "api_key",
    )
    assert [(a.method, a.path, sorted(a.query_keys)) for a in http.allowed] == [  # type: ignore[attr-defined]
        ("GET", "/forecast", ["city"])
    ]
    # Take a host out of secret_hosts and its route goes with it.
    await harness.connections.update(owner, github, _update(secret_hosts=["api.github.com"]))
    await harness.connections.update(owner, key.id, _update(secret_hosts=["other.example.test"]))
    await harness.connections.update(owner, mail, _update(secret_hosts=["imap.example.test"]))
    assert set(await routes()) == {f"{github}.github_api", f"{mail}.mail_read"}


async def test_a_deleted_bound_connection_reads_needs_attention(
    harness: RealConnectionsHarness,
) -> None:
    """Gaps 12: deleting a connection that published versions bind is allowed; their runs then
    meet ``connection.needs_attention``, not a route and not a bare not-found."""
    owner = await harness.context("t1", "session", "builder")
    kept = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    gone = await harness.create_github_connection(owner, "acme/gone", TOKEN)
    run = await harness.run_context("t1", [kept, gone])
    assert len(await harness.connections.route_specs(run, [kept, gone])) == 4
    await harness.connections.delete(owner, gone)
    assert await _code(harness.connections.route_specs(run, [kept, gone])) == (
        "connection.needs_attention"
    )
    assert len(await harness.connections.route_specs(run, [kept])) == 2


async def test_report_needs_attention_once_and_only_by_its_users(
    harness: RealConnectionsHarness,
) -> None:
    """A run reports only a bound connection, a person only one it may use, a job any of its
    tenant's; the first report marks it and emits once, a repeat is no second alert, and an
    unknown reason is refused."""
    owner = await harness.context("t1", "session", "builder")
    bound = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    other = await harness.create_github_connection(owner, "acme/other", TOKEN)
    run = await harness.run_context("t1", [bound])
    assert await _code(harness.connections.report_needs_attention(run, other, "revoked")) == (
        "auth.forbidden"
    )
    assert await _code(harness.connections.report_needs_attention(run, bound, "bored")) == (
        "request.validation"
    )
    stranger = await harness.context("t1", "session", "builder")
    assert await _code(harness.connections.report_needs_attention(stranger, other, "revoked")) == (
        "auth.forbidden"
    )
    assert await harness.events("t1", "tools.connection.needs_attention") == []

    await harness.connections.report_needs_attention(run, bound, "revoked")
    await harness.connections.report_needs_attention(run, bound, "refresh_failed")
    job = await harness.job_context("t1")
    await harness.connections.report_needs_attention(job, other, "refresh_failed")
    assert await harness.events("t1", "tools.connection.needs_attention") == [
        {"connection_id": bound, "reason_code": "revoked"},
        {"connection_id": other, "reason_code": "refresh_failed"},
    ]
    actions = [a for a, _ in harness.audit_rows(owner.tenant_id)]
    assert actions.count("connection.needs_attention") == 2


async def test_mint_spec_only_for_a_bound_mintable_connection_with_a_secret(
    harness: RealConnectionsHarness,
) -> None:
    """``github_token`` cannot mint; an OAuth connection before its consent has nothing to mint
    from; a connection outside the run's scope is ``auth.forbidden`` before it is read."""
    from oaf_api.m05_tools.types import CreateConnectionRequest

    owner = await harness.context("t1", "session", "builder")
    github = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    gmail = (
        await harness.connections.create(owner, CreateConnectionRequest(name="Mail", kind="gmail"))
    ).id
    run = await harness.run_context("t1", [github, gmail])
    for connection_id in (github, gmail):
        assert await _code(harness.connections.mint_spec(run, connection_id)) == (
            "connection.cannot_mint"
        )
    other = await harness.run_context("t1", [])
    assert await _code(harness.connections.mint_spec(other, github)) == "auth.forbidden"
    assert await _code(harness.connections.mint_spec(owner, github)) == (
        "auth.credential_kind_not_accepted"
    )


async def test_connection_test_refused_address_reads_as_test_failed_with_same_reason(
    harness: RealConnectionsHarness,
) -> None:
    """R18: a refused address and an unreachable one are the same ``connection.test_failed``, with
    the same recorded reason, and **neither ever receives the key**: the test asks the proxy with
    no credential first. The controls: a reachable service passes and is the only place the key
    went, and a service that rejects the key fails as ``rejected``."""
    ctx = await harness.context("t1", "session", "builder")
    refused = await harness.connections.create(ctx, http_key_request_("https://10.0.0.5/api"))
    down = await harness.connections.create(ctx, http_key_request_("https://down.example.test"))
    harness.egress.down.add("down.example.test")

    answers = []
    for connection in (refused, down):
        try:
            await harness.connections.test(ctx, connection.id)
        except ApiError as exc:
            answers.append((exc.code, exc.status, exc.details))
    assert len(answers) == 2 and answers[0] == answers[1]
    assert answers[0] == ("connection.test_failed", 422, {"reason": "unreachable"})
    tested = await harness.events("t1", "tools.connection.tested")
    assert [(e["ok"], e["reason_code"]) for e in tested] == [(False, "unreachable")] * 2
    assert harness.egress.carried(KEY) == []
    assert [(await harness.connections.get(ctx, c.id)).status for c in (refused, down)] == [
        "needs_attention"
    ] * 2

    good = await harness.connections.create(ctx, http_key_request_(BASE))
    passed = await harness.connections.test(ctx, good.id)
    assert (passed.ok, passed.reason_code) == (True, None)
    assert harness.egress.carried(KEY) == [f"{BASE}/"]
    assert (await harness.connections.get(ctx, good.id)).status == "ok"
    harness.egress.rejecting.add("api.example.test")
    assert await _code(harness.connections.test(ctx, good.id)) == "connection.test_failed"
    assert (await harness.events("t1", "tools.connection.tested"))[-1]["reason_code"] == "rejected"
    for e in await harness.events("t1", "tools.connection.needs_attention"):
        assert e["reason_code"] == "test_failed"


async def test_connection_test_refuses_a_host_outside_secret_hosts_before_any_fetch(
    harness: RealConnectionsHarness,
) -> None:
    """R29: the test request's host must be one of the connection's ``secret_hosts``; otherwise
    ``connection.host_not_allowed`` before the proxy is asked and before the secret is read."""
    ctx = await harness.context("t1", "session", "builder")
    github = await harness.create_github_connection(ctx, REPOSITORY, TOKEN)
    await harness.connections.update(ctx, github, _update(secret_hosts=["github.com"]))
    reads, fetches = len(harness.vault_audit), len(harness.egress.requests)
    assert await _code(harness.connections.test(ctx, github)) == "connection.host_not_allowed"
    assert (len(harness.vault_audit), len(harness.egress.requests)) == (reads, fetches)
    await harness.connections.update(ctx, github, _update(secret_hosts=["api.github.com"]))
    assert (await harness.connections.test(ctx, github)).ok is True
    assert harness.egress.carried(TOKEN) == ["https://api.github.com/user"]
    # A kind with no test request, and an OAuth connection before its consent, record nothing.
    mail = await harness.create_injectable_connection(ctx)
    with pytest.raises(ApiError) as untested:
        await harness.connections.test(ctx, mail)
    assert untested.value.code == "connection.test_failed"
    assert untested.value.details == {"reason": "no_test"}
    assert (await harness.connections.get(ctx, mail)).status == "untested"


async def test_every_connection_change_is_audited_and_evented(
    harness: RealConnectionsHarness,
) -> None:
    """Rules 3 and R10: create, update, replace, test, needs attention and delete each leave one
    audit entry and their section 4 event, and none carries the key."""
    ctx = await harness.context("t1", "session", "admin")
    created = await harness.connections.create(ctx, http_key_request_(BASE))
    cid = created.id
    await harness.connections.update(ctx, cid, _update(name="Renamed"))
    await harness.connections.replace_secret(ctx, cid, _secret(api_key=KEY + "2"))
    await harness.connections.test(ctx, cid)
    await harness.connections.report_needs_attention(ctx, cid, "revoked")
    await harness.connections.delete(ctx, cid)
    assert [a for a, _ in harness.audit_rows(ctx.tenant_id)] == [
        "connection.create",
        "connection.update",
        "connection.replace_secret",
        "connection.test",
        "connection.needs_attention",
        "connection.delete",
    ]
    events = {
        t: await harness.events("t1", t)
        for t in (
            "tools.connection.created",
            "tools.connection.updated",
            "tools.connection.tested",
            "tools.connection.needs_attention",
            "tools.connection.deleted",
        )
    }
    assert events == {
        "tools.connection.created": [
            {"connection_id": cid, "kind": "http_api_key", "name": "Weather API"}
        ],
        "tools.connection.updated": [
            {"connection_id": cid, "changed": ["name"]},
            {"connection_id": cid, "changed": ["secret"]},
        ],
        "tools.connection.tested": [{"connection_id": cid, "ok": True, "reason_code": None}],
        "tools.connection.needs_attention": [{"connection_id": cid, "reason_code": "revoked"}],
        "tools.connection.deleted": [{"connection_id": cid}],
    }
    texts = [row for _, row in harness.audit_rows(ctx.tenant_id)] + [str(events)]
    assert leaked(KEY, texts) == [] and leaked(KEY + "2", texts) == []


# ---------------------------------------------------------------- review round 1 (oaf-api#468)


async def test_limits_are_literal_paths(harness: RealConnectionsHarness) -> None:
    """A limit is one exact path. ``{...}`` is the broker's placeholder syntax (M10
    ``allowed_path_matches`` reads ``{number}`` as a variable segment), the broker compares the
    raw path before percent-decoding, and no contract defines a placeholder for a connection's own
    limits: so braces, ``%``, and empty, ``.`` or ``..`` segments are refused, by the request model
    and again by the service."""
    from pydantic import ValidationError

    from oaf_api.m05_tools.types import NewConnectionLimit, UpdateConnectionRequest

    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, http_key_request_(BASE))
    for path in (
        "/users/{id}",
        "/users/{number}",
        "/users/%7Bid%7D",
        "/a/../b",
        "/a/./b",
        "/a//b",
        "//",
        "/a/",
        "",
    ):
        with pytest.raises(ValidationError):
            NewConnectionLimit(method="GET", path=path)
        body = UpdateConnectionRequest.model_construct(
            limits=[NewConnectionLimit.model_construct(method="GET", path=path, query_keys=[])],
            name=None,
            enters_box=None,
            secret_hosts=None,
        )
        assert (path, await _code(harness.connections.update(ctx, created.id, body))) == (
            path,
            "request.validation",
        )
    assert (await harness.connections.get(ctx, created.id)).limits == []
    # The controls: a literal path, and the exact root, are taken as they are.
    done = await harness.connections.update(
        ctx,
        created.id,
        _update(limits=[{"method": "GET", "path": "/users/me"}, {"method": "GET", "path": "/"}]),
    )
    assert [x.path for x in done.limits] == ["/users/me", "/"]


async def test_connection_test_rereads_secret_hosts_before_sending_the_secret(
    harness: RealConnectionsHarness,
) -> None:
    """R29: a host taken out of ``secret_hosts`` while the credential-free request is in flight
    never receives the secret: ``connection.host_not_allowed``, and nothing carried the key."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, http_key_request_(BASE))
    row = to_uuid(created.id, "conn")

    def narrow() -> None:
        harness.su.execute(
            "UPDATE m05_tools.connections SET secret_hosts = ARRAY['other.example.test'] "
            "WHERE id = %s",
            (row,),
        )

    harness.egress.on_vet = narrow
    reads = len(harness.vault_audit)
    assert await _code(harness.connections.test(ctx, created.id)) == ("connection.host_not_allowed")
    assert len(harness.egress.requests) == 1  # the credential-free request went out
    assert harness.egress.carried(KEY) == [] and len(harness.vault_audit) == reads
    # The control: with the host left in place, the same test sends the key there.
    harness.egress.on_vet = None
    harness.su.execute(
        "UPDATE m05_tools.connections SET secret_hosts = ARRAY['api.example.test'] WHERE id = %s",
        (row,),
    )
    assert (await harness.connections.test(ctx, created.id)).ok is True
    assert harness.egress.carried(KEY) == [f"{BASE}/"]


async def test_a_failed_replace_leaves_the_old_secret_in_force(
    harness: RealConnectionsHarness,
) -> None:
    """A replacement is a new secret that only the audited change puts in force: when the audit
    write fails, the connection still names the old value, the new one is gone from the vault,
    and no event or audit entry says otherwise."""
    from oaf_api.m05_tools.service import PostgresConnections

    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, github_request(REPOSITORY, TOKEN))
    names = harness.secret_names(ctx.tenant_id)
    broken = PostgresConnections(
        harness.engine,
        harness.vault,
        _FailingAudit(),
        harness.m01.authorizer,
        secret_use=harness.vault.for_module("M5"),
        egress=harness.egress,
    )
    refused = broken.replace_secret(ctx, created.id, _secret(token=KEY))
    assert await _code(refused) == "platform.internal"
    assert await _vault_field(harness, ctx, created.id, "token") == TOKEN
    assert harness.secret_names(ctx.tenant_id) == names
    assert [a for a, _ in harness.audit_rows(ctx.tenant_id)] == ["connection.create"]
    assert await harness.events("t1", "tools.connection.updated") == []
    # The control: the same replace through a working audit log puts the new value in force.
    await harness.connections.replace_secret(ctx, created.id, _secret(token=KEY))
    assert await _vault_field(harness, ctx, created.id, "token") == KEY
    assert len(harness.secret_names(ctx.tenant_id)) == 1


async def test_only_a_2xx_answer_passes_the_connection_test(
    harness: RealConnectionsHarness,
) -> None:
    """404, 429 and any other non-2xx are a failed test (``unexpected_status``), never ``ok``;
    401 and 403 stay ``rejected``. The control: a 204 passes."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, http_key_request_(BASE))
    for status in (404, 429, 400, 302):
        harness.egress.statuses["api.example.test"] = status
        with pytest.raises(ApiError) as failed:
            await harness.connections.test(ctx, created.id)
        assert (status, failed.value.code) == (status, "connection.test_failed")
        # The answer says why, and it is what was recorded (OpenAgenticFramework#704).
        assert failed.value.details == {"reason": "unexpected_status"}
        last = (await harness.events("t1", "tools.connection.tested"))[-1]
        assert (status, last["ok"], last["reason_code"]) == (status, False, "unexpected_status")
    assert (await harness.connections.get(ctx, created.id)).status == "needs_attention"
    harness.egress.statuses["api.example.test"] = 204
    assert (await harness.connections.test(ctx, created.id)).ok is True
    assert (await harness.connections.get(ctx, created.id)).status == "ok"


# ---------------------------------------------------------------- review round 2 (oaf-api#468)


async def test_secret_hosts_change_waits_for_the_credential_bearing_test_request(
    harness: RealConnectionsHarness,
) -> None:
    """R29: the connection row is held from the ``secret_hosts`` re-check through the secret read
    and the credential-bearing request, so a host removal tried while that request is in flight
    waits (here: refused by a short lock timeout) and lands once the test ends. A removal before
    the re-check refuses the test instead
    (``test_connection_test_rereads_secret_hosts_before_sending_the_secret``)."""
    from sqlalchemy.exc import DBAPIError

    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, http_key_request_(BASE))
    row = to_uuid(created.id, "conn")
    removal = text(
        "UPDATE m05_tools.connections SET secret_hosts = ARRAY['other.example.test'] WHERE id = :id"
    )
    outcome: list[str] = []

    async def try_removal() -> None:
        async with harness.root.connect() as conn:
            await conn.execute(text("SET lock_timeout = '300ms'"))
            try:
                await conn.execute(removal, {"id": row})
                await conn.commit()
                outcome.append("landed")
            except DBAPIError:
                await conn.rollback()
                outcome.append("waited")

    harness.egress.on_send = try_removal
    assert (await harness.connections.test(ctx, created.id)).ok is True
    assert outcome == ["waited"]
    assert (await harness.connections.get(ctx, created.id)).secret_hosts == ["api.example.test"]
    # Once the test has ended, the same removal lands at once.
    harness.egress.on_send = None
    await try_removal()
    assert outcome == ["waited", "landed"]


class _ReplacingAuthorizer:
    """M1's authorizer, with one connection replacement run in between the delete's first read
    and its transaction: the race a delete must not lose a secret to."""

    def __init__(self, inner: object, replace: Callable[[], Awaitable[object]]) -> None:
        self._inner = inner
        self._replace: Callable[[], Awaitable[object]] | None = replace

    def __getattr__(self, name: str) -> object:
        return getattr(self._inner, name)

    async def authorize(self, ctx: object, action: str, target: object = None) -> None:
        await self._inner.authorize(ctx, action, target)  # type: ignore[attr-defined]
        if action == "connection.manage" and self._replace is not None:
            replace, self._replace = self._replace, None
            await replace()


async def test_delete_removes_the_secret_a_concurrent_replacement_put_in_force(
    harness: RealConnectionsHarness,
) -> None:
    """The secret a delete removes is the one the row names under the delete's own row lock: a
    replacement committed after the delete first read the row leaves no orphan in the vault."""
    from oaf_api.m05_tools.service import PostgresConnections

    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, github_request(REPOSITORY, TOKEN))

    async def replace() -> object:
        return await harness.connections.replace_secret(ctx, created.id, _secret(token=KEY))

    racing = PostgresConnections(
        harness.engine,
        harness.vault,
        harness.audit,
        _ReplacingAuthorizer(harness.m01.authorizer, replace),  # type: ignore[arg-type]
        secret_use=harness.vault.for_module("M5"),
        egress=harness.egress,
    )
    await racing.delete(ctx, created.id)
    assert harness.rows(ctx.tenant_id) == [] and harness.secret_names(ctx.tenant_id) == []


async def _bind_watcher_poll(
    harness: RealConnectionsHarness, ctx: object, connection_id: str | None
) -> None:
    """Make ``ctx``'s ``job`` credential a connector watcher's poll: bound to a watcher poll, with
    the connection M11's own definer would have read from its ``watchers`` row in the scope.

    Planted, because the real binding is minted by ``oaf.dequeue_firing_job`` from a job row M11
    writes, and M11's schema is not this repository's to populate (rule 4). What is **measured**
    here is M5's side of it: that the binding, however it got there, is what decides. The binding
    the dequeue actually mints is measured at the database in
    ``tests/db/test_firing_jobs.py::test_a_connector_watcher_polls_credential_names_its_connection``.
    """
    scope: dict[str, str] = {"trigger_id": str(uuid.UUID(int=0x566B))}
    if connection_id is not None:
        scope["connection_id"] = str(to_uuid(connection_id, "conn"))
    harness.su.execute(
        "UPDATE oaf.credentials SET bound_source_kind = 'watcher_poll', "
        "bound_source_id = %s, bound_scope = %s::jsonb WHERE hash = %s",
        (
            uuid.UUID(int=0x566C),
            json.dumps(scope),
            # ``credential_hash`` already **is** the stored hash, not the bearer value
            # (``tests/m01/harness.py`` queries ``oaf.credentials.hash`` with it directly).
            ctx.credential_hash.get_secret_value(),  # type: ignore[attr-defined]
        ),
    )


async def test_a_watcher_poll_reads_the_connection_its_binding_names_and_no_other(
    harness: RealConnectionsHarness,
) -> None:
    """P4S-30 (oaf-api#566): the poll's own binding decides which connection it gets, read from the
    credential in scope and never from the request. Another connection, a binding naming none, and
    a plain ``job`` are each ``auth.forbidden`` **before the row is read**, so none of them learns
    whether that connection exists. The answer carries the vault handle and no secret value."""
    owner = await harness.context("t1", "session", "owner")
    mine = await harness.create_injectable_connection(owner)
    other = await harness.create_injectable_connection(owner)

    poll = await harness.job_context("t1")
    await _bind_watcher_poll(harness, poll, mine)
    info = await harness.connections.get_watcher_connection(poll, mine)
    assert info.connection_id == mine
    assert info.secret_id is not None  # the handle the poll hands to M03.use_secret
    assert "secret" not in info.model_dump(mode="json")

    with pytest.raises(ApiError) as refused:
        await harness.connections.get_watcher_connection(poll, other)
    assert (refused.value.code, refused.value.status) == ("auth.forbidden", 403)

    # A connection that does not exist at all answers the same way, from the same binding: the
    # refusal is decided before any row is read, so it is no oracle for what the tenant has.
    with pytest.raises(ApiError) as unknown:
        await harness.connections.get_watcher_connection(poll, new_id("conn"))
    assert (unknown.value.code, unknown.value.status) == ("auth.forbidden", 403)

    # A sample watcher's poll: bound, and naming no connection.
    sample = await harness.job_context("t1")
    await _bind_watcher_poll(harness, sample, None)
    with pytest.raises(ApiError) as bare:
        await harness.connections.get_watcher_connection(sample, mine)
    assert bare.value.code == "auth.forbidden"

    # A plain job, bound to nothing: ``live`` false and no row both mean refuse, never "plain".
    plain = await harness.job_context("t1")
    with pytest.raises(ApiError) as unbound:
        await harness.connections.get_watcher_connection(plain, mine)
    assert unbound.value.code == "auth.forbidden"

    # And the control that the binding is doing the work rather than the credential kind: the
    # owner's own session, which may read this connection through ``get_connection``, is refused
    # this operation outright.
    with pytest.raises(ApiError) as person:
        await harness.connections.get_watcher_connection(owner, mine)
    assert person.value.code == "auth.credential_kind_not_accepted"


# ---------------------------------------------------------------- OpenAgenticFramework#757


def _http_request(kind: str, base: str) -> "CreateConnectionRequest":
    """``createConnection`` of one of the three generic Web API kinds, secret ``KEY``."""
    from oaf_api.m05_tools.types import (
        ConnectionSecret,
        CreateConnectionRequest,
        NewConnectionSettings,
    )

    secret = {
        "http_api_key": ConnectionSecret(api_key=SecretStr(KEY)),
        "http_bearer": ConnectionSecret(token=SecretStr(KEY)),
        "http_basic": ConnectionSecret(username=SecretStr("planted-user"), password=SecretStr(KEY)),
    }[kind]
    return CreateConnectionRequest(
        name="Web API", kind=kind, secret=secret, settings=NewConnectionSettings(base_url=base)
    )


@pytest.mark.parametrize("kind", ["http_api_key", "http_bearer", "http_basic"])
async def test_a_test_address_that_answers_without_the_key_reads_key_not_checked(
    harness: RealConnectionsHarness, kind: str
) -> None:
    """OpenAgenticFramework#757: the test address answered the request with no key 2xx, so the 2xx
    with the key says nothing about the key. The answer is ``ok: false`` with ``key_not_checked``
    (never "Working"), an ``untested`` status stays (not ``ok``, and not ``needs_attention``,
    because nothing failed), and the test is recorded with that reason. The control: the same
    connection, its address now needing a key, passes and becomes ``ok``."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, _http_request(kind, BASE))
    harness.egress.public.add("api.example.test")

    answer = await harness.connections.test(ctx, created.id)

    assert (answer.ok, answer.reason_code) == (False, "key_not_checked")
    after = await harness.connections.get(ctx, created.id)
    assert after.status == "untested" and after.last_tested_at is not None
    assert await harness.events("t1", "tools.connection.tested") == [
        {"connection_id": created.id, "ok": False, "reason_code": "key_not_checked"}
    ]
    assert await harness.events("t1", "tools.connection.needs_attention") == []
    assert [a for a, _ in harness.audit_rows(ctx.tenant_id)][-1] == "connection.test"

    harness.egress.public.discard("api.example.test")
    passed = await harness.connections.test(ctx, created.id)
    assert (passed.ok, passed.reason_code) == (True, None)
    assert (await harness.connections.get(ctx, created.id)).status == "ok"


async def test_key_not_checked_takes_back_an_earlier_ok_and_leaves_needs_attention(
    harness: RealConnectionsHarness,
) -> None:
    """OpenAgenticFramework#757: an ``ok`` from an earlier test does not stand beside a test that
    did not check the key: it becomes ``untested``, so nothing shows "Working". A connection
    already ``needs_attention`` stays so; nothing new is marked."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, _http_request("http_bearer", BASE))
    assert (await harness.connections.test(ctx, created.id)).ok is True
    assert (await harness.connections.get(ctx, created.id)).status == "ok"

    harness.egress.public.add("api.example.test")
    answer = await harness.connections.test(ctx, created.id)
    assert (answer.ok, answer.reason_code) == (False, "key_not_checked")
    assert (await harness.connections.get(ctx, created.id)).status == "untested"

    await harness.connections.report_needs_attention(ctx, created.id, "revoked")
    marked = await harness.events("t1", "tools.connection.needs_attention")
    answer = await harness.connections.test(ctx, created.id)
    assert (answer.ok, answer.reason_code) == (False, "key_not_checked")
    assert (await harness.connections.get(ctx, created.id)).status == "needs_attention"
    assert await harness.events("t1", "tools.connection.needs_attention") == marked


async def test_a_wrong_key_on_a_public_test_address_is_still_rejected(
    harness: RealConnectionsHarness,
) -> None:
    """A service whose test address is public but which refuses a wrong key anyway (401 with the
    key, 200 without) is ``rejected``: the key was checked, and it was refused."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, _http_request("http_bearer", BASE))
    harness.egress.public.add("api.example.test")
    harness.egress.rejecting.add("api.example.test")
    with pytest.raises(ApiError) as failed:
        await harness.connections.test(ctx, created.id)
    assert (failed.value.code, failed.value.details) == (
        "connection.test_failed",
        {"reason": "rejected"},
    )
    assert (await harness.connections.get(ctx, created.id)).status == "needs_attention"


@pytest.mark.parametrize("kind", ["http_api_key", "http_bearer"])
async def test_the_test_calls_the_first_allowed_get_request(
    harness: RealConnectionsHarness, kind: str
) -> None:
    """OpenAgenticFramework#757: a connection whose limits allow a ``GET`` is tested on the first
    such request (a path the person named), both the credential-free request and the one carrying
    the key; a ``POST`` before it is never sent. With no ``GET`` limit the test is the base
    address, as before."""
    ctx = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(ctx, _http_request(kind, BASE))

    await harness.connections.test(ctx, created.id)
    assert harness.egress.carried(KEY) == [f"{BASE}/"]

    await harness.connections.update(
        ctx,
        created.id,
        _update(
            limits=[
                {"method": "POST", "path": "/messages"},
                {"method": "GET", "path": "/key", "query_keys": ["verbose"]},
                {"method": "GET", "path": "/other"},
            ]
        ),
    )
    sent = len(harness.egress.requests)
    answer = await harness.connections.test(ctx, created.id)
    assert (answer.ok, answer.reason_code) == (True, None)
    assert [(r.method, r.url) for r in harness.egress.requests[sent:]] == [
        ("GET", f"{BASE}/key"),
        ("GET", f"{BASE}/key"),
    ]
    assert harness.egress.carried(KEY) == [f"{BASE}/", f"{BASE}/key"]
