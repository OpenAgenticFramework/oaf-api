# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's queue delivering through the real ``SmtpMailbox`` to a local SMTP server (oaf-api#349).

The database tests of the delivery path: the operator's settings make ``email_delivery_configured``
true, a sign-up queues its verification mail, a delivery pass -- a second ``QueuedEmail`` over the
same database, as the API process's schedule is -- sends it, and the link that reaches the server
verifies the address. M3 is the kernel's ``FakeVault``, as everywhere in this suite.
"""

import logging
from collections.abc import AsyncIterator, Mapping
from typing import Any

import httpx
import psycopg
import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m13_observability.email import QueuedEmail
from oaf_api.m13_observability.smtp import SmtpMailbox
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m13.harness import RealObservabilityHarness
from tests.m13.smtp_server import LocalSmtpServer

PLANTED = "planted-smtp-password-49b2"
SENDER = "oaf@example.test"


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


def login() -> SecretValue:
    return SecretValue(
        kind="username_password",
        fields={"username": SecretStr("mailer"), "password": SecretStr(PLANTED)},
    )


def sender(harness: RealObservabilityHarness) -> QueuedEmail:
    """A second ``QueuedEmail`` over the same database and vault, with the real mailbox: the
    delivery pass runs in the API process, not where the message was queued."""
    return QueuedEmail(harness.engine, harness.vault, harness.audit, SmtpMailbox(timeout=5))


async def configure(harness: RealObservabilityHarness, port: int, **overrides: Any) -> None:
    ctx = await harness.operator_context()
    settings: dict[str, Any] = {"host": "127.0.0.1", "port": port, "tls": "none"}
    settings.update(overrides)
    queue = QueuedEmail(
        harness.engine, harness.vault, harness.audit, SmtpMailbox(), secrets=harness.vault
    )
    await queue.configure_delivery(ctx, None, SENDER, credential=login(), **settings)


async def test_sign_up_sends_a_verification_link_that_verifies(
    harness: RealObservabilityHarness,
) -> None:
    async with LocalSmtpServer() as smtp:
        assert await harness.email.email_delivery_configured() is False
        await configure(harness, smtp.port)
        assert await harness.email.email_delivery_configured() is True

        await harness.sign_up("new-member@example.test")
        assert await sender(harness).deliver_queued() == 1

    assert len(smtp.received) == 1
    got = smtp.received[0]
    assert got.rcpt_to == ["new-member@example.test"]
    message = got.message
    assert message["Content-Language"] == "en"
    assert message["Subject"] == "Confirm your email address"
    text = message.get_content()
    assert "{link}" not in text
    link = next(word for word in text.split() if "#token=" in word)
    # The link that reached the server is the one M1 minted, and it verifies the address.
    assert [m.body for m in harness.outbox()][-1].count(link) == 1
    workspace = await harness.m01.confirm_email(SecretStr(link.partition("#token=")[2]))
    assert workspace is not None
    # Settled: sent, and the sealed link gone from the row.
    rows = harness.su.execute(
        "SELECT state, sealed_link FROM m13_observability.outgoing_email"
    ).fetchall()
    assert rows == [("sent", None)]


async def test_a_refused_delivery_is_retried_not_reported_sent(
    harness: RealObservabilityHarness,
) -> None:
    async with LocalSmtpServer(refuse_rcpt=True) as smtp:
        await configure(harness, smtp.port)
        await harness.sign_up("refused@example.test")
        assert await sender(harness).deliver_queued() == 0
    rows = harness.su.execute(
        "SELECT state, attempts, last_error, sealed_link IS NOT NULL "
        "FROM m13_observability.outgoing_email"
    ).fetchall()
    assert rows == [("queued", 1, "SmtpRefused", True)]


async def test_a_failed_test_names_an_unreachable_server(harness: RealObservabilityHarness) -> None:
    async with LocalSmtpServer() as smtp:
        port = smtp.port
    await configure(harness, port)  # the server is gone: nothing listens on the port now
    ctx = await harness.operator_context()
    with pytest.raises(ApiError) as raised:
        await sender(harness).test_delivery(ctx, "op@example.test")
    assert (raised.value.code, raised.value.status) == ("notify.email_delivery_failed", 502)
    assert raised.value.details == {"reason": "smtp_connect_failed"}


async def test_plaintext_to_a_public_address_says_why(harness: RealObservabilityHarness) -> None:
    ctx = await harness.operator_context()
    queue = QueuedEmail(
        harness.engine, harness.vault, harness.audit, SmtpMailbox(), secrets=harness.vault
    )
    with pytest.raises(ApiError) as raised:
        await queue.configure_delivery(
            ctx, None, SENDER, host="1.1.1.1", port=25, tls="none", credential=login()
        )
    assert (raised.value.code, raised.value.status) == ("notify.email_settings_invalid", 400)
    assert raised.value.details == {"reason": "plaintext_needs_private_address"}
    assert await queue.email_delivery_configured() is False


async def test_a_message_given_up_on_is_shown_to_the_operator_and_audited(
    harness: RealObservabilityHarness,
) -> None:
    """A mail that runs out of attempts was dropped silently: the person who caused it saw it as
    sent, and only a log line said otherwise. Now ``getEmailDelivery`` counts it with its
    template and reason, and the operator's audit stream has an entry -- neither names the address
    or carries the body."""
    from oaf_api.m13_observability.email import MAX_ATTEMPTS

    async with LocalSmtpServer(refuse_rcpt=True) as smtp:
        await configure(harness, smtp.port)
        await harness.sign_up("dropped@example.test")
        before = await sender(harness).delivery_settings()
        assert (before["failed_last_day"], before["last_failure"]) == (0, None)
        for _ in range(MAX_ATTEMPTS):
            assert await sender(harness).deliver_queued() == 0
    [state] = harness.su.execute("SELECT state FROM m13_observability.outgoing_email").fetchall()
    assert state == ("failed",)

    after = await sender(harness).delivery_settings()
    assert after["failed_last_day"] == 1
    assert after["last_failure"] is not None
    assert {k: after["last_failure"][k] for k in ("template", "reason")} == {
        "template": "verify_email",
        "reason": "smtp_refused",
    }
    dropped = [e for e in harness.installation_entries() if e.action == "email_delivery.failed"]
    assert len(dropped) == 1
    assert (dropped[0].actor.kind, dropped[0].target_kind) == ("system", "email")
    assert dropped[0].after == {"template": "verify_email", "reason": "smtp_refused"}
    assert "dropped@example.test" not in str(dropped[0]) + str(after)


async def test_the_send_names_its_message_and_says_once_it_was_given_up_on(
    harness: RealObservabilityHarness,
) -> None:
    """``send_untenanted_email`` answers the message's id, and ``undelivered_emails`` names it,
    with its reason, only once the last attempt failed. An id M13 never issued is left out."""
    from oaf_api.m13_observability.email import MAX_ATTEMPTS

    ctx = await harness.operator_context()
    async with LocalSmtpServer(refuse_rcpt=True) as smtp:
        await configure(harness, smtp.port)
        result = await sender(harness).send_untenanted_email(
            "verify_email", "gone@example.test", "en", {"link": "https://ui.example.test/x"}
        )
        assert result.status == "queued" and result.email_id is not None
        [row_id] = harness.su.execute("SELECT id FROM m13_observability.outgoing_email").fetchone()
        assert result.email_id == f"eml_{row_id.hex}"
        unknown = "eml_" + "0" * 32
        assert await sender(harness).deliver_queued() == 0
        assert await sender(harness).undelivered_emails(ctx, [result.email_id]) == {}
        for _ in range(MAX_ATTEMPTS - 1):
            await sender(harness).deliver_queued()
    answer = await sender(harness).undelivered_emails(ctx, [result.email_id, unknown, "bad"])
    assert answer == {result.email_id: "smtp_refused"}


async def test_a_retry_that_has_attempts_left_is_not_reported(
    harness: RealObservabilityHarness,
) -> None:
    async with LocalSmtpServer(refuse_rcpt=True) as smtp:
        await configure(harness, smtp.port)
        await harness.sign_up("retry@example.test")
        assert await sender(harness).deliver_queued() == 0
    settings = await sender(harness).delivery_settings()
    assert (settings["failed_last_day"], settings["last_failure"]) == (0, None)
    assert not [e for e in harness.installation_entries() if e.action == "email_delivery.failed"]


async def test_configured_needs_every_setting(harness: RealObservabilityHarness) -> None:
    ctx = await harness.operator_context()
    queue = QueuedEmail(
        harness.engine, harness.vault, harness.audit, SmtpMailbox(), secrets=harness.vault
    )
    complete: dict[str, Any] = {"host": "smtp.example.test", "port": 587, "tls": "starttls"}
    for missing in ("host", "port", "tls"):
        partial = {k: v for k, v in complete.items() if k != missing}
        with pytest.raises(ApiError) as raised:
            await queue.configure_delivery(ctx, None, SENDER, credential=login(), **partial)
        assert raised.value.code == "notify.email_settings_invalid", missing
    for bad in (
        {"host": "smtp.example.test\r\nX: y"},
        {"port": 0},
        {"tls": "ssl"},
        # Plaintext only to the install's own networks: a public address is refused.
        {"host": "8.8.8.8", "tls": "none"},
    ):
        with pytest.raises(ApiError):
            await queue.configure_delivery(
                ctx, None, SENDER, credential=login(), **{**complete, **bad}
            )
    with pytest.raises(ApiError):  # no credential and no secret
        await queue.configure_delivery(ctx, None, SENDER, **complete)
    with pytest.raises(ApiError):  # no sender
        await queue.configure_delivery(ctx, None, None, credential=login(), **complete)
    assert await queue.email_delivery_configured() is False
    # The table refuses a configured row without a host, whatever path writes it.
    with pytest.raises(psycopg.errors.CheckViolation):
        harness.su.execute(
            "UPDATE m13_observability.email_delivery SET configured = true, "
            "secret_id = gen_random_uuid(), from_address = 'a@example.test' WHERE only_row"
        )
    harness.su.rollback()


async def test_the_credential_reaches_no_log_line_or_error(
    harness: RealObservabilityHarness, caplog: pytest.LogCaptureFixture, tmp_path: Any
) -> None:
    """Planted-violation check through the whole module, on the path that really presents the
    credential: configure with it, test the delivery and run a delivery pass over STARTTLS, so the
    password is read from M3 and sent in an AUTH. It is on the wire (encrypted) and in M3, and in
    no log line, no stored row and no audit entry."""
    from tests.m13.smtp_server import self_signed, trusting

    caplog.set_level(logging.DEBUG)
    cert = self_signed(tmp_path)
    async with LocalSmtpServer(tls="starttls", cert=cert) as smtp:
        await configure(harness, smtp.port, tls="starttls")
        ctx = await harness.operator_context()
        queue = QueuedEmail(
            harness.engine,
            harness.vault,
            harness.audit,
            SmtpMailbox(timeout=5, tls_context=trusting(cert[0])),
        )
        assert await queue.test_delivery(ctx, "op@example.test") is True
        await harness.sign_up("quiet@example.test")
        assert await queue.deliver_queued() == 1
    # The control: the credential really was planted on this path, once per delivery.
    assert [(PLANTED in a.decoded, a.encrypted) for a in smtp.auth] == [(True, True)] * 2
    stored = harness.su.execute(
        "SELECT host, port, tls, from_address, secret_id IS NOT NULL "
        "FROM m13_observability.email_delivery"
    ).fetchone()
    assert stored == ("127.0.0.1", smtp.port, "starttls", SENDER, True)
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert PLANTED not in logged
    row_text = str(harness.su.execute("SELECT * FROM m13_observability.email_delivery").fetchall())
    assert PLANTED not in row_text
    audit_text = str(harness.installation_entries())
    assert PLANTED not in audit_text


async def test_a_refused_login_fails_the_test_without_the_credential(
    harness: RealObservabilityHarness, caplog: pytest.LogCaptureFixture, tmp_path: Any
) -> None:
    from tests.m13.smtp_server import self_signed, trusting

    caplog.set_level(logging.DEBUG)
    cert = self_signed(tmp_path)
    async with LocalSmtpServer(tls="starttls", cert=cert, auth_reply_echo=True) as smtp:
        await configure(harness, smtp.port, tls="starttls")
        ctx = await harness.operator_context()
        queue = QueuedEmail(
            harness.engine,
            harness.vault,
            harness.audit,
            SmtpMailbox(timeout=5, tls_context=trusting(cert[0])),
        )
        with pytest.raises(ApiError) as raised:
            await queue.test_delivery(ctx, "op@example.test")
    assert raised.value.code == "notify.email_delivery_failed"
    # The operator is told what kind of failure it was, and nothing more.
    assert raised.value.details == {"reason": "smtp_auth_refused"}
    assert smtp.auth and PLANTED in smtp.auth[0].decoded  # the control: it was echoed
    chain: list[str] = []
    error: BaseException | None = raised.value
    while error is not None:
        chain.append(f"{type(error).__name__}: {error!s} {error!r}")
        error = error.__cause__ or error.__context__
    logged = "\n".join(r.getMessage() for r in caplog.records)
    for haystack in ("\n".join(chain), logged):
        assert PLANTED not in haystack
        assert "credentials refused" not in haystack
    last = harness.su.execute(
        "SELECT last_test_ok FROM m13_observability.email_delivery"
    ).fetchone()
    assert last == (False,)


class _AnyOperator:
    async def require_operator(self, ctx: Any, *, recent_second_factor: bool = True) -> None:
        return None


async def test_the_route_takes_the_credential_and_never_returns_it(
    harness: RealObservabilityHarness,
) -> None:
    """``configureEmailDelivery`` with a credential: M3 holds it, the row names it by id, and
    neither the answer nor ``getEmailDelivery`` carries it. The operator check is the one thing
    stood in (its step-up half is M1's, tested there)."""
    url = harness.install.url("oaf_app", harness.database)
    app = create_app(
        Settings(env="dev", database_url=SecretStr(url)),
        tenancy=harness.m01.tenancy,
        forwards=False,
    )
    app.state.operator_check = _AnyOperator()
    app.state.email = QueuedEmail(
        harness.engine, harness.vault, harness.audit, SmtpMailbox(), secrets=harness.vault
    )
    owner = await harness.operator_context()
    m01 = harness.m01
    row = harness.su.execute("SELECT user_id FROM m01_identity.operators").fetchone()
    assert row is not None
    # Enrolled: an operator who never enrolled is held to enrolment by the gateway's first-admin
    # gate before any operator route (oaf-api#242); the step-up half is the stood-in check above.
    harness.su.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, "
        "installation_key_version, enrolled_at) VALUES (%s, %s, 1, now()) "
        "ON CONFLICT (user_id) DO UPDATE SET enrolled_at = now()",
        (row[0], b"\x00" * 32),
    )
    bearer = m01._seed("session", m01.tenant("a"), row[0]).get_secret_value()
    assert owner.tenant_id == m01.tenant("a")
    headers: Mapping[str, str] = {"Authorization": f"Bearer {bearer}"}
    body = {
        "host": "smtp.example.test",
        "port": 465,
        "tls": "implicit",
        "from_address": SENDER,
        "credential": {"username": "mailer", "password": PLANTED},
    }
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            put = await client.put("/v1/operator/email-delivery", headers=headers, json=body)
            got = await client.get("/v1/operator/email-delivery", headers=headers)
            refused = await client.put(
                "/v1/operator/email-delivery", headers=headers, json={**body, "host": None}
            )
    finally:
        await app.state.gateway.identity.resolver._engine.dispose()
    assert put.status_code == 200, put.text
    assert put.json() == got.json()
    assert got.json() == {
        "configured": True,
        "from_address": SENDER,
        "host": "smtp.example.test",
        "port": 465,
        "tls": "implicit",
        "last_test_ok": None,
        "failed_last_day": 0,
        "last_failure": None,
    }
    assert PLANTED not in put.text + got.text
    assert (refused.status_code, refused.json()["error"]["code"]) == (
        400,
        "notify.email_settings_invalid",
    )
    secret_id = harness.su.execute(
        "SELECT secret_id FROM m13_observability.email_delivery"
    ).fetchone()
    assert secret_id is not None
    value = await harness.vault.read_installation_secret(str(secret_id[0]))
    assert value.kind == "username_password"
    assert value.fields["password"].get_secret_value() == PLANTED


async def test_a_setting_naming_another_purposes_secret_is_refused_and_never_sent(
    harness: RealObservabilityHarness,
) -> None:
    """Planted-violation check for the confused deputy: a sign-in provider's client secret is an
    installation secret too. Naming it is refused at configure, and a row planted to point at it
    anyway fails closed at use -- nothing reaches the server and no AUTH carries it."""
    foreign = await harness.vault.store_installation_secret(
        None,
        "sign_in_provider_oidc",
        "sign_in_provider",
        SecretValue(kind="api_key", fields={"api_key": SecretStr(PLANTED)}),
    )
    ctx = await harness.operator_context()
    queue = QueuedEmail(
        harness.engine, harness.vault, harness.audit, SmtpMailbox(), secrets=harness.vault
    )
    settings: dict[str, Any] = {"host": "127.0.0.1", "port": 2525, "tls": "starttls"}
    with pytest.raises(ApiError) as raised:
        await queue.configure_delivery(ctx, str(foreign), SENDER, **settings)
    assert (raised.value.code, raised.value.status) == ("notify.email_settings_invalid", 400)
    assert await queue.email_delivery_configured() is False

    async with LocalSmtpServer() as smtp:
        harness.su.execute(
            "UPDATE m13_observability.email_delivery SET configured = true, secret_id = %s, "
            "from_address = %s, host = '127.0.0.1', port = %s, tls = 'none' WHERE only_row",
            (str(foreign), SENDER, smtp.port),
        )
        await harness.sign_up("deputy@example.test")
        with pytest.raises(ApiError) as at_use:
            await sender(harness).test_delivery(ctx, "op@example.test")
        assert at_use.value.code == "notify.email_settings_invalid"
        with pytest.raises(ApiError):
            await sender(harness).deliver_queued()
    assert (smtp.connections, smtp.auth, smtp.received) == (0, [], [])
