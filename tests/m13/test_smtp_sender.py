# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``SmtpMailbox`` against a local SMTP server (oaf-api#349). No database.

Every test here talks to ``tests/m13/smtp_server.py`` over a real socket and asserts on what
reached the server, so each fails if ``deliver`` goes back to refusing (the phase 1 stub raised 503
for every message) or starts reporting delivery it did not make.
"""

import logging
import socket
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Literal

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from pydantic import SecretStr

from oaf_api.m13_observability.email import render
from oaf_api.m13_observability.smtp import (
    SmtpAuthRefused,
    SmtpBadMessage,
    SmtpConnectFailed,
    SmtpDeliveryError,
    SmtpMailbox,
    SmtpPlaintextRefused,
    SmtpRefused,
    SmtpServer,
    SmtpTimeout,
    SmtpTlsFailed,
    TlsMode,
    plaintext_address,
)
from tests.m13.smtp_server import LocalSmtpServer, self_signed, trusting

PLANTED = "planted-smtp-password-7c1e"
USER = "mailer@example.test"
TO = "ana@example.test"


def credential() -> SecretValue:
    return SecretValue(
        kind="username_password",
        fields={"username": SecretStr(USER), "password": SecretStr(PLANTED)},
    )


def server_at(port: int, tls: TlsMode) -> SmtpServer:
    return SmtpServer(host="127.0.0.1", port=port, tls=tls, sender="oaf@example.test")


@pytest.fixture
def cert(tmp_path: Path) -> tuple[Path, Path]:
    return self_signed(tmp_path)


async def test_a_message_reaches_the_server_with_recipient_language_and_body() -> None:
    body = render("verify_email", "es", {"link": "https://ui.example.test/verify#token=abc"})
    body = body.replace("{link}", "https://ui.example.test/verify#token=abc")
    async with LocalSmtpServer() as smtp:
        await SmtpMailbox().deliver(
            to=TO,
            language="es",
            body=body,
            credential=credential(),
            server=server_at(smtp.port, "none"),
        )
    assert len(smtp.received) == 1
    got = smtp.received[0]
    assert got.rcpt_to == [TO]
    assert got.mail_from.split(" ")[0] == "<oaf@example.test>"
    message = got.message
    assert message["To"] == TO
    assert message["Content-Language"] == "es"
    # The template's first line is the subject, not part of the text.
    assert message["Subject"] == "Confirma tu dirección de correo"
    text = message.get_content()
    assert "Subject:" not in text
    assert "https://ui.example.test/verify#token=abc" in text
    assert text.startswith("Hola:")


async def test_starttls_presents_the_credential_only_after_the_upgrade(
    cert: tuple[Path, Path],
) -> None:
    async with LocalSmtpServer(tls="starttls", cert=cert) as smtp:
        await SmtpMailbox(tls_context=trusting(cert[0])).deliver(
            to=TO,
            language="en",
            body="hello",
            credential=credential(),
            server=server_at(smtp.port, "starttls"),
        )
    assert [a.encrypted for a in smtp.auth] == [True]
    assert smtp.auth[0].decoded == f"\0{USER}\0{PLANTED}"
    assert [r.encrypted for r in smtp.received] == [True]


async def test_implicit_tls_delivers(cert: tuple[Path, Path]) -> None:
    async with LocalSmtpServer(tls="implicit", cert=cert) as smtp:
        await SmtpMailbox(tls_context=trusting(cert[0])).deliver(
            to=TO,
            language="en",
            body="hello",
            credential=credential(),
            server=server_at(smtp.port, "implicit"),
        )
    assert [r.encrypted for r in smtp.received] == [True]
    assert [a.encrypted for a in smtp.auth] == [True]


async def test_a_plaintext_setting_never_sends_the_credential() -> None:
    """The server offers AUTH; the sender still does not log in over a plain connection."""
    async with LocalSmtpServer(offer_auth=True) as smtp:
        await SmtpMailbox().deliver(
            to=TO,
            language="en",
            body="hello",
            credential=credential(),
            server=server_at(smtp.port, "none"),
        )
    assert len(smtp.received) == 1
    assert smtp.auth == []


async def test_starttls_not_offered_is_refused_before_anything_is_sent(
    cert: tuple[Path, Path],
) -> None:
    async with LocalSmtpServer(tls="starttls", cert=cert, offer_starttls=False) as smtp:
        with pytest.raises(SmtpTlsFailed):
            await SmtpMailbox(tls_context=trusting(cert[0])).deliver(
                to=TO,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "starttls"),
            )
    assert (smtp.received, smtp.auth) == ([], [])


async def test_an_untrusted_certificate_is_refused(cert: tuple[Path, Path]) -> None:
    """The production default: the system trust store, which does not hold the test's CA."""
    async with LocalSmtpServer(tls="starttls", cert=cert) as smtp:
        with pytest.raises(SmtpTlsFailed):
            await SmtpMailbox().deliver(
                to=TO,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "starttls"),
            )
    assert (smtp.received, smtp.auth) == ([], [])


async def test_a_refused_recipient_is_a_typed_error_with_the_code() -> None:
    async with LocalSmtpServer(refuse_rcpt=True) as smtp:
        with pytest.raises(SmtpRefused) as raised:
            await SmtpMailbox().deliver(
                to=TO,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "none"),
            )
    assert smtp.received == []
    assert "no such user" not in str(raised.value)


async def test_a_server_that_never_answers_times_out_within_the_bound() -> None:
    async with LocalSmtpServer(silent=True) as smtp:
        started = time.monotonic()
        with pytest.raises(SmtpTimeout):
            await SmtpMailbox(timeout=0.5).deliver(
                to=TO,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "none"),
            )
        assert time.monotonic() - started < 5


async def test_nothing_listening_is_a_connect_failure() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with pytest.raises(SmtpConnectFailed):
        await SmtpMailbox(timeout=2).deliver(
            to=TO,
            language="en",
            body="hello",
            credential=credential(),
            server=server_at(port, "none"),
        )


@pytest.mark.parametrize(
    "to", ["a@example.test\r\nBcc: x@evil.test", "no-at-sign", "a b@example.test"]
)
async def test_an_address_that_would_break_the_envelope_is_refused_unsent(to: str) -> None:
    async with LocalSmtpServer() as smtp:
        with pytest.raises(SmtpBadMessage):
            await SmtpMailbox().deliver(
                to=to,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "none"),
            )
    assert smtp.connections == 0


@pytest.mark.parametrize(
    ("on_auth", "expected"), [("close", SmtpAuthRefused), ("hang", SmtpTimeout)]
)
async def test_a_login_the_server_closes_on_is_refused_and_one_it_ignores_times_out(
    cert: tuple[Path, Path], on_auth: Literal["close", "hang"], expected: type[SmtpDeliveryError]
) -> None:
    """oaf-api#101: SendGrid closes the connection on a wrong login instead of answering."""
    async with LocalSmtpServer(tls="starttls", cert=cert, on_auth=on_auth) as smtp:
        with pytest.raises(expected) as raised:
            await SmtpMailbox(timeout=2, tls_context=trusting(cert[0])).deliver(
                to=TO,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "starttls"),
            )
    assert len(smtp.auth) == 1 and smtp.received == []
    assert raised.value.__context__ is None and raised.value.__cause__ is None


async def test_the_credential_is_in_no_error_and_no_log_line(
    cert: tuple[Path, Path], caplog: pytest.LogCaptureFixture
) -> None:
    """Planted-violation check. The server refuses the login with a reply that repeats the
    credential it was sent; the error the sender raises, its whole traceback chain, and every log
    record of the exchange must hold neither the password nor its base64 form."""
    caplog.set_level(logging.DEBUG)
    async with LocalSmtpServer(tls="starttls", cert=cert, auth_reply_echo=True) as smtp:
        with pytest.raises(SmtpAuthRefused) as raised:
            await SmtpMailbox(tls_context=trusting(cert[0])).deliver(
                to=TO,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "starttls"),
            )
    # The control: the server really did echo the credential back.
    assert smtp.auth and PLANTED in smtp.auth[0].decoded
    error = raised.value
    assert isinstance(error, SmtpDeliveryError) and error.code == 535
    rendered = "".join(traceback.format_exception(error)) + str(error) + repr(error)
    assert error.__context__ is None and error.__cause__ is None
    logged = "\n".join(r.getMessage() for r in caplog.records)
    for haystack in (rendered, logged):
        assert PLANTED not in haystack
        assert "credentials refused" not in haystack


async def test_plaintext_is_refused_for_a_public_address_and_nothing_connects() -> None:
    """A message carries a bearer link, so ``tls: none`` is for the install's own network only.
    Re-checked at send even though configure checked it: the setting may predate the check, or
    the name may have moved."""
    public = SmtpServer(host="8.8.8.8", port=25, tls="none", sender="oaf@example.test")
    started = time.monotonic()
    with pytest.raises(SmtpPlaintextRefused):
        await SmtpMailbox(timeout=5).deliver(
            to=TO, language="en", body="hello", credential=credential(), server=public
        )
    assert time.monotonic() - started < 1  # refused before any connection attempt
    assert plaintext_address("127.0.0.1", 25) == "127.0.0.1"
    for refused in ("8.8.8.8", "1.1.1.1", "no-such-host.invalid"):
        with pytest.raises(SmtpPlaintextRefused):
            plaintext_address(refused, 25)
    for admitted in ("10.1.2.3", "172.28.0.9", "192.168.1.1", "169.254.1.1", "::1"):
        assert plaintext_address(admitted, 25) == admitted


class _TrackedMailbox(SmtpMailbox):
    """``SmtpMailbox`` that records when its worker thread's exchange has returned."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.ended = threading.Event()

    def _send(self, *args: Any) -> None:
        try:
            super()._send(*args)  # type: ignore[arg-type]
        finally:
            self.ended.set()


async def test_a_trickling_server_is_cut_off_by_the_threads_own_deadline() -> None:
    """Each reply fits a single socket timeout but the replies together do not fit the budget.
    The thread's own deadline ends the exchange, and **the worker thread has returned** by the time
    ``SmtpTimeout`` reaches the caller -- so it cannot go on and have the message accepted. With
    only the outer timeout, the thread would still be talking to the server here."""
    async with LocalSmtpServer(slow_reply_s=0.6) as smtp:
        mailbox = _TrackedMailbox(timeout=1.0)
        started = time.monotonic()
        with pytest.raises(SmtpTimeout):
            await mailbox.deliver(
                to=TO,
                language="en",
                body="hello",
                credential=credential(),
                server=server_at(smtp.port, "none"),
            )
        elapsed = time.monotonic() - started
        assert mailbox.ended.wait(0.2), "the worker thread was still running"
        assert elapsed < 2.0, elapsed
    assert smtp.received == []
