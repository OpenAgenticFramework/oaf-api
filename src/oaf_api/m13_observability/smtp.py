# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The installation's own SMTP sender (oaf-api#349; contract M13 sections 1 and 2).

``SmtpMailbox.deliver`` hands one message to the operator's SMTP server and returns only once the
server has accepted it. Everything else is an exception from the ``SmtpDeliveryError`` family, so a
caller can never mistake a refusal or a timeout for a delivery. It is a direct call from this
process (rule 8): the installation's own mail server is not a tenant-supplied address, so it does
not go through M10's egress proxy.

**The standard library's ``smtplib``, in a worker thread.** It is blocking, so each delivery runs
in ``asyncio.to_thread`` and the event loop is never held. No new dependency is added for this.

**Every wait is bounded, inside the worker thread.** ``smtplib`` is given the timeout itself, so the
connect and every read and write are socket-bounded; before each step of the exchange the socket's
timeout is cut to what is left of the whole budget, and a step that finds nothing left raises
``SmtpTimeout`` from the thread. So the thread ends within a known bound on its own -- it cannot be
cancelled from outside, and a thread still talking after the caller gave up could get a message
accepted after ``SmtpTimeout`` was reported, which the retry would then send twice. The outer
``wait_for`` stays as a backstop sized above that bound (it covers the one wait no socket timeout
reaches: name resolution for a TLS setting), not as the mechanism.

**Known limit, accepted.** A socket timeout bounds each wait, not the whole of one step: a server
that answers every read just inside its timeout can stretch a single step (``send_message`` makes
up to five waits) past the budget, and past the outer backstop in the worst case, then accept the
message after ``SmtpTimeout`` was reported -- and the retry sends it again. That takes a
deliberately slow server the operator configured themselves, and costs one duplicate mail, so it
is recorded here rather than engineered away.

**Transport security.** ``starttls`` upgrades a plain connection and refuses to go on if the server
does not offer the upgrade; ``implicit`` is TLS from the first byte (port 465). Both verify the
server's certificate and its name against the system trust store. ``none`` is a plain connection
and exists for a mail catcher on the install's own network: **the credential is never sent over
it**, and it is admitted **only for a host that resolves to loopback, private or link-local
addresses** (``plaintext_address``) -- checked when the operator configures it and again at every
send, connecting to the address that was checked -- because a message body carries a bearer link
(verification, reset), and plaintext across the internet would hand it to anyone on the path.

**No credential and no server reply in any error.** Each error carries this module's own fixed
text and, at most, the server's numeric reply code. The server's reply text is not copied, because
a server may echo what it was sent, and the original ``smtplib`` exception is not chained: the
error is raised after the handler has finished, so it carries no ``__context__`` holding the reply.
"""

import asyncio
import ipaddress
import re
import smtplib
import socket
import ssl
import time
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Literal, get_args

from oaf_kernel.contracts.m03_vault import SecretValue

TlsMode = Literal["starttls", "implicit", "none"]
TLS_MODES: tuple[str, ...] = get_args(TlsMode)
# The whole exchange's budget; no single socket wait is longer than what is left of it.
SMTP_TIMEOUT_SECONDS = 30.0
# The most socket waits one step of the exchange makes (``send_message``: MAIL, RCPT, DATA, the
# body, the reply), each bounded by what was left when the step began. The thread therefore ends
# within ``timeout * (1 + _WAITS_PER_STEP)``; the outer backstop is set above that.
_WAITS_PER_STEP = 5
_OUTER_MARGIN_SECONDS = 5.0
# An address as this sender accepts it: one ``@``, no whitespace, no header separators. Not a full
# RFC 5322 parser; it exists so a value that would break the envelope or a header is refused before
# anything is sent.
ADDRESS = re.compile(r"^[^@\s<>,;\"\\]{1,64}@[A-Za-z0-9.-]{1,253}$")
# A host name or an IPv4 address. IPv6 literals are not taken in phase 1.
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
SUBJECT_PREFIX = "Subject:"
# A message whose text names no subject (the delivery test's) gets this one.
DEFAULT_SUBJECT: dict[str, str] = {
    "en": "Message from your OpenAgenticFramework installation",
    "es": "Mensaje de tu instalación de OpenAgenticFramework",
}


@dataclass(frozen=True)
class SmtpServer:
    """Where the operator's settings say mail goes. Holds no credential."""

    host: str
    port: int
    tls: TlsMode
    sender: str


class SmtpDeliveryError(Exception):
    """The message was not accepted. Its text is fixed per kind, plus the reply code if any."""

    kind = "smtp_failed"

    def __init__(self, code: int | None = None) -> None:
        self.code = code
        super().__init__(self.kind if code is None else f"{self.kind} ({code})")


class SmtpTimeout(SmtpDeliveryError):
    kind = "smtp_timeout"


class SmtpConnectFailed(SmtpDeliveryError):
    kind = "smtp_connect_failed"


class SmtpTlsFailed(SmtpDeliveryError):
    """The upgrade was not offered, the handshake failed or the certificate did not verify."""

    kind = "smtp_tls_failed"


class SmtpAuthRefused(SmtpDeliveryError):
    """The server refused the credential, or offered no way to present one."""

    kind = "smtp_auth_refused"


class SmtpCredentialUnusable(SmtpDeliveryError):
    """The stored secret is not a shape this sender can log in with."""

    kind = "smtp_credential_unusable"


class SmtpRefused(SmtpDeliveryError):
    """The server refused the sender, a recipient or the message."""

    kind = "smtp_refused"


class SmtpPlaintextRefused(SmtpDeliveryError):
    """A plaintext setting whose host is not (only) a loopback, private or link-local address."""

    kind = "smtp_plaintext_refused"


def plaintext_address(host: str, port: int) -> str:
    """The address a ``tls: none`` setting may connect to, or ``SmtpPlaintextRefused``.

    Every address the name resolves to must be loopback, private or link-local -- one public
    answer refuses the lot, so a name cannot be made to qualify by also resolving inward. The
    caller connects to the returned address, not to the name, so the check and the connection
    cannot see different answers. Blocking (name resolution): run it in a thread.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise SmtpPlaintextRefused() from None
    addresses = [str(info[4][0]) for info in infos]
    if not addresses:
        raise SmtpPlaintextRefused()
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        if not (ip.is_loopback or ip.is_private or ip.is_link_local):
            raise SmtpPlaintextRefused()
    return addresses[0]


class SmtpBadMessage(SmtpDeliveryError):
    """An address or a header value this sender will not put on the wire. Nothing was sent."""

    kind = "smtp_bad_message"


def compose(server: SmtpServer, to: str, language: str, body: str) -> EmailMessage:
    """The message as it goes on the wire.

    A rendered template's first line is its ``Subject:`` (``templates/<lang>/<name>.txt``); it
    becomes the header and the rest, less the blank line after it, the text.
    """
    if not ADDRESS.fullmatch(to) or not ADDRESS.fullmatch(server.sender):
        raise SmtpBadMessage()
    subject = DEFAULT_SUBJECT.get(language, DEFAULT_SUBJECT["en"])
    text = body
    first, sep, rest = body.partition("\n")
    if first.startswith(SUBJECT_PREFIX):
        subject = first[len(SUBJECT_PREFIX) :].strip()
        text = rest[1:] if sep and rest.startswith("\n") else rest
    message = EmailMessage()
    try:
        message["From"] = server.sender
        message["To"] = to
        message["Subject"] = subject
        message["Date"] = formatdate(usegmt=True)
        message["Message-ID"] = make_msgid(domain=server.sender.rpartition("@")[2])
        message.set_content(text, charset="utf-8")
        # After ``set_content``, which clears every ``Content-*`` header it did not write.
        message["Content-Language"] = language
    except ValueError:  # a CR or LF in a header value: refused before anything is sent
        raise SmtpBadMessage() from None
    return message


def login_for(credential: SecretValue, server: SmtpServer) -> tuple[str, str]:
    """The user name and password to present. ``username_password`` as stored; a single
    ``api_key`` is presented under the sender address, which is how relay services take a key."""
    fields = credential.fields
    if credential.kind == "username_password" and {"username", "password"} <= fields.keys():
        return fields["username"].get_secret_value(), fields["password"].get_secret_value()
    if credential.kind == "api_key" and "api_key" in fields:
        return server.sender, fields["api_key"].get_secret_value()
    raise SmtpCredentialUnusable()


def _classify(exc: BaseException) -> SmtpDeliveryError:
    """The typed error for an exception raised during the exchange. Order matters: the timeout
    and TLS errors are ``OSError`` subclasses, and the auth error is a response error."""
    if isinstance(exc, SmtpDeliveryError):
        return exc
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return SmtpAuthRefused(exc.smtp_code)
    if isinstance(exc, smtplib.SMTPRecipientsRefused | smtplib.SMTPNotSupportedError):
        return SmtpRefused()
    if isinstance(exc, smtplib.SMTPResponseException):
        return SmtpRefused(exc.smtp_code)
    # ``smtplib`` reports a read that timed out as a disconnect raised from the timeout.
    if isinstance(exc, TimeoutError) or isinstance(exc.__context__, TimeoutError):
        return SmtpTimeout()
    if isinstance(exc, ssl.SSLError | ssl.CertificateError):
        return SmtpTlsFailed()
    if isinstance(exc, smtplib.SMTPException | OSError):
        return SmtpConnectFailed()
    return SmtpDeliveryError()


class SmtpMailbox:
    """``Mailbox`` over the operator's SMTP server.

    ``tls_context`` is for a test that trusts its own certificate; production uses the system
    trust store with hostname checking on.
    """

    def __init__(
        self,
        *,
        timeout: float = SMTP_TIMEOUT_SECONDS,
        tls_context: ssl.SSLContext | None = None,
    ) -> None:
        self._timeout = timeout
        self._tls_context = tls_context

    async def deliver(
        self,
        *,
        to: str,
        language: str,
        body: str,
        credential: SecretValue,
        server: SmtpServer,
    ) -> None:
        message = compose(server, to, language, body)
        login = None if server.tls == "none" else login_for(credential, server)
        try:
            await asyncio.wait_for(
                asyncio.to_thread(self._send, server, message, to, login),
                timeout=self._timeout * (1 + _WAITS_PER_STEP) + _OUTER_MARGIN_SECONDS,
            )
        except TimeoutError:
            raise SmtpTimeout() from None

    def _send(
        self,
        server: SmtpServer,
        message: EmailMessage,
        to: str,
        login: tuple[str, str] | None,
    ) -> None:
        error: SmtpDeliveryError | None = None
        client: smtplib.SMTP | None = None
        deadline = time.monotonic() + self._timeout
        try:
            context = self._tls_context or ssl.create_default_context()
            if server.tls == "implicit":
                client = smtplib.SMTP_SSL(
                    server.host, server.port, timeout=self._timeout, context=context
                )
            elif server.tls == "starttls":
                client = smtplib.SMTP(server.host, server.port, timeout=self._timeout)
            else:
                # Re-checked at every send, and the connection goes to the checked address.
                address = plaintext_address(server.host, server.port)
                client = smtplib.SMTP(address, server.port, timeout=self._timeout)
            _step(client, deadline)
            client.ehlo()
            if server.tls == "starttls":
                if not client.has_extn("starttls"):
                    raise SmtpTlsFailed()
                _step(client, deadline)
                client.starttls(context=context)
                _step(client, deadline)
                client.ehlo()
            if login is not None:
                if not client.has_extn("auth"):
                    raise SmtpAuthRefused()
                _step(client, deadline)
                _login(client, login)
            _step(client, deadline)
            refused = client.send_message(message, from_addr=server.sender, to_addrs=[to])
            if refused:
                raise SmtpRefused()
        except Exception as exc:  # noqa: BLE001 - classified below, outside the handler
            error = _classify(exc)
        finally:
            if client is not None:
                _close(client)
        if error is not None:
            # Raised here, after the handler: the typed error carries no ``__context__``, so the
            # server's reply never travels with it.
            raise error


def _login(client: smtplib.SMTP, login: tuple[str, str]) -> None:
    """Log in. Some servers (SendGrid) answer a wrong login by closing the connection, which is a
    refused login and not a server that cannot be reached (oaf-api#101). A read that timed out
    arrives as a disconnect too, and stays a timeout."""
    try:
        client.login(*login)
    except smtplib.SMTPServerDisconnected as exc:
        if isinstance(exc.__context__, TimeoutError):
            raise
    else:
        return
    # Raised after the handler, so it carries no ``__context__`` (as in ``_send``).
    raise SmtpAuthRefused()


def _step(client: smtplib.SMTP, deadline: float) -> None:
    """Cut the socket's timeout to what is left of the budget, or end the exchange now."""
    left = deadline - time.monotonic()
    if left <= 0 or client.sock is None:
        raise SmtpTimeout()
    client.sock.settimeout(left)


def _close(client: smtplib.SMTP) -> None:
    """``QUIT``, then close. A failure here comes after the server accepted the message (or after
    the error already being reported), so it is not allowed to change the answer."""
    try:
        client.quit()
    except Exception:  # noqa: BLE001 - see the docstring
        client.close()
