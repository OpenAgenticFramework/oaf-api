# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A local SMTP server for the delivery tests: the standard library's asyncio streams, nothing else.

Speaks enough of RFC 5321 for ``smtplib``: ``EHLO``/``HELO``, ``STARTTLS``, ``AUTH PLAIN``,
``MAIL``, ``RCPT``, ``DATA``, ``RSET``, ``NOOP`` and ``QUIT``, plain or implicit TLS. It records
what reached it -- each accepted message, and each ``AUTH`` line together with whether the
connection was encrypted when it arrived -- so a test can assert on what the sender put on the
wire rather than on what the sender says it did.

Ways to misbehave, each one a refusal the sender must turn into a typed error: ``refuse_rcpt``
answers 550 to every recipient, ``silent`` accepts the connection and never greets, and
``auth_reply_echo`` refuses a login with a reply that repeats the credential it was sent, which is
what a careless server does and what the sender must not copy into an error. ``on_auth`` ``close``
closes the connection on a login without answering it, as SendGrid does with a wrong one, and
``hang`` never answers it.
"""

import asyncio
import base64
import datetime
import ipaddress
import ssl
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.message import EmailMessage
from pathlib import Path
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def self_signed(directory: Path) -> tuple[Path, Path]:
    """A certificate for ``127.0.0.1`` and ``localhost`` and its key, written to ``directory``."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "smtp-cert.pem"
    key_path = directory / "smtp-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def trusting(cert: Path) -> ssl.SSLContext:
    """A client context that trusts ``cert`` and nothing else, hostname checking on."""
    return ssl.create_default_context(cafile=str(cert))


@dataclass
class Received:
    mail_from: str
    rcpt_to: list[str]
    data: bytes
    encrypted: bool

    @property
    def message(self) -> EmailMessage:
        parsed = message_from_bytes(self.data, policy=policy.default)
        assert isinstance(parsed, EmailMessage)
        return parsed


@dataclass
class AuthLine:
    decoded: str
    encrypted: bool


@dataclass
class LocalSmtpServer:
    tls: Literal["none", "starttls", "implicit"] = "none"
    cert: tuple[Path, Path] | None = None
    offer_starttls: bool = True
    offer_auth: bool = True
    refuse_rcpt: bool = False
    silent: bool = False
    auth_reply_echo: bool = False
    on_auth: Literal["answer", "close", "hang"] = "answer"
    # Seconds to wait before answering each command after the greeting: a server that trickles.
    slow_reply_s: float = 0.0
    received: list[Received] = field(default_factory=list)
    auth: list[AuthLine] = field(default_factory=list)
    connections: int = 0
    port: int = 0

    async def __aenter__(self) -> "LocalSmtpServer":
        implicit = self._context() if self.tls == "implicit" else None
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=implicit)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_: object) -> None:
        self._server.close()
        await self._server.wait_closed()

    def _context(self) -> ssl.SSLContext:
        assert self.cert is not None, "a TLS server needs a certificate"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.cert[0]), str(self.cert[1]))
        return context

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        encrypted = self.tls == "implicit"
        try:
            if self.silent:
                await reader.read()  # never greet; return once the client gives up
                return

            async def say(line: str) -> None:
                writer.write(line.encode() + b"\r\n")
                await writer.drain()

            await say("220 localhost test server")
            mail_from, rcpt_to = "", []
            while True:
                raw = await reader.readline()
                if not raw:
                    return
                line = raw.decode(errors="replace").rstrip("\r\n")
                if self.slow_reply_s:
                    await asyncio.sleep(self.slow_reply_s)
                verb = line.split(" ", 1)[0].upper()
                if verb in ("EHLO", "HELO"):
                    lines = ["250-localhost"]
                    if self.tls == "starttls" and self.offer_starttls and not encrypted:
                        lines.append("250-STARTTLS")
                    if self.offer_auth:
                        lines.append("250-AUTH PLAIN")
                    lines.append("250 SIZE 1000000")
                    for out in lines:
                        await say(out)
                elif verb == "STARTTLS" and self.tls == "starttls" and not encrypted:
                    await say("220 go ahead")
                    await writer.start_tls(self._context())
                    encrypted = True
                elif verb == "AUTH":
                    parts = line.split(" ")
                    blob = parts[2] if len(parts) > 2 else ""
                    if not blob:
                        await say("334 ")
                        blob = (await reader.readline()).decode().strip()
                    decoded = base64.b64decode(blob).decode(errors="replace")
                    self.auth.append(AuthLine(decoded, encrypted))
                    if self.on_auth == "close":
                        return
                    if self.on_auth == "hang":
                        await reader.read()  # return once the client gives up
                        return
                    if self.auth_reply_echo:
                        await say(f"535 5.7.8 credentials refused: {decoded.replace(chr(0), ' ')}")
                    else:
                        await say("235 2.7.0 accepted")
                elif verb == "MAIL":
                    mail_from, rcpt_to = line.partition(":")[2].strip(), []
                    await say("250 ok")
                elif verb == "RCPT":
                    if self.refuse_rcpt:
                        await say("550 5.1.1 no such user here")
                    else:
                        rcpt_to.append(line.partition(":")[2].strip().strip("<>"))
                        await say("250 ok")
                elif verb == "DATA":
                    await say("354 end with a dot")
                    chunks: list[bytes] = []
                    while True:
                        chunk = await reader.readline()
                        if chunk in (b".\r\n", b""):
                            break
                        chunks.append(chunk[1:] if chunk.startswith(b"..") else chunk)
                    self.received.append(Received(mail_from, rcpt_to, b"".join(chunks), encrypted))
                    await say("250 queued")
                elif verb in ("RSET", "NOOP"):
                    await say("250 ok")
                elif verb == "QUIT":
                    await say("221 bye")
                    return
                else:
                    await say("502 not implemented")
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
            return
        finally:
            writer.close()
