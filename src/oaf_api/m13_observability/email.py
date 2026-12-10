# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Email delivery: the queue, the templates and the sealed link (contract M13 sections 2, 5, 6.1).

``QueuedEmail`` renders a template, queues the message and hands the queue to a sender. Three
properties the contract pins, each of which is easy to get wrong in the same direction:

**``send_email`` never raises for "not set up".** With no delivery configured it queues nothing and
answers ``not_configured``, so a caller that wants to show the recipient a copyable link does not
have to catch anything first. An installation with no SMTP is an ordinary state, not an error.

**A queued message holds no link in clear.** The rendered body keeps the template's own ``{link}``
placeholder, and the link itself is sealed under the installation key (purpose ``email_link``,
context the email's id, so a blob moved to another message or another purpose does not open). The
link is put into the text only at the moment of delivery.

**The sealed link is nulled once the message is settled.** Sent, or failed for the last time, and
the blob goes: a delivered message must not leave a live sealed link behind it. The table's own
``CHECK`` says the same thing, so a code path that forgets cannot commit.

**Reading the delivery credential is audited**, on the installation stream, naming the secret and
never its value. M3 audits the vault read as well once Task 18 lands; this entry is M13 recording
what it used the credential *for*, which is the part the operator stream is read for.
"""

import asyncio
import logging
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, get_args

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m13_observability import (
    EmailTemplate,
    SendResult,
    TenantedEmailTemplate,
    UntenantedEmailTemplate,
)
from oaf_kernel.db import current_tenant_context, no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from pydantic import SecretBytes
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m13_observability.smtp import (
    ADDRESS,
    HOST,
    TLS_MODES,
    SmtpDeliveryError,
    SmtpMailbox,
    SmtpServer,
    plaintext_address,
)

__all__ = ["Mailbox", "QueuedEmail", "SmtpMailbox", "UnwiredSealing"]

logger = logging.getLogger(__name__)

TEMPLATES = Path(__file__).parent / "templates"
LANGUAGES: tuple[Literal["en", "es"], ...] = ("en", "es")
LINK = "link"
LINK_PLACEHOLDER = "{link}"
SEAL_PURPOSE: Literal["email_link"] = "email_link"
# ``SendResult.email_id`` is this prefix and the queue row's id.
EMAIL_ID_PREFIX = "eml"
# The purpose M3 stores the delivery credential under (``configureEmailDelivery``).
SECRET_PURPOSE = "email_delivery"
# How long ``configureEmailDelivery`` waits for a plaintext host's name to resolve.
CONFIGURE_LOOKUP_SECONDS = 5.0
# ``details.reason`` when a plaintext setting names a host that is not on this install's networks.
PLAINTEXT_NOT_PRIVATE = "plaintext_needs_private_address"
# The actor recorded for a delivery pass that no operator asked for. Not spelled as a
# module-schema name: every name in this file is read by the database-access lint.
SYSTEM_ACTOR = "email_delivery"
# A message is retried this many times before its sealed link is dropped and it is left failed.
MAX_ATTEMPTS = 5
# How long one pass's claim on a message holds. A pass that dies between claiming and settling
# leaves the claim behind, so this is how long that message waits rather than for ever.
CLAIM_LEASE_SECONDS = 300
# Messages one pass takes. Bounded so a pass is a bounded piece of work, not the whole queue.
DELIVERY_BATCH = 100
# ``testEmailDelivery``'s body. User-facing text, so both languages (rule 11), and not a template:
# the contract names no template for it and it carries no link to seal.
TEST_BODY: dict[str, str] = {
    "en": "This is a test message from your OpenAgenticFramework installation. "
    "Email delivery is working.",
    "es": "Este es un mensaje de prueba de tu instalación de OpenAgenticFramework. "
    "El envío de correo funciona.",
}

_CONFIGURED = text(
    "SELECT configured, secret_id, from_address, host, port, tls, last_test_ok "
    "FROM m13_observability.email_delivery WHERE only_row"
)
_SET_TEST = text(
    "UPDATE m13_observability.email_delivery SET last_test_ok = :ok, updated_at = now() "
    "WHERE only_row"
)
# Pointing delivery somewhere new makes the previous test result a statement about the old
# setting, so it is cleared rather than carried over.
_SET_DELIVERY = text(
    "UPDATE m13_observability.email_delivery "
    "SET configured = :configured, secret_id = :secret_id, from_address = :from_address, "
    "    host = :host, port = :port, tls = :tls, last_test_ok = NULL, updated_at = now() "
    "WHERE only_row"
)
# The id is chosen by the caller rather than by the column default, so that a link can be sealed
# **before** its row exists: the seal is bound to the message's own id, and sealing after the insert
# left a window where a refused seal could leave a queued message behind on a transaction the caller
# owned and then committed (found in review). One statement, no window, and no second transaction to
# open inside somebody else's.
_QUEUE = text(
    "INSERT INTO m13_observability.outgoing_email "
    "(id, template, to_address, language, body, sealed_link) "
    "VALUES (:id, :template, :to_address, :language, :body, :sealed)"
)
# Claim and return in one statement, inside the selecting transaction. Two delivery passes must
# never both open the same sealed link: SKIP LOCKED keeps them off the same rows while the claim is
# written, and the lease keeps them off afterwards. A pass that dies mid-delivery leaves its claim
# behind, so the lease expires rather than stranding the message for ever.
_DUE = text(
    "WITH due AS ("
    "  SELECT id FROM m13_observability.outgoing_email"
    "   WHERE state = 'queued'"
    "     AND (claimed_at IS NULL OR claimed_at < now() - :lease * interval '1 second')"
    "   ORDER BY created_at, id"
    "   FOR UPDATE SKIP LOCKED"
    "   LIMIT :limit"
    ") "
    "UPDATE m13_observability.outgoing_email o SET claimed_at = now() "
    "  FROM due WHERE o.id = due.id "
    "RETURNING o.id, o.template, o.to_address, o.language, o.body, o.sealed_link, o.attempts, "
    "          o.claimed_at"
)
# Each settle names the state it expects AND the claim it is settling. The state alone is not
# enough: the lease above deliberately lets a second pass reclaim a message whose first pass is
# still running, and that first pass would then settle a row it no longer owns -- releasing the
# new claim, or recording `failed` over a message the second pass had just delivered. The claim
# timestamp is the fence: a settle from a superseded pass matches no row and does nothing.
_SENT = text(
    "UPDATE m13_observability.outgoing_email "
    "SET state = 'sent', sent_at = now(), sealed_link = NULL, attempts = attempts + 1, "
    "    last_error = NULL, claimed_at = NULL "
    "WHERE id = :id AND state = 'queued' AND claimed_at = :claimed_at"
)
# A retry keeps the sealed link and releases the claim, so the next pass picks it up without
# waiting out the lease; the final failure drops the link, so nothing live is left behind.
_RETRY = text(
    "UPDATE m13_observability.outgoing_email "
    "SET attempts = attempts + 1, last_error = :error, claimed_at = NULL "
    "WHERE id = :id AND state = 'queued' AND claimed_at = :claimed_at"
)
# Messages given up on in the last day, and the newest of them, for ``getEmailDelivery``: a mail
# that is dropped after its last attempt must not be dropped silently (the operator is the one who
# can fix the server). The template and the reason only, never the address or the body.
_FAILED_RECENT = text(
    "SELECT count(*) AS failed, max(created_at) AS newest "
    "FROM m13_observability.outgoing_email "
    "WHERE state = 'failed' AND created_at > now() - interval '1 day'"
)
_LAST_FAILED = text(
    "SELECT template, last_error, created_at FROM m13_observability.outgoing_email "
    "WHERE state = 'failed' ORDER BY created_at DESC, id DESC LIMIT 1"
)
# Which of the given messages were given up on, and why (``undelivered_emails``). The reason only,
# never the address or the body.
_UNDELIVERED = text(
    "SELECT id, last_error FROM m13_observability.outgoing_email "
    "WHERE state = 'failed' AND id = ANY(CAST(:ids AS uuid[]))"
)
# The header of every link still sealed in the queue, counted: M3 reads the version out of it
# (``installation_value_version``), so this module never parses M3's blob format itself.
_SEALED_HEADS = text(
    "SELECT substring(sealed_link FROM 1 FOR 4) AS head, count(*) AS held "
    "FROM m13_observability.outgoing_email WHERE sealed_link IS NOT NULL GROUP BY 1"
)
# A link sealed again when a rotation lands between its seal and its insert; a third rotation in
# that window is not a race this retries through.
SEAL_ATTEMPTS = 3
_FAILED = text(
    "UPDATE m13_observability.outgoing_email "
    "SET state = 'failed', sealed_link = NULL, attempts = attempts + 1, last_error = :error, "
    "    claimed_at = NULL "
    "WHERE id = :id AND state = 'queued' AND claimed_at = :claimed_at"
)


class _Sealing(Protocol):
    """The two vault operations M13 uses, plus the credential read (fake until Task 18)."""

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes: ...

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes: ...

    async def read_installation_secret_for(self, secret_id: str, purpose: str) -> SecretValue: ...

    # M03 OQ 7 (oaf-api#137): the barrier before a sealed link is persisted, and the sweep's reads.
    async def hold_installation_version(self, conn: AsyncConnection, sealed: bytes) -> bool: ...

    def installation_value_version(self, sealed: bytes) -> int: ...

    async def installation_scan_version(self) -> int: ...

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None: ...


class _Recording(Protocol):
    async def record_installation_audit(
        self, ctx: TenantContext | None, entry: AuditEntry
    ) -> None: ...


class _StoresSecret(Protocol):
    """M3's installation-secret write, for ``configureEmailDelivery``'s credential. Narrowed to
    the one call: this module may hand a credential to M3 and must not be able to list one."""

    async def store_installation_secret(
        self, ctx: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str: ...


class Mailbox(Protocol):
    """Where a settled message actually goes. The installation's own SMTP is a direct call (rule
    8): it is not a tenant-supplied address, so it does not go through M10. ``deliver`` returns
    only once the message was accepted, and raises otherwise (``smtp.SmtpDeliveryError``)."""

    async def deliver(
        self,
        *,
        to: str,
        language: str,
        body: str,
        credential: SecretValue,
        server: SmtpServer,
    ) -> None: ...


class _Defaulting(dict[str, str]):
    """A mapping that leaves an absent placeholder in the text rather than raising.

    ``{link}`` is absent on purpose: it stays in the stored body and is filled at delivery.
    """

    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def _joined_for(ctx: TenantContext) -> AsyncConnection | None:
    """The caller's open connection, but only if it belongs to ``ctx``.

    ``audit.py``'s ``_joined_for`` is this same function for this same reason, and the two are not
    shared only because they refuse with different codes: the audit contract declares
    ``audit.tenant_mismatch`` for a caller that names the wrong tenant, and the email operations
    declare no code for one. Joining the caller's transaction is what keeps a queued message from
    outliving the change that asked for it; it also means this module writes on a connection whose
    scope somebody else set, so the scope and the context handed in must be the same tenant's.

    **An absent binding is a refusal, not a pass.** The adapter publishes a connection on two paths
    and only one of them binds a credential: an untenanted internal call runs in a
    ``no_tenant_transaction`` and binds nothing. Writing a tenant's mail on that connection is not
    something this table could notice afterwards, because it keeps no tenant column — which is
    exactly why the check is here rather than left to the database to refuse.

    No caller can reach the mismatch today: the adapter opens the scope for the tenant it parsed and
    refuses a resolver that answers for another, and the only in-process sender closes its own
    transaction before it asks for mail. Both of those are outside this module, so this is checked
    here rather than assumed here.
    """
    joined = current_connection.get()
    if joined is None:
        return None
    bound = current_tenant_context.get()
    if bound is None or bound.tenant_id != ctx.tenant_id:
        logger.error("a tenanted send was handed a context that is not the open scope's tenant")
        raise ApiError("platform.internal", status=500)
    # The **credential**, not only the tenant. Joining skips ``scoped_transaction``, which is the
    # only thing that asks the database whether a hash is a live credential at all — so a context
    # carrying the right tenant and an unknown hash would otherwise queue mail on the strength of
    # a scope somebody else opened. Compared as secrets, never logged. (``audit.py``'s version
    # compares the tenant alone and has the same gap on its own path; raised separately rather than
    # widened into from here.)
    if bound.credential_hash.get_secret_value() != ctx.credential_hash.get_secret_value():
        logger.error("a tenanted send was handed a context that is not the open scope's credential")
        raise ApiError("platform.internal", status=500)
    return joined


def _joined_untenanted() -> AsyncConnection | None:
    """The caller's open connection, but only when no tenant's scope is bound to it.

    On the listener this operation declares no credential kind, so the adapter refuses anything that
    forwarded one and opens a ``no_tenant_transaction``: a published connection with nothing bound
    is exactly the one to join. **A bound context means the caller holds a credential**, and then
    this is the wrong operation — ``send_email`` is — so joining would write mail inside that
    tenant's transaction, which this table could never show afterwards because it keeps no tenant
    column. Measured in review: without this the untenanted sender did exactly that.
    """
    joined = current_connection.get()
    if joined is None:
        return None
    if current_tenant_context.get() is not None:
        logger.error("the untenanted sender was called inside a tenant's open scope")
        raise ApiError("platform.internal", status=500)
    return joined


def _within_subset(template: str, subset: Any, sender: str) -> None:
    """Refuse a template the sender does not send, queuing nothing (contract section 6).

    ``TenantedEmailTemplate`` and ``UntenantedEmailTemplate`` bind a type checker and nothing at
    run time, and over the listener the request model refuses the mistake with 422 before this
    module is reached — so this is the in-process half, and without it the one operation the
    2026-11-02 amendment split would still exist here, reachable by a caller that passes the wrong
    name. ``platform.internal``, not a ``notify.*`` code, for the reason ``render`` raises it two
    functions below: the types said no and the code arrived anyway, which is a programming error
    rather than a domain outcome, and the contract declares no code for it.
    """
    if template not in get_args(subset):
        # The sender and nothing else: a caller that passed a link token or a credential hash in
        # the template slot would otherwise have it copied into the log by the guard that refused
        # it. ``platform.internal`` carries no detail to the caller either.
        logger.error("sender %s was given a template outside its own subset", sender)
        raise ApiError("platform.internal", status=500)


def render(template: EmailTemplate, language: str, params: Mapping[str, str]) -> str:
    """The template's text with ``params`` substituted, keeping any placeholder not given."""
    text_ = template_text(template, language)
    if text_ is None:
        raise ApiError("platform.internal", status=500)
    without_link = _Defaulting({k: v for k, v in params.items() if k != LINK})
    return text_.format_map(without_link)


def template_text(template: str, language: str) -> str | None:
    """The template file's text, or ``None`` when there is none in that language."""
    if language not in LANGUAGES:
        return None
    path = TEMPLATES / language / f"{template}.txt"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


class QueuedEmail:
    """M13's ``Email`` over Postgres, with the link sealed by M3 and delivery by ``Mailbox``."""

    def __init__(
        self,
        engine: AsyncEngine,
        vault: _Sealing,
        audit: _Recording,
        mailbox: Mailbox,
        *,
        secrets: _StoresSecret | None = None,
    ) -> None:
        self._engine = engine
        self._vault = vault
        self._audit = audit
        self._mailbox = mailbox
        self._secrets = secrets

    # --- the contract -------------------------------------------------------------------------

    async def email_delivery_configured(self) -> bool:
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_CONFIGURED)).one()
        return bool(row.configured)

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        """Queue one tenant-scoped message, or answer ``not_configured`` without queuing.

        **It runs in the caller's tenant scope.** Before the 2026-11-02 split this opened a
        ``no_tenant_transaction`` and ignored ``ctx`` entirely, so a credential the database does
        not know queued mail just the same. Now the write goes through ``scoped_transaction``,
        which asks the database who the credential is and refuses before any statement of ours
        runs — the same door every other tenant write in this process uses (rule 1).

        An internal call has already opened that scope: the adapter sets it from the forwarded
        credential and publishes the connection, so the write **joins** it rather than opening a
        second transaction beside it, exactly as ``PostgresAuditLog`` does. In process there is no
        published connection — M1 closes its own transaction before it asks for mail — so this
        opens one.

        Never raises for "not set up": the configuration is read before the template is rendered,
        and that order is the whole of that promise, because rendering refuses a template this
        phase does not ship.
        """
        _within_subset(template, TenantedEmailTemplate, "send_email")
        joined = _joined_for(ctx)
        if joined is not None:
            return await self._queue(joined, template, to, language, params)
        async with scoped_transaction(self._engine, ctx) as conn:
            return await self._queue(conn, template, to, language, params)

    async def send_untenanted_email(
        self,
        template: UntenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        """Queue one message on a path that forwards no credential: sign-up verification, and
        self-service password reset through ``/v1/auth/*``.

        No tenant reaches this operation, so there is no scope to open: the queue is installation
        scoped. ADR 0020 point 4 forwards the credential hash and the tenant as one pair, so a
        caller holding no credential reaches a callee with no tenant — which is why this is a
        separate operation rather than ``send_email`` with ``ctx=None``, the shape the contract's
        2026-11-02 amendment removed.

        On the listener the adapter has already refused any call that forwarded a credential and
        has opened a ``no_tenant_transaction``, whose connection this joins.
        """
        _within_subset(template, UntenantedEmailTemplate, "send_untenanted_email")
        joined = _joined_untenanted()
        if joined is not None:
            return await self._queue(joined, template, to, language, params)
        async with no_tenant_transaction(self._engine) as conn:
            return await self._queue(conn, template, to, language, params)

    async def _queue(
        self,
        conn: AsyncConnection,
        template: EmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        """What both senders do once the sender's own subset has admitted the template.

        It takes either subset — hence ``EmailTemplate`` — because each sender has already checked
        the one it may send. The connection is the caller's: which transaction it belongs to, and
        therefore which scope the row is written in, is the senders' decision above and not this
        helper's.
        """
        link = params.get(LINK)
        if not bool((await conn.execute(_CONFIGURED)).one().configured):
            return SendResult(status="not_configured")
        body = render(template, language, params)
        # Sealed before the row is written, which is only possible because the id is chosen here:
        # the blob is bound to this message's id, so one lifted onto another message does not open.
        # A refused seal therefore queues nothing at all — there is no row yet to leave behind on a
        # transaction the caller might commit after catching the refusal.
        email_id = uuid.uuid4()
        sealed = None if link is None else await self._sealed_link(conn, email_id, link)
        await conn.execute(
            _QUEUE,
            {
                "id": email_id,
                "template": template,
                "to_address": to,
                "language": language,
                "body": body,
                "sealed": sealed,
            },
        )
        return SendResult(status="queued", email_id=from_uuid(email_id, EMAIL_ID_PREFIX))

    async def _sealed_link(self, conn: AsyncConnection, email_id: uuid.UUID, link: str) -> bytes:
        """The link sealed for this message, under a version that stays active until the row
        commits (M03 OQ 7, oaf-api#137).

        The seal and the insert are two steps, so a rotation can commit between them. M3's barrier,
        run on this transaction, holds ``vault_state`` ``FOR SHARE`` until the row is committed and
        says whether the blob's version is still the active one; a blob sealed just before a
        rotation is sealed again rather than stored. Otherwise the link could be counted by no
        sweep and its version destroyed under it.
        """
        for _attempt in range(SEAL_ATTEMPTS):
            sealed = await self._vault.seal_installation_value(
                SEAL_PURPOSE, str(email_id), SecretBytes(link.encode())
            )
            if await self._vault.hold_installation_version(conn, sealed):
                return sealed
        raise ApiError("vault.rotation_in_progress", status=409)

    async def undelivered_emails(self, ctx: TenantContext, email_ids: list[str]) -> dict[str, str]:
        """Which of ``email_ids`` failed for good, each with its reason word.

        Read on the installation's queue, which keeps no tenant (contract section 1). The caller
        can only name ids its own sends returned, and the answer is the reason word alone, so
        nothing of another tenant's mail can be read through it. An id that is not one of ours
        is left out, not refused: M1 holds ids written before this release as NULL anyway.
        """
        ids: list[str] = []
        for email_id in email_ids:
            try:
                ids.append(str(to_uuid(email_id, EMAIL_ID_PREFIX)))
            except ApiError:
                continue
        if not ids:
            return {}
        async with no_tenant_transaction(self._engine) as conn:
            rows = (await conn.execute(_UNDELIVERED, {"ids": ids})).all()
        return {from_uuid(row.id, EMAIL_ID_PREFIX): failure_reason(row.last_error) for row in rows}

    async def report_sealed_links(self) -> int:
        """M13's sealed-value report (M03 OQ 7, ``report_sealed_values`` owner ``m13``): how many
        queued links are still sealed under each installation-key version. Returns that total.

        The scan version is read **before** the count, so the report covers only versions that
        were already retired when the count began. A link written during the count either holds
        the barrier above (and so is committed before any rotation that could retire its version)
        or was sealed again under the active version. A sent or failed message holds no link, so
        a version is reported clear once the queue has delivered what was sealed under it.
        """
        scanned = await self._vault.installation_scan_version()
        async with no_tenant_transaction(self._engine) as conn:
            rows = (await conn.execute(_SEALED_HEADS)).all()
        counts: dict[int, int] = {}
        for head, held in rows:
            version = self._vault.installation_value_version(bytes(head))
            counts[version] = counts.get(version, 0) + int(held)
        await self._vault.report_sealed_values("m13", counts, scanned_version=scanned)
        return sum(counts.values())

    # --- the operator's settings --------------------------------------------------------------

    async def delivery_settings(self) -> dict[str, Any]:
        """``getEmailDelivery``: whether it is configured and the from address. Never the
        credential, and never the secret's id, which is of no use to a reader."""
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_CONFIGURED)).one()
            recent = (await conn.execute(_FAILED_RECENT)).one()
            last = (await conn.execute(_LAST_FAILED)).one_or_none()
        return {
            "failed_last_day": int(recent.failed),
            "last_failure": None
            if last is None
            else {
                "template": last.template,
                "reason": failure_reason(last.last_error),
                "queued_at": last.created_at,
            },
            "configured": bool(row.configured),
            "from_address": row.from_address,
            "host": row.host,
            "port": row.port,
            "tls": row.tls,
            "last_test_ok": row.last_test_ok,
        }

    async def configure_delivery(
        self,
        ctx: TenantContext,
        secret_id: str | None,
        from_address: str | None = None,
        *,
        host: str | None = None,
        port: int | None = None,
        tls: str | None = None,
        credential: SecretValue | None = None,
    ) -> None:
        """``configureEmailDelivery``: the operator's SMTP server, and the credential to present.

        Exactly one of ``secret_id`` (a secret M3 already holds) and ``credential`` (handed to M3
        here, under purpose ``email_delivery``, and never kept by this module) names it. Every
        setting a delivery needs is required, so ``configured`` is never true for an installation
        that could not send -- the table's own ``CHECK`` says the same. Recorded on the operator
        stream, naming the secret and never its value.
        """
        complete = (
            host is not None
            and HOST.fullmatch(host) is not None
            and port is not None
            and 0 < port < 65536
            and tls in TLS_MODES
            and from_address is not None
            and ADDRESS.fullmatch(from_address) is not None
        )
        if not complete or (secret_id is None) == (credential is None):
            raise ApiError("notify.email_settings_invalid", status=400)
        if tls == "none":
            # Plaintext carries bearer links: admitted only for a host on this install's own
            # networks (loopback, private, link-local), and checked again at every send.
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(plaintext_address, str(host), int(str(port))),
                    timeout=CONFIGURE_LOOKUP_SECONDS,
                )
            except (SmtpDeliveryError, TimeoutError):
                # A name that does not resolve in time is not one this check can vouch for. The
                # reason says why, so the operator is not told the settings are incomplete.
                raise ApiError(
                    "notify.email_settings_invalid",
                    status=400,
                    details={"reason": PLAINTEXT_NOT_PRIVATE},
                ) from None
        if credential is not None:
            if self._secrets is None:
                raise ApiError("vault.unavailable", status=503)
            stored = await self._secrets.store_installation_secret(
                ctx, "smtp", SECRET_PURPOSE, credential
            )
        elif secret_id is not None:
            # A named secret must be one stored for email delivery. Read purpose-bound and
            # dropped: M3 has no purpose check that does not open the value (oaf-api#349).
            await self._delivery_credential(secret_id, status=400)
            stored = secret_id
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(
                _SET_DELIVERY,
                {
                    "configured": True,
                    "secret_id": stored,
                    "from_address": from_address,
                    "host": host,
                    "port": port,
                    "tls": tls,
                },
            )
        await self._record(
            ctx,
            action="email_delivery.configured",
            target_kind="email_delivery",
            target_id=stored,
        )

    async def test_delivery(
        self, ctx: TenantContext, to: str, language: Literal["en", "es"] = "en"
    ) -> bool:
        """``testEmailDelivery``: deliver one message now and record whether it arrived.

        It does not go through the queue. A queued message is delivered by a later pass, so a
        route that queued one could only answer "accepted", and the operator asked whether their
        settings work. Delivering here answers that question, and the recorded ``last_test_ok``
        is what ``getEmailDelivery`` reports afterwards.

        A failure is recorded before it is raised, so the operator's page tells the truth even
        though the call ends in an error.
        """
        async with no_tenant_transaction(self._engine) as conn:
            settings = (await conn.execute(_CONFIGURED)).one()
        if not settings.configured or settings.secret_id is None:
            raise ApiError("notify.email_settings_invalid", status=409)
        credential = await self._delivery_credential(str(settings.secret_id))
        await self._record(
            ctx,
            action="email_delivery.credential_read",
            target_kind="secret",
            target_id=str(settings.secret_id),
        )
        try:
            await self._mailbox.deliver(
                to=to,
                language=language,
                body=TEST_BODY[language],
                credential=credential,
                server=_server(settings),
            )
        except Exception as exc:  # noqa: BLE001 - a sender failure is an answer, not a crash
            reason = type(exc).__name__  # the reason, never the message
            logger.warning("email delivery test failed (%s)", reason)
            await self._set_test_result(ctx, ok=False)
            # The kind of failure (``smtp_connect_failed``, ``smtp_tls_failed``,
            # ``smtp_auth_refused``...), so the operator knows what to fix. A fixed word from
            # ``smtp.py``, never the server's reply or the credential.
            details = {"reason": exc.kind} if isinstance(exc, SmtpDeliveryError) else {}
            raise ApiError("notify.email_delivery_failed", status=502, details=details) from exc
        await self._set_test_result(ctx, ok=True)
        return True

    async def _set_test_result(self, ctx: TenantContext, *, ok: bool) -> None:
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(_SET_TEST, {"ok": ok})
        await self._record(
            ctx,
            action="email_delivery.tested",
            target_kind="email_delivery",
            target_id="ok" if ok else "failed",
        )

    # --- delivery ------------------------------------------------------------------------------

    async def deliver_queued(self) -> int:
        """Send one batch of queued messages -- at most ``DELIVERY_BATCH`` -- oldest first.
        Returns how many were sent, so a sweeper can keep calling while it returns the full batch.

        The delivery credential is read once for the whole pass and its read is audited. A message
        that cannot be sent is retried until ``MAX_ATTEMPTS``, and only then left ``failed`` — in
        both settled cases its sealed link is dropped.
        """
        async with no_tenant_transaction(self._engine) as conn:
            settings = (await conn.execute(_CONFIGURED)).one()
            # Read the configuration before claiming anything. Claiming first held a batch under
            # the lease for an installation that could not send it, so a pass run before delivery
            # was configured stranded those messages for the lease's length.
            if not settings.configured or settings.secret_id is None:
                return 0
            due = (
                await conn.execute(_DUE, {"lease": CLAIM_LEASE_SECONDS, "limit": DELIVERY_BATCH})
            ).all()
        if not due:
            return 0
        server = _server(settings)
        credential = await self._delivery_credential(str(settings.secret_id))
        await self._record(
            None,
            action="email_delivery.credential_read",
            target_kind="secret",
            target_id=str(settings.secret_id),
        )
        sent = 0
        for row in due:
            body = row.body
            if row.sealed_link is not None:
                opened = await self._vault.open_installation_value(
                    SEAL_PURPOSE, str(row.id), bytes(row.sealed_link)
                )
                body = body.replace(
                    LINK_PLACEHOLDER, opened.get_secret_value().decode(errors="replace")
                )
            try:
                await self._mailbox.deliver(
                    to=row.to_address,
                    language=row.language,
                    body=body,
                    credential=credential,
                    server=server,
                )
            except Exception as exc:  # noqa: BLE001 - a sender failure is data, not a crash
                # The reason, never the message: a body carries the opened link at this point.
                reason = type(exc).__name__
                logger.warning("email delivery failed (%s), attempt %d", reason, row.attempts + 1)
                final = row.attempts + 1 >= MAX_ATTEMPTS
                statement = _FAILED if final else _RETRY
                async with no_tenant_transaction(self._engine) as conn:
                    settled = await conn.execute(
                        statement,
                        {"id": row.id, "error": reason, "claimed_at": row.claimed_at},
                    )
                if final and settled.rowcount == 1:
                    # Given up on: said on the operator's stream, so a dropped mail is not silent.
                    # The template and the reason, never the address or the body.
                    await self._record(
                        None,
                        action="email_delivery.failed",
                        target_kind="email",
                        target_id=str(row.id),
                        after={"template": row.template, "reason": failure_reason(reason)},
                    )
                continue
            async with no_tenant_transaction(self._engine) as conn:
                await conn.execute(_SENT, {"id": row.id, "claimed_at": row.claimed_at})
            sent += 1
        return sent

    # --- helpers -------------------------------------------------------------------------------

    async def _delivery_credential(self, secret_id: str, *, status: int = 409) -> SecretValue:
        """The delivery credential, read **bound to purpose** ``email_delivery``.

        The setting names a secret by id, and the sender presents whatever it reads to a server
        the operator chose. Unbound, a row naming any other installation secret would send that
        secret out as an SMTP password; bound, M3 refuses to open it, and that refusal is answered
        as the settings being invalid -- 400 when the operator names it, 409 when a stored row
        does -- rather than as a vault fault.
        """
        try:
            return await self._vault.read_installation_secret_for(secret_id, SECRET_PURPOSE)
        except ApiError as exc:
            if exc.code not in ("vault.service_not_allowed", "vault.secret_not_found"):
                raise
            logger.warning("email delivery names a secret that is not an email credential")
            raise ApiError("notify.email_settings_invalid", status=status) from None

    async def _record(
        self,
        ctx: TenantContext | None,
        *,
        action: str,
        target_kind: str,
        target_id: str,
        after: dict[str, Any] | None = None,
    ) -> None:
        actor = (
            Actor(kind="system", id=SYSTEM_ACTOR)
            if ctx is None
            else Actor(kind=ctx.actor.kind, id=ctx.actor.id)
        )
        await self._audit.record_installation_audit(
            ctx,
            AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=actor,
                source="system" if ctx is None else ctx.source,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=None,
                after=after,
                at=datetime.now(UTC),
                request_id=new_id("req") if ctx is None else ctx.request_id,
            ),
        )


def failure_reason(error: str | None) -> str:
    """The fixed reason word (``smtp_connect_failed``, ``smtp_auth_refused``...) for a stored
    ``last_error``, which holds the error's class name. Anything else is ``smtp_failed``."""
    for kind in _FAILURE_KINDS:
        if kind.__name__ == error:
            return kind.kind
    return SmtpDeliveryError.kind


def _subclasses(cls: type[SmtpDeliveryError]) -> list[type[SmtpDeliveryError]]:
    return [cls, *(k for sub in cls.__subclasses__() for k in _subclasses(sub))]


_FAILURE_KINDS = _subclasses(SmtpDeliveryError)


def _server(settings: Any) -> SmtpServer:
    """The configured row as a ``SmtpServer``. ``configured`` implies every field (the table's
    ``CHECK``), so a row that reached here without one is refused rather than guessed at."""
    if settings.host is None or settings.port is None or settings.from_address is None:
        raise ApiError("notify.email_settings_invalid", status=409)
    return SmtpServer(
        host=settings.host,
        port=int(settings.port),
        tls=settings.tls,
        sender=settings.from_address,
    )


class UnwiredSealing:
    """The vault a process was started without, as a dependency that says so.

    Both processes hand ``QueuedEmail`` their one ``PostgresVault`` when ``build_vault`` built one
    (oaf-api#349); this stands in only when the master-key volume or M3's service login is not
    configured, which ``build_vault`` already logs by name. The internal listener must mount
    **every** declared operation or it does not start, and two of M13's three email operations seal
    their link through M3, so without a vault the sealing dependency refuses rather than leaving
    the contract unmounted.

    Three things this deliberately does not do:

    **It refuses at the send of a link-carrying message, not at construction.** Mail that needs no
    seal still queues: refusing when the module is built would fail every template to cover the
    ones that carry a link.

    **It is not ``not_configured``.** That answer means *the operator has not set email up*, which
    is an ordinary state they are expected to see and act on; *the platform cannot seal a link* is a
    defect in the deployment. Collapsing the two would make a broken installation look merely
    unconfigured, and nobody would ever be told.

    **It does not touch ``email_delivery_configured``**, for the same reason: a caller asking
    whether mail can be sent at all is asking about the operator's settings, not about this.
    """

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        raise ApiError("platform.unavailable", status=503)

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        raise ApiError("platform.unavailable", status=503)

    async def read_installation_secret_for(self, secret_id: str, purpose: str) -> SecretValue:
        raise ApiError("platform.unavailable", status=503)

    async def hold_installation_version(self, conn: AsyncConnection, sealed: bytes) -> bool:
        raise ApiError("platform.unavailable", status=503)

    def installation_value_version(self, sealed: bytes) -> int:
        raise ApiError("platform.unavailable", status=503)

    async def installation_scan_version(self) -> int:
        raise ApiError("platform.unavailable", status=503)

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None:
        raise ApiError("platform.unavailable", status=503)
