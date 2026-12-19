# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Notification channels and the Mattermost adapter's settings (contract M13 sections 2 and 3,
*Chat adapters and channel verification*; P4S-31, oaf-api#63).

**Channels are a member's own.** ``/v1/me/notification-channels`` admits a ``session`` and nothing
else, and every statement names the caller's own user as well as the tenant the wall already
holds, so another member's channel id answers ``notify.channel_not_found`` exactly as a missing one.

**A code is six digits, ten minutes, five attempts, stored as its hash only** (hex sha-256 over the
channel id and the code). Adding a channel again replaces it: a new row, a new code, the old code
gone with the old row. A wrong code counts an attempt and is ``notify.verification_failed``; the
fifth wrong one ends the code, and a late, spent or ended code is ``notify.verification_expired``.
The attempt is committed before the refusal is raised, so a refused guess still counts. The clock
is the database's: every expiry is compared with ``now()`` where it is stored.

**An unverified channel receives nothing but its own code**, at most three codes per channel
address per hour (whoever asks) and ten per user per hour. The count and the insert are one
transaction under advisory locks on the address and on the user, so two adds at once cannot both
pass a limit; a refused add sends nothing and records nothing. The send happens inside that
transaction, so a code that could not be sent is not counted and leaves no channel behind.

**The Mattermost token is bound to its URL.** ``configureMattermostAdapter`` is M1's
``notification_settings.manage`` (admin), from a ``session`` or ``api_key``. The token is checked
once against ``GET /api/v4/users/me`` at the URL it came with, through ``M10.proxy_fetch``; a
refusal is ``notify.chat_settings_invalid`` and stores nothing. A changed URL needs a new token:
the old token's secret is deleted through M3's ``ChatAdapterSecrets`` door before the new one is
stored (the door's name ``chat_adapter:mattermost`` is unique per tenant), and if storing the new
one fails the settings row is removed too, so the adapter is unconfigured rather than pointing at a
secret that no longer exists. Every later use of the token reads the URL from the same row it read
the secret id from.

**A pending action goes to each recipient with a link of their own** (``notify_pending_action``,
oaf-kernel#231). It admits a ``run`` and nothing else, and only the run that owns the action: M1's
mint (``oaf.mint_approval_link``) compares the run with M9's binding, so a run that does not hold
the action gets no link for anyone and the call answers ``auth.forbidden`` with nothing sent. Every
recipient's link is minted **before** anything is sent. A recipient M1 refuses on their own account
(not an answering role, or the action's creator) is left out; when nobody is left the call is
refused. Each link goes into that recipient's messages and nowhere else, as
``/approve/<action id>#<credential>`` (the credential in the fragment, never the path or query): an
email (``pending_action``, in the recipient's language, when delivery is configured; the link is
sealed in the queue) and a Mattermost message on their **verified** channel, posted under route kind
``chat_delivery`` with the same run credential, to the Mattermost user the code went to. An
unverified channel receives nothing. ``notification_deliveries`` records the action, the recipient
and the channel, never a token, a hash or the text. A chat message that cannot be sent is logged by
action id and skipped; the email and the other recipients are unaffected.

**Telegram** (the installation's bot) is deferred: its routes are not served, and a ``telegram``
channel answers ``notify.channel_kind_unavailable``, the contract's answer while that adapter is
not configured.
"""

import hashlib
import logging
import secrets
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import MemberContact
from oaf_kernel.contracts.m03_vault import SecretMeta, SecretValue
from oaf_kernel.contracts.m13_observability import (
    VERIFICATION_CODE_DIGITS,
    VERIFICATION_CODE_LIFETIME,
    VERIFICATION_CODES_PER_CHANNEL_PER_HOUR,
    VERIFICATION_CODES_PER_USER_PER_HOUR,
    VERIFICATION_MAX_ATTEMPTS,
    ChatChannelKind,
    MattermostAdapter,
    MattermostAdapterIn,
    NotificationChannel,
    SendResult,
    TenantedEmailTemplate,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m13_observability.adapters.mattermost import (
    ChatUnavailable,
    MattermostClient,
    normalise_server_url,
    valid_username,
)

__all__ = [
    "APPROVE_PATH",
    "CHAT_DELIVERY",
    "NOTIFICATION_SETTINGS_MANAGE",
    "ChatSecrets",
    "Notifications",
    "approve_link",
    "code_hash",
    "summary_text",
]

logger = logging.getLogger(__name__)

NOTIFICATION_SETTINGS_MANAGE = "notification_settings.manage"
#: The reason every read of a chat token is audited under (contract M13 section 3).
CHAT_DELIVERY = "chat_delivery"
SCHEMA = "m13_observability"
_SESSION = frozenset({"session"})
_SETTINGS_KINDS = frozenset({"session", "api_key"})
_LIFETIME_S = int(VERIFICATION_CODE_LIFETIME.total_seconds())

_CHANNEL_COLUMNS = "seq, id, kind, address, verified_at, created_at"


class ChatSecrets(Protocol):
    """M3's ``for_module("M13")``: the ``ChatAdapterSecrets`` door, ``use_secret``, and the run's
    read of the chat token for a delivery (``use_chat_adapter_secret``, oaf-kernel#231)."""

    async def create_chat_adapter_secret(
        self, ctx: TenantContext, adapter: Literal["mattermost"], value: SecretValue
    ) -> SecretMeta: ...

    async def delete_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> None: ...

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue: ...

    async def use_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> SecretValue: ...


class Authorizes(Protocol):
    async def authorize(self, ctx: TenantContext, action: str) -> None: ...


class LinkIssuer(Protocol):
    """M1's ``approval_link_issuer("M13", engine)``: the only way a link is minted (P4S-37)."""

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr: ...


class Directory(Protocol):
    """M1's ``describe_users``: a recipient's address and language, members only."""

    async def describe_users(
        self, ctx: TenantContext, user_ids: Sequence[str]
    ) -> list[MemberContact]: ...


class Mail(Protocol):
    """M13's own ``send_email``: queued, with the link sealed, or ``not_configured``."""

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult: ...


#: The UI page a link opens (oaf-ui#99): the action in the path, the credential in the fragment.
APPROVE_PATH = "/approve/"
#: What M13 asks M1 for; M1 caps it at the installation's lifetime and never beyond 24 hours.
LINK_LIFETIME = timedelta(hours=24)
_RUN = frozenset({"run"})

#: A pending action's one line, per action kind and language. Fixed text plus the action's own
#: subject; the orchestrator sends ``pending_action.notify.<kind>`` (oaf-orchestrator#98).
_SUMMARIES: dict[str, dict[str, str]] = {
    "en": {
        "tool_approval": "A run asks for your approval to use a tool: {subject}",
        "workflow_approval": "A workflow is waiting for your approval: {subject}",
        "form": "A workflow is waiting for you to fill in a form: {subject}",
        "assistant_change": "The assistant is waiting for you to confirm a change: {subject}",
        "unknown_outcome": "A run needs you to say what happened: {subject}",
        "host_access": "An agent wants to open a website it found itself: {subject}",
        "": "An action is waiting for your answer: {subject}",
    },
    "es": {
        "tool_approval": "Una ejecución pide tu aprobación para usar una herramienta: {subject}",
        "workflow_approval": "Un flujo de trabajo espera tu aprobación: {subject}",
        "form": "Un flujo de trabajo espera que completes un formulario: {subject}",
        "assistant_change": "El asistente espera que confirmes un cambio: {subject}",
        "unknown_outcome": "Una ejecución necesita que indiques qué pasó: {subject}",
        "host_access": "Un agente quiere abrir un sitio web que encontró por su cuenta: {subject}",
        "": "Una acción espera tu respuesta: {subject}",
    },
}
_SUMMARY_PREFIX = "pending_action.notify."
_MAX_SUBJECT = 200


def summary_text(summary_key: str, language: str, params: dict[str, str]) -> str:
    """The action's line in ``language``. An unknown key gets the generic line rather than the
    key itself; only ``subject`` is read from ``params``, cut to one line of 200 characters."""
    table = _SUMMARIES["es" if language == "es" else "en"]
    kind = (
        summary_key.removeprefix(_SUMMARY_PREFIX) if summary_key.startswith(_SUMMARY_PREFIX) else ""
    )
    subject = " ".join(str(params.get("subject", "")).split())[:_MAX_SUBJECT]
    return table.get(kind, table[""]).format(subject=subject).rstrip(": ").rstrip()


def approve_link(ui_origin: str | None, pending_action_id: str, credential: SecretStr) -> str:
    """``<ui origin>/approve/<action id>#<credential>``: the credential only in the fragment,
    which a browser never sends to a server. Relative when no UI origin is known."""
    base = "" if not ui_origin else ui_origin.rstrip("/")
    return f"{base}{APPROVE_PATH}{pending_action_id}#{credential.get_secret_value()}"


def code_hash(channel: uuid.UUID, code: str) -> str:
    """What a channel row keeps of its code: hex sha-256 over the channel id and the code."""
    return hashlib.sha256(f"{channel}:{code}".encode()).hexdigest()


def _code() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(VERIFICATION_CODE_DIGITS))


def _admit(ctx: TenantContext, kinds: frozenset[str]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


def _channel_of(row: Any) -> NotificationChannel:
    return NotificationChannel(
        id=from_uuid(row.id, "nch"),
        kind=row.kind,
        address=row.address,
        verified_at=row.verified_at,
        created_at=row.created_at,
    )


def _not_found() -> ApiError:
    return ApiError("notify.channel_not_found", status=404)


def _action_uuid(pending_action_id: str) -> uuid.UUID:
    """The action's uuid; M1 has already minted a link for it, so the id is well formed."""
    return uuid.UUID(hex=pending_action_id.rpartition("_")[2])


def _channel_uuid(channel_id: str) -> uuid.UUID:
    try:
        return to_uuid(channel_id, "nch")
    except ApiError:
        raise _not_found() from None


@dataclass(frozen=True)
class _Settings:
    server_url: str
    secret_id: str
    configured_at: datetime
    bot_user_id: str | None = None


def _view(row: _Settings | None) -> MattermostAdapter:
    return MattermostAdapter(
        server_url=None if row is None else row.server_url,
        configured=row is not None,
        configured_at=None if row is None else row.configured_at,
    )


def _code_message(code: str) -> str:
    # Six digits in the text and nothing else that is six digits long, so the recipient (and a
    # test) reads exactly one code. The message is the same in every language on purpose: the
    # channel's owner is the only reader and the code is the whole content.
    return f"OpenAgenticFramework verification code: {code} (valid 10 minutes)"


class Notifications:
    """``NotificationChannels`` and the Mattermost half of ``ChatAdapters`` over ``oaf_app``."""

    def __init__(
        self,
        engine: AsyncEngine,
        authorizer: Authorizes,
        secrets: ChatSecrets | None,
        mattermost: MattermostClient | None,
        *,
        issuer: LinkIssuer | None = None,
        directory: Directory | None = None,
        mail: Mail | None = None,
        ui_origin: str | None = None,
    ) -> None:
        self._engine = engine
        self._authorizer = authorizer
        self._secrets = secrets
        self._mattermost = mattermost
        self._issuer = issuer
        self._directory = directory
        self._mail = mail
        self._ui_origin = ui_origin

    # --- channels ---------------------------------------------------------------------------

    async def list_my_notification_channels(
        self, ctx: TenantContext, params: PageParams
    ) -> Page[NotificationChannel]:
        _admit(ctx, _SESSION)
        after = None if params.cursor is None else decode_cursor(params.cursor, ctx).get("seq")
        if after is not None and not isinstance(after, int):
            raise ApiError("request.bad_cursor", status=400)
        sql = (
            f"SELECT {_CHANNEL_COLUMNS} FROM {SCHEMA}.notification_channels WHERE user_id = :u"
            + ("" if after is None else " AND seq > :after")
            + " ORDER BY seq LIMIT :n"
        )
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(sql),
                    {"u": to_uuid(ctx.actor.id, "usr"), "after": after, "n": params.limit + 1},
                )
            ).all()
        more = len(rows) > params.limit
        rows = rows[: params.limit]
        cursor = encode_cursor({"seq": int(rows[-1].seq)}, ctx) if more and rows else None
        return Page[NotificationChannel](items=[_channel_of(r) for r in rows], next_cursor=cursor)

    async def add_my_notification_channel(
        self, ctx: TenantContext, kind: ChatChannelKind, address: str
    ) -> NotificationChannel:
        _admit(ctx, _SESSION)
        if kind != "mattermost" or self._secrets is None or self._mattermost is None:
            raise ApiError("notify.channel_kind_unavailable", status=400)
        if not isinstance(address, str) or not valid_username(address):
            raise ApiError("request.validation", status=400, details={"field": "address"})
        user = to_uuid(ctx.actor.id, "usr")
        tenant = to_uuid(ctx.tenant_id, "ten")
        async with scoped_transaction(self._engine, ctx) as conn:
            settings = await self._settings(conn)
            if settings is None:
                raise ApiError("notify.channel_kind_unavailable", status=400)
            await self._within_limits(conn, tenant, user, kind, address)
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.notification_channels WHERE user_id = :u "
                    "AND kind = :k AND address = :a"
                ),
                {"u": user, "k": kind, "a": address},
            )
            channel = uuid.uuid4()
            code = _code()
            row = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.notification_channels (id, tenant_id, user_id, "
                        "kind, address, verification_code_hash, verification_expires_at) "
                        "VALUES (:id, :t, :u, :k, :a, :h, now() + make_interval(secs => :life)) "
                        f"RETURNING {_CHANNEL_COLUMNS}"
                    ),
                    {
                        "id": channel,
                        "t": tenant,
                        "u": user,
                        "k": kind,
                        "a": address,
                        "h": code_hash(channel, code),
                        "life": _LIFETIME_S,
                    },
                )
            ).one()
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.verification_sends (tenant_id, user_id, kind, address) "
                    "VALUES (:t, :u, :k, :a)"
                ),
                {"t": tenant, "u": user, "k": kind, "a": address},
            )
            # Inside the transaction: a code that could not be sent leaves no row and no count.
            chat_user = await self._send(ctx, settings, address, _code_message(code))
            # The account the code went to: a verified channel delivers to it and to no other.
            await conn.execute(
                text(f"UPDATE {SCHEMA}.notification_channels SET chat_user_id = :c WHERE id = :id"),
                {"c": chat_user, "id": channel},
            )
        return _channel_of(row)

    async def _within_limits(
        self, conn: AsyncConnection, tenant: uuid.UUID, user: uuid.UUID, kind: str, address: str
    ) -> None:
        """The two hourly limits, under advisory locks on the address and on the user, taken in
        that order by every caller. A Mattermost address is a username on the tenant's own
        server, so its count is the tenant's."""
        for key in (f"nch-address:{tenant}:{kind}:{address}", f"nch-user:{tenant}:{user}"):
            await conn.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": key}
            )
        counts = (
            await conn.execute(
                text(
                    "SELECT count(*) FILTER (WHERE kind = :k AND address = :a) AS for_address, "
                    "count(*) FILTER (WHERE user_id = :u) AS for_user "
                    f"FROM {SCHEMA}.verification_sends "
                    "WHERE sent_at > now() - interval '1 hour' "
                    "AND ((kind = :k AND address = :a) OR user_id = :u)"
                ),
                {"k": kind, "a": address, "u": user},
            )
        ).one()
        if (
            counts.for_address >= VERIFICATION_CODES_PER_CHANNEL_PER_HOUR
            or counts.for_user >= VERIFICATION_CODES_PER_USER_PER_HOUR
        ):
            raise ApiError("notify.verification_rate_limited", status=429)

    async def remove_my_notification_channel(self, ctx: TenantContext, channel_id: str) -> None:
        _admit(ctx, _SESSION)
        channel = _channel_uuid(channel_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            gone = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.notification_channels "
                        "WHERE id = :id AND user_id = :u RETURNING id"
                    ),
                    {"id": channel, "u": to_uuid(ctx.actor.id, "usr")},
                )
            ).first()
        if gone is None:
            raise _not_found()

    async def verify_my_notification_channel(
        self, ctx: TenantContext, channel_id: str, code: str
    ) -> NotificationChannel:
        _admit(ctx, _SESSION)
        channel = _channel_uuid(channel_id)
        refusal: ApiError | None = None
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT verification_code_hash AS hash, verification_attempts AS tries, "
                        "verification_expires_at AS expires "
                        f"FROM {SCHEMA}.notification_channels "
                        "WHERE id = :id AND user_id = :u FOR UPDATE"
                    ),
                    {"id": channel, "u": to_uuid(ctx.actor.id, "usr")},
                )
            ).first()
            if row is None:
                raise _not_found()
            # The clock read after the lock is held, not the transaction's start: a verify that
            # waited on the row past the expiry is late.
            late = row.expires is None or bool(
                (
                    await conn.execute(
                        text("SELECT CAST(:e AS timestamptz) <= clock_timestamp()"),
                        {"e": row.expires},
                    )
                ).scalar_one()
            )
            if row.hash is None or late or row.tries >= VERIFICATION_MAX_ATTEMPTS:
                raise ApiError("notify.verification_expired", status=410)
            given = code if isinstance(code, str) else ""
            if not secrets.compare_digest(code_hash(channel, given), row.hash):
                tries = row.tries + 1
                ended = tries >= VERIFICATION_MAX_ATTEMPTS
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.notification_channels SET verification_attempts = :n"
                        + (
                            ", verification_code_hash = NULL, verification_expires_at = NULL"
                            if ended
                            else ""
                        )
                        + " WHERE id = :id"
                    ),
                    {"n": tries, "id": channel},
                )
                # Committed with the attempt, raised after: a refused guess still counts.
                refusal = (
                    ApiError("notify.verification_expired", status=410)
                    if ended
                    else ApiError("notify.verification_failed", status=400)
                )
            else:
                verified = (
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.notification_channels SET verified_at = now(), "
                            "verification_code_hash = NULL, verification_expires_at = NULL "
                            f"WHERE id = :id RETURNING {_CHANNEL_COLUMNS}"
                        ),
                        {"id": channel},
                    )
                ).one()
        if refusal is not None:
            raise refusal
        return _channel_of(verified)

    # --- the Mattermost adapter's settings ------------------------------------------------------

    async def get_mattermost_adapter(self, ctx: TenantContext) -> MattermostAdapter:
        _admit(ctx, _SETTINGS_KINDS)
        await self._authorizer.authorize(ctx, NOTIFICATION_SETTINGS_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            return _view(await self._settings(conn))

    async def configure_mattermost_adapter(
        self, ctx: TenantContext, body: MattermostAdapterIn
    ) -> MattermostAdapter:
        _admit(ctx, _SETTINGS_KINDS)
        await self._authorizer.authorize(ctx, NOTIFICATION_SETTINGS_MANAGE)
        if not body.server_url.strip().lower().startswith("https://"):
            # A bot token never crosses the network in clear: https only, no setting to relax it.
            raise ApiError("request.validation", status=400, details={"field": "server_url"})
        url = normalise_server_url(body.server_url)
        if url is None:
            raise ApiError("notify.chat_settings_invalid", status=400)
        async with scoped_transaction(self._engine, ctx) as conn:
            current = await self._settings(conn)
        if body.bot_token is None:
            # A token may be left out only when the URL is unchanged: it is bound to its URL.
            if current is None or current.server_url != url:
                raise ApiError("notify.chat_settings_invalid", status=400)
            return _view(current)
        if self._secrets is None or self._mattermost is None:
            raise ApiError("platform.unavailable", status=503)
        token = body.bot_token
        try:
            bot_user_id = await self._mattermost.check_token(ctx, url, token)
        except ChatUnavailable:
            raise ApiError("notify.chat_settings_invalid", status=400) from None
        secrets_door = self._secrets
        created: str | None = None
        old_gone = False
        try:
            # One transaction, under a per-tenant lock, from the read of the current row to the
            # write of the new one: two configures cannot interleave their secrets, and the row is
            # written in the transaction that held the lock while the secret was made.
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
                    {"k": f"mattermost-settings:{ctx.tenant_id}"},
                )
                current = await self._settings(conn)
                if current is not None:
                    try:
                        await secrets_door.delete_chat_adapter_secret(ctx, current.secret_id)
                    except ApiError as exc:
                        if exc.code != "vault.secret_not_found":
                            raise
                    old_gone = True
                if current is not None and current.server_url != url:
                    # Another server: a channel verified on the old one names an account there.
                    # Each member verifies again before an approval is posted to them.
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.notification_channels SET verified_at = NULL, "
                            "chat_user_id = NULL WHERE kind = 'mattermost'"
                        )
                    )
                meta = await secrets_door.create_chat_adapter_secret(
                    ctx,
                    "mattermost",
                    SecretValue(
                        kind="api_key", fields={"api_key": SecretStr(token.get_secret_value())}
                    ),
                )
                created = meta.id
                row = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.mattermost_settings (tenant_id, server_url, "
                            "secret_id, configured_by, bot_user_id) "
                            "VALUES (:t, :url, :s, :by, :bot) "
                            "ON CONFLICT (tenant_id) DO UPDATE SET "
                            "server_url = EXCLUDED.server_url, secret_id = EXCLUDED.secret_id, "
                            "configured_by = EXCLUDED.configured_by, configured_at = now(), "
                            "bot_user_id = EXCLUDED.bot_user_id "
                            "RETURNING server_url, secret_id, configured_at"
                        ),
                        {
                            "t": to_uuid(ctx.tenant_id, "ten"),
                            "url": url,
                            "s": meta.id,
                            "by": to_uuid(ctx.actor.id, "usr"),
                            "bot": bot_user_id,
                        },
                    )
                ).one()
        except BaseException:
            # The new secret goes with the row that failed to name it, so no orphan holds the
            # door's name; M3's door also replaces any orphan left by a crash here.
            if created is not None:
                try:
                    await secrets_door.delete_chat_adapter_secret(ctx, created)
                except Exception:  # noqa: BLE001 -- the original failure is the one to raise
                    logger.warning(
                        "mattermost adapter: new secret not removed tenant=%s", ctx.tenant_id
                    )
            if old_gone:
                # The old secret is gone: an unconfigured adapter, never a dangling one.
                async with scoped_transaction(self._engine, ctx) as conn:
                    await conn.execute(text(f"DELETE FROM {SCHEMA}.mattermost_settings"))
            raise
        logger.info("mattermost adapter configured tenant=%s", ctx.tenant_id)
        return _view(_Settings(row.server_url, row.secret_id, row.configured_at))

    # --- delivery -------------------------------------------------------------------------------

    async def _settings(self, conn: AsyncConnection) -> _Settings | None:
        row = (
            await conn.execute(
                text(
                    "SELECT server_url, secret_id, configured_at, bot_user_id "
                    f"FROM {SCHEMA}.mattermost_settings"
                )
            )
        ).first()
        if row is None:
            return None
        return _Settings(row.server_url, row.secret_id, row.configured_at, row.bot_user_id)

    async def _send(
        self, ctx: TenantContext, settings: _Settings, address: str, message: str
    ) -> str:
        """One message to ``address`` with the token of ``settings``, at ``settings``' URL only;
        answers the Mattermost user id it went to."""
        assert self._secrets is not None and self._mattermost is not None
        value = await self._secrets.use_secret(ctx, settings.secret_id, CHAT_DELIVERY)
        token = value.fields.get("api_key")
        if token is None:
            raise ApiError("platform.unavailable", status=503)
        try:
            user = await self._mattermost.send(ctx, settings.server_url, token, address, message)
        except ChatUnavailable:
            raise ApiError("platform.unavailable", status=503) from None
        logger.info("chat code sent kind=mattermost tenant=%s", ctx.tenant_id)
        return user

    # --- notify_pending_action (oaf-kernel#231) -------------------------------------------------

    async def notify_pending_action(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_ids: Sequence[str],
        summary_key: str,
        summary_params: dict[str, str],
    ) -> None:
        """Each recipient's own link in each of their messages (see the module docstring)."""
        if ctx.credential not in _RUN:
            raise ApiError("auth.forbidden", status=403)
        if self._issuer is None:
            raise ApiError("platform.unavailable", status=503)
        recipients = list(dict.fromkeys(recipient_user_ids))
        if not recipients:
            return
        # Every link before any message: a run that does not own the action is refused by M1 for
        # every recipient, and then nothing at all has been sent.
        expires = datetime.now(UTC) + LINK_LIFETIME
        links: dict[str, SecretStr] = {}
        for user in recipients:
            try:
                links[user] = await self._issuer.issue_approval_link(
                    ctx, pending_action_id, user, expires
                )
            except ApiError as refused:
                if refused.code != "auth.forbidden":
                    raise
        if not links:
            raise ApiError("auth.forbidden", status=403)
        if len(links) < len(recipients):
            logger.info(
                "pending action %s: %d recipient(s) may not answer it and get no link",
                pending_action_id,
                len(recipients) - len(links),
            )
        contacts: dict[str, MemberContact] = {}
        if self._directory is not None:
            contacts = {
                c.user_id: c for c in await self._directory.describe_users(ctx, list(links))
            }
        chat = await self._chat_targets(ctx, list(links))
        delivered: list[tuple[str, str]] = []
        for user, credential in links.items():
            contact = contacts.get(user)
            language: Literal["en", "es"] = (
                "es" if contact is not None and contact.language == "es" else "en"
            )
            summary = summary_text(summary_key, language, summary_params)
            link = approve_link(self._ui_origin, pending_action_id, credential)
            if self._mail is not None and contact is not None:
                sent = await self._mail.send_email(
                    ctx,
                    "pending_action",
                    contact.email,
                    language,
                    {"summary": summary, "link": link},
                )
                if sent.status == "queued":
                    delivered.append((user, "email"))
            if chat is not None and user in chat[1]:
                if await self._deliver_chat(ctx, chat[0], chat[1][user], f"{summary}\n{link}"):
                    delivered.append((user, "mattermost"))
        await self._record_deliveries(ctx, pending_action_id, delivered)
        logger.info(
            "pending action %s: %d message(s) sent to %d recipient(s)",
            pending_action_id,
            len(delivered),
            len(links),
        )

    async def _chat_targets(
        self, ctx: TenantContext, users: list[str]
    ) -> tuple[_Settings, dict[str, str]] | None:
        """The adapter and, per recipient, the Mattermost user their **verified** channel's code
        went to. ``None`` when the adapter is not configured or predates the bot id."""
        if self._secrets is None or self._mattermost is None:
            return None
        async with scoped_transaction(self._engine, ctx) as conn:
            settings = await self._settings(conn)
            if settings is None or settings.bot_user_id is None:
                return None
            rows = (
                await conn.execute(
                    text(
                        f"SELECT user_id, chat_user_id FROM {SCHEMA}.notification_channels "
                        "WHERE kind = 'mattermost' AND verified_at IS NOT NULL "
                        "AND chat_user_id IS NOT NULL AND user_id = ANY(:users) ORDER BY seq"
                    ),
                    {"users": [to_uuid(u, "usr") for u in users]},
                )
            ).all()
        targets: dict[str, str] = {}
        for row in rows:
            targets.setdefault(from_uuid(row.user_id, "usr"), row.chat_user_id)
        return settings, targets

    async def _deliver_chat(
        self, ctx: TenantContext, settings: _Settings, chat_user: str, message: str
    ) -> bool:
        """One message under route kind ``chat_delivery``, with the token read under this run;
        a failure is logged and answers ``False``, never raised."""
        assert self._secrets is not None and self._mattermost is not None
        assert settings.bot_user_id is not None
        try:
            value = await self._secrets.use_chat_adapter_secret(ctx, settings.secret_id)
            token = value.fields.get("api_key")
            if token is None:
                raise ChatUnavailable()
            await self._mattermost.deliver(
                ctx, settings.server_url, token, settings.bot_user_id, chat_user, message
            )
        except (ApiError, ChatUnavailable) as failed:
            logger.warning(
                "chat delivery failed kind=mattermost tenant=%s (%s)",
                ctx.tenant_id,
                type(failed).__name__,
            )
            return False
        return True

    async def _record_deliveries(
        self, ctx: TenantContext, pending_action_id: str, delivered: list[tuple[str, str]]
    ) -> None:
        if not delivered:
            return
        action = _action_uuid(pending_action_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            for user, channel in delivered:
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.notification_deliveries "
                        "(tenant_id, pending_action_id, user_id, channel) VALUES (:t, :a, :u, :c)"
                    ),
                    {
                        "t": to_uuid(ctx.tenant_id, "ten"),
                        "a": action,
                        "u": to_uuid(user, "usr"),
                        "c": channel,
                    },
                )
