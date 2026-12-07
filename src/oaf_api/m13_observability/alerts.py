# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Alert rules and alerts (contract M13 sections 1, 2 ``Alerts``, 3 and 4; oaf-api#37).

**Two halves, two logins.** ``AlertRules`` is the admin's side in the API process (``oaf_app``):
``listAlertRules``, ``createAlertRule``, ``updateAlertRule``, ``deleteAlertRule`` and
``listAlerts``, each behind M1's ``alert.read`` or ``alert_rule.manage``. ``Alerts`` is
``raise_alert`` as the event worker runs it (``oaf_worker``), under the ``job`` credential the
emitter's ``enqueue_event_job`` minted in the event's own tenant, so it matches that tenant's rules
and no one else's (README C30).

**Delivered on ``email`` and ``workflow``.** A rule naming ``webhook`` (phase 5) is refused with
``alert.channel_unavailable`` when it is made or changed, so no rule exists that would silently
send nothing. An email rule's target is a role list; each member holding one of those roles gets
one ``alert`` message in their own language.

**A ``workflow`` rule** (phase 4, oaf-api#64; glue#372) targets one workflow id, which must be
published when the rule is made or its channel or target changed; otherwise the rule is refused
with ``alert.channel_unavailable``. Raising one of its alerts queues an ``alert_workflow`` job in
the alert's own transaction (``oaf.enqueue_alert_job``, which reads the rule and the workflow from
this module's rows). The event worker takes the job with a ``job`` credential bound to the rule
(``oaf.dequeue_alert_job``) and starts the rule's workflow at its live version through M9's
``start_run``, under an idempotency key derived from the alert id, so a retried job starts no
second run. The alert is ``delivered`` once the run exists, or ``not_configured`` when the
workflow is no longer published (stopped since the rule was made).

**De-duplicated per rule and subject for 24 hours.** A raise for the same (rule, condition,
subject kind, subject id) within 24 hours of the last one moves ``last_raised_at``, counts, and
delivers nothing. The match and the write are one transaction under a transaction-scoped advisory
lock on the subject, so two workers raising the same subject at once make one alert.

**Delivery is idempotent.** An alert is ``pending`` until its delivery has run; the mail goes out
after the alert's transaction commits, each message under a key made of the alert id and the
address, so a retried job resends nothing the listener already queued, and a later raise of a
still-``pending`` alert finishes its delivery rather than starting another.

**Default rules for a new workspace** (phase 3, oaf-api#54). When M2 writes
``tenancy.tenant.created``, the event worker creates, under the new tenant's ``job`` credential, one
enabled email rule to its owners and admins for each of ``DEFAULT_CONDITIONS`` (a connection that
needs attention, a passed soft spend limit), so neither alert goes nowhere before an admin has
written a rule. They are ordinary rules: an admin changes or deletes them like any other. A retried
job makes none twice: the check and the insert are one transaction under a per-tenant lock, and a
condition the tenant already has a rule for is left alone.

**Ids and counts only.** Neither table, the event, nor the mail carries a name, an error text, a
path or anything a tenant wrote: the condition, the subject's kind and prefixed id, and the rule
and alert ids. ``details`` on ``raise_alert`` is accepted for the contract's signature and stored
nowhere.
"""

import hashlib
import json
import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol, cast, get_args

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import MemberContact, Role
from oaf_kernel.contracts.m13_observability import AlertCondition, SendResult
from oaf_kernel.db import bind_credential, no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, parse_id, to_uuid
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

__all__ = [
    "ALERT_READ",
    "AlertWorkflowDelivery",
    "ALERT_RULE_MANAGE",
    "Alert",
    "AlertMail",
    "AlertPage",
    "AlertRule",
    "AlertRuleCreate",
    "AlertRulePage",
    "AlertRuleUpdate",
    "AlertRules",
    "Alerts",
    "DEFAULT_CONDITIONS",
    "DEFAULT_TARGET",
    "DefaultAlertRules",
    "CONDITION_TEXT",
    "SUBJECT_KIND_TEXT",
    "PostgresAlerts",
    "alert_mail_key",
    "alert_run_key",
]

logger = logging.getLogger(__name__)

ALERT_READ = "alert.read"
ALERT_RULE_MANAGE = "alert_rule.manage"

Channel = Literal["email", "webhook", "workflow"]
#: The channels delivered (contract M13 section 8): email since phase 2, workflow since phase 4.
AVAILABLE_CHANNELS: frozenset[str] = frozenset({"email", "workflow"})
#: The kind of thing each condition is about (contract M13 section 4 and the rule filter's list:
#: "a workflow, watcher, connection or provider id").
SubjectKind = Literal["workflow", "watcher", "connection", "provider"]
KIND_OF: dict[str, SubjectKind] = {
    "workflow_failed": "workflow",
    "watcher_stopped": "watcher",
    "connection_needs_attention": "connection",
    "soft_spend_limit_passed": "provider",
}
#: Each kind's generated-id prefix, from the contracts: ``wf_`` (M8), ``trg_`` (M11: a watcher is
#: a trigger), ``conn_`` (M5), ``prv_`` (M4). A subject or a filter is exactly ``<prefix>_`` and
#: 32 lowercase hex digits (``oaf_kernel.ids``); the tables check the same.
PREFIX_OF: dict[str, str] = {
    "workflow": "wf",
    "watcher": "trg",
    "connection": "conn",
    "provider": "prv",
}
#: The ``alert`` template's words for each condition, per language. Fixed text, never a tenant's.
CONDITION_TEXT: dict[str, dict[str, str]] = {
    "en": {
        "workflow_failed": "A workflow run failed",
        "watcher_stopped": "A watcher stopped",
        "connection_needs_attention": "A connection needs attention",
        "soft_spend_limit_passed": "A spending limit was passed",
    },
    "es": {
        "workflow_failed": "Falló una ejecución de un flujo de trabajo",
        "watcher_stopped": "Un observador se detuvo",
        "connection_needs_attention": "Una conexión necesita atención",
        "soft_spend_limit_passed": "Se superó un límite de gasto",
    },
}
#: The ``alert`` template's words for each subject kind, per language: the "What" line names the
#: kind a reader knows, never the stored identifier. Fixed text, never a tenant's.
SUBJECT_KIND_TEXT: dict[str, dict[str, str]] = {
    "en": {
        "workflow": "Workflow",
        "watcher": "Watcher",
        "connection": "Connection",
        "provider": "Provider",
    },
    "es": {
        "workflow": "Flujo de trabajo",
        "watcher": "Observador",
        "connection": "Conexión",
        "provider": "Proveedor",
    },
}
#: The ``alert`` template's placeholders, in every language, and the only parameters passed.
ALERT_PARAMS = frozenset({"condition", "subject_kind", "subject_id", "alert_id"})


#: The conditions a new workspace gets a rule for, and who that rule mails (the phase 3 plan, Task
#: 10). Workflow and watcher alerts are left to the admin: phase 2 shipped them without defaults.
DEFAULT_CONDITIONS: tuple[AlertCondition, ...] = (
    "connection_needs_attention",
    "soft_spend_limit_passed",
)
DEFAULT_TARGET: tuple[Role, ...] = ("owner", "admin")


def _invalid(field: str) -> ApiError:
    return ApiError("request.validation", status=400, details={"field": field})


# --- the public documents --------------------------------------------------------------------


class AlertRule(BaseModel):
    """One alert rule: when ``condition`` happens (to ``filter``, if set), send on ``channel`` to
    ``target``."""

    id: str
    condition: AlertCondition
    filter: str | None
    channel: Channel
    target: list[str]
    enabled: bool
    created_at: AwareDatetime
    updated_at: AwareDatetime


class AlertRuleCreate(BaseModel):
    """``createAlertRule``'s body. ``target`` is a role list for ``email``."""

    model_config = ConfigDict(extra="forbid")

    condition: AlertCondition
    filter: str | None = Field(default=None, max_length=73)
    channel: Channel
    target: list[str] = Field(min_length=1, max_length=6)


class AlertRuleUpdate(BaseModel):
    """``updateAlertRule``'s body: only the fields sent change."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    channel: Channel | None = None
    target: list[str] | None = Field(default=None, min_length=1, max_length=6)
    filter: str | None = Field(default=None, max_length=73)


class Alert(BaseModel):
    """One raised alert: which rule matched, on which subject, when, and whether it was sent."""

    id: str
    rule_id: str
    condition: AlertCondition
    subject_kind: str
    subject_id: str
    raised_at: AwareDatetime
    last_raised_at: AwareDatetime
    times_raised: int
    delivery_state: Literal["pending", "delivered", "not_configured", "no_recipient"]


class AlertRulePage(Page[AlertRule]):
    """``listAlertRules``'s response (named for the schema-name rule, as ``AuditRecordPage``)."""

    model_config = ConfigDict(title="AlertRulePage")


class AlertPage(Page[Alert]):
    """``listAlerts``'s response."""

    model_config = ConfigDict(title="AlertPage")


# --- the admin's side (oaf_app) --------------------------------------------------------------


class Authorizes(Protocol):
    async def authorize(self, ctx: TenantContext, action: str) -> None: ...


class PublishedWorkflows(Protocol):
    """M8's ``current_published`` under the caller's credential."""

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> Any: ...


_RULE_COLUMNS = "id, seq, condition, filter, channel, target, enabled, created_at, updated_at"
_ALERT_COLUMNS = (
    "id, seq, rule_id, condition, subject_kind, subject_id, raised_at, last_raised_at, "
    "times_raised, delivery_state"
)
_INSERT_RULE = text(
    "INSERT INTO m13_observability.alert_rules (tenant_id, condition, filter, channel, target) "
    f"VALUES (:tenant, :condition, :filter, :channel, :target) RETURNING {_RULE_COLUMNS}"
)
_RULE_PAIR = text("SELECT channel, target FROM m13_observability.alert_rules WHERE id = :id")
_DELETE_RULE = text("DELETE FROM m13_observability.alert_rules WHERE id = :id RETURNING id")
_OUTBOX = text(
    "INSERT INTO m13_observability.outbox (tenant_id, type, actor_kind, actor_id, payload) "
    "VALUES (:tenant, :type, :actor_kind, :actor_id, CAST(:payload AS jsonb))"
)


def _rule_of(row: Any) -> AlertRule:
    return AlertRule(
        id=from_uuid(row.id, "alr"),
        condition=row.condition,
        filter=row.filter,
        channel=row.channel,
        target=list(row.target),
        enabled=row.enabled,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _alert_of(row: Any) -> Alert:
    return Alert(
        id=from_uuid(row.id, "alt"),
        rule_id=from_uuid(row.rule_id, "alr"),
        condition=row.condition,
        subject_kind=row.subject_kind,
        subject_id=row.subject_id,
        raised_at=row.raised_at,
        last_raised_at=row.last_raised_at,
        times_raised=row.times_raised,
        delivery_state=row.delivery_state,
    )


def _check_target(channel: str, target: Sequence[str]) -> list[str]:
    """The channel first, then its target: an unavailable channel is refused whatever it names.
    A workflow target is one ``wf_`` id; whether it is published is ``_check_workflow``'s."""
    if channel not in AVAILABLE_CHANNELS:
        raise ApiError("alert.channel_unavailable", status=400)
    if channel == "workflow":
        if len(target) != 1:
            raise _invalid("target")
        try:
            parse_id(target[0], "wf")
        except ApiError:
            raise _invalid("target") from None
        return [target[0]]
    roles = set(get_args(Role))
    if any(t not in roles for t in target):
        raise _invalid("target")
    return list(dict.fromkeys(target))


def _is_subject(condition: str, kind: str, value: str) -> bool:
    """Whether ``value`` is a generated id of ``kind``, the kind ``condition`` is about."""
    if KIND_OF.get(condition) != kind:
        return False
    try:
        parse_id(value, PREFIX_OF[kind])
    except ApiError:
        return False
    return True


def _check_filter(condition: str, value: str | None) -> str | None:
    if value is not None and not _is_subject(condition, KIND_OF[condition], value):
        raise _invalid("filter")
    return value


async def _event(
    conn: AsyncConnection, ctx: TenantContext, type_: str, payload: dict[str, Any]
) -> None:
    await conn.execute(
        _OUTBOX,
        {
            "tenant": to_uuid(ctx.tenant_id, "ten"),
            "type": type_,
            "actor_kind": ctx.actor.kind,
            "actor_id": ctx.actor.id,
            "payload": json.dumps(payload),
        },
    )


def _keyset(params: PageParams, ctx: TenantContext) -> int | None:
    if params.cursor is None:
        return None
    seq = decode_cursor(params.cursor, ctx).get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise ApiError("request.bad_cursor", status=400)
    return seq


class AlertRules:
    """The admin routes' service over the API's login."""

    def __init__(
        self,
        engine: AsyncEngine,
        authorizer: Authorizes,
        workflows: PublishedWorkflows | None = None,
    ) -> None:
        self._engine = engine
        self._authorizer = authorizer
        self._workflows = workflows

    async def _check_workflow(self, ctx: TenantContext, channel: str, target: list[str]) -> None:
        """A workflow rule names a workflow M8 answers as published now, read under the caller's
        credential; anything else (draft, stopped, absent, another tenant's) is the channel being
        unavailable for that target. Without M8 in this process no workflow rule is accepted."""
        if channel != "workflow":
            return
        if self._workflows is None:
            raise ApiError("alert.channel_unavailable", status=400)
        try:
            await self._workflows.current_published(ctx, target[0])
        except ApiError as exc:
            if exc.code in ("workflow.not_published", "workflow.not_found"):
                raise ApiError("alert.channel_unavailable", status=400) from None
            raise

    async def list_rules(self, ctx: TenantContext, params: PageParams) -> Page[AlertRule]:
        await self._authorizer.authorize(ctx, ALERT_READ)
        rows = await self._page(ctx, params, "alert_rules", _RULE_COLUMNS, {})
        return self._paged(ctx, params, rows, _rule_of)

    async def list_alerts(
        self, ctx: TenantContext, params: PageParams, condition: str | None = None
    ) -> Page[Alert]:
        await self._authorizer.authorize(ctx, ALERT_READ)
        if condition is not None and condition not in get_args(AlertCondition):
            raise _invalid("condition")
        where = {} if condition is None else {"condition": condition}
        rows = await self._page(ctx, params, "alerts", _ALERT_COLUMNS, where)
        return self._paged(ctx, params, rows, _alert_of)

    async def _page(
        self,
        ctx: TenantContext,
        params: PageParams,
        table: str,
        columns: str,
        where: dict[str, str],
    ) -> list[Any]:
        after = _keyset(params, ctx)
        clauses = [f"{k} = :{k}" for k in where]
        if after is not None:
            clauses.append("seq < :after")
        sql = f"SELECT {columns} FROM m13_observability.{table}"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY seq DESC LIMIT :n"
        async with scoped_transaction(self._engine, ctx) as conn:
            result = await conn.execute(text(sql), {**where, "after": after, "n": params.limit + 1})
            return list(result.all())

    @staticmethod
    def _paged[T](ctx: TenantContext, params: PageParams, rows: list[Any], of: Any) -> Page[T]:
        more = len(rows) > params.limit
        rows = rows[: params.limit]
        cursor = encode_cursor({"seq": int(rows[-1].seq)}, ctx) if more and rows else None
        return Page[T](items=[of(r) for r in rows], next_cursor=cursor)

    async def create_rule(self, ctx: TenantContext, body: AlertRuleCreate) -> AlertRule:
        await self._authorizer.authorize(ctx, ALERT_RULE_MANAGE)
        target = _check_target(body.channel, body.target)
        filter_ = _check_filter(body.condition, body.filter)
        await self._check_workflow(ctx, body.channel, target)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    _INSERT_RULE,
                    {
                        "tenant": to_uuid(ctx.tenant_id, "ten"),
                        "condition": body.condition,
                        "filter": filter_,
                        "channel": body.channel,
                        "target": target,
                    },
                )
            ).one()
            rule = _rule_of(row)
            await _event(
                conn,
                ctx,
                "observability.alert_rule.changed",
                {"alert_rule_id": rule.id, "change": "created"},
            )
        return rule

    async def update_rule(
        self, ctx: TenantContext, rule_id: str, body: AlertRuleUpdate
    ) -> AlertRule:
        """Only the fields sent change, in one ``UPDATE``, so two edits of different fields do not
        overwrite each other. Each field is checked on its own: the channel is available, the
        target is roles, and the filter is an id of the rule's own kind (the table's check, since
        the condition is the row's and never changes)."""
        await self._authorizer.authorize(ctx, ALERT_RULE_MANAGE)
        key = self._rule_key(rule_id)
        sent = body.model_fields_set
        values: dict[str, Any] = {}
        if "enabled" in sent and body.enabled is not None:
            values["enabled"] = body.enabled
        new_channel = body.channel if "channel" in sent else None
        new_target = body.target if "target" in sent else None
        if new_channel is not None or new_target is not None:
            # The channel and the target are checked as the pair the row will hold.
            if new_channel is not None and new_channel not in AVAILABLE_CHANNELS:
                raise ApiError("alert.channel_unavailable", status=400)
            current = await self._current_pair(ctx, key)
            channel = new_channel if new_channel is not None else current[0]
            target = new_target if new_target is not None else current[1]
            checked = _check_target(channel, target)
            await self._check_workflow(ctx, channel, checked)
            if new_channel is not None:
                values["channel"] = new_channel
            if new_target is not None or new_channel is not None:
                values["target"] = checked
        if "filter" in sent:
            if body.filter is not None and not any(
                _is_subject(c, k, body.filter) for c, k in KIND_OF.items()
            ):
                raise _invalid("filter")
            values["filter"] = body.filter
        columns = [f"{column} = :{column}" for column in values]
        assignments = ", ".join([*columns, "updated_at = now()"])
        statement = text(
            f"UPDATE m13_observability.alert_rules SET {assignments} "
            f"WHERE id = :id RETURNING {_RULE_COLUMNS}"
        )
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = (await conn.execute(statement, {**values, "id": key})).one_or_none()
                if row is None:
                    raise ApiError("alert.rule_not_found", status=404)
                rule = _rule_of(row)
                await _event(
                    conn,
                    ctx,
                    "observability.alert_rule.changed",
                    {"alert_rule_id": rule.id, "change": "updated"},
                )
        except IntegrityError as exc:
            # The one check a field can fail only against the row: a filter of another kind.
            if getattr(exc.orig, "sqlstate", None) == "23514":
                raise _invalid("filter") from None
            raise
        return rule

    async def delete_rule(self, ctx: TenantContext, rule_id: str) -> None:
        await self._authorizer.authorize(ctx, ALERT_RULE_MANAGE)
        key = self._rule_key(rule_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            if (await conn.execute(_DELETE_RULE, {"id": key})).one_or_none() is None:
                raise ApiError("alert.rule_not_found", status=404)
            await _event(
                conn,
                ctx,
                "observability.alert_rule.changed",
                {"alert_rule_id": rule_id, "change": "deleted"},
            )

    async def _current_pair(self, ctx: TenantContext, key: uuid.UUID) -> tuple[str, list[str]]:
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_RULE_PAIR, {"id": key})).one_or_none()
        if row is None:
            raise ApiError("alert.rule_not_found", status=404)
        return str(row.channel), list(row.target)

    @staticmethod
    def _rule_key(rule_id: str) -> uuid.UUID:
        try:
            return to_uuid(rule_id, "alr")
        except ApiError:
            # A malformed id names no rule of this tenant: the same answer as an absent one.
            raise ApiError("alert.rule_not_found", status=404) from None


# --- raising (oaf_worker, under the job credential) ------------------------------------------


class Members(Protocol):
    """M1's ``list_members_with_role`` under the job credential."""

    async def list_members_with_role(
        self, ctx: TenantContext, roles: list[Role]
    ) -> Sequence[MemberContact]: ...


class AlertMail(Protocol):
    """M13's ``send_email`` with the ``alert`` template, under ``key`` for idempotency."""

    async def send_alert(
        self,
        ctx: TenantContext,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
        key: str,
    ) -> SendResult: ...


class Alerts(Protocol):
    async def raise_alert(
        self,
        ctx: TenantContext,
        condition: AlertCondition,
        subject_kind: str,
        subject_id: str,
        details: dict[str, str],
    ) -> None: ...


@dataclass(frozen=True)
class _Due:
    alert_id: uuid.UUID
    rule_id: uuid.UUID
    rule_target: list[str]
    condition: str
    subject_kind: str
    subject_id: str


_LOCK = text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))")
_MATCHING_RULES = text(
    "SELECT id, channel, target FROM m13_observability.alert_rules "
    "WHERE condition = :condition AND enabled AND (filter IS NULL OR filter = :subject) "
    "ORDER BY seq"
)
_SEEN = text(
    "SELECT a.id, a.delivery_state FROM m13_observability.alert_events v "
    "JOIN m13_observability.alerts a ON a.tenant_id = v.tenant_id AND a.id = v.alert_id "
    "WHERE v.rule_id = :rule AND v.event_id = :event"
)
_MARK_SEEN = text(
    "INSERT INTO m13_observability.alert_events (tenant_id, rule_id, event_id, alert_id) "
    "VALUES (:tenant, :rule, :event, :alert)"
)
_RECENT = text(
    "SELECT id, delivery_state FROM m13_observability.alerts "
    "WHERE rule_id = :rule AND condition = :condition AND subject_kind = :kind "
    "AND subject_id = :subject AND last_raised_at > now() - interval '24 hours' "
    "ORDER BY last_raised_at DESC LIMIT 1"
)
_REPEAT = text(
    "UPDATE m13_observability.alerts SET last_raised_at = now(), "
    "times_raised = times_raised + 1 WHERE id = :id"
)
_INSERT_ALERT = text(
    "INSERT INTO m13_observability.alerts "
    "(tenant_id, rule_id, condition, subject_kind, subject_id) "
    "VALUES (:tenant, :rule, :condition, :kind, :subject) RETURNING id"
)
_SETTLE = text(
    "UPDATE m13_observability.alerts SET delivery_state = :state "
    "WHERE id = :id AND delivery_state = 'pending'"
)
# The alert's workflow job (oaf/0031, m13_observability/0015): the definer reads the tenant, the
# rule and the workflow from the alert's own rows; the caller names only the alert.
_ENQUEUE_WORKFLOW = text("SELECT oaf.enqueue_alert_job(:alert)")


def alert_mail_key(alert_id: uuid.UUID, to: str) -> str:
    """One message of one alert: the same on every attempt, whichever job delivers it. The address
    is hashed, as the worker's other keys are."""
    digest = hashlib.sha256(to.encode()).hexdigest()[:32]
    return f"{from_uuid(alert_id, 'alt')}:alert:{digest}"


class PostgresAlerts:
    """``Alerts.raise_alert`` over the worker's login, delivering through ``mail``."""

    def __init__(self, engine: AsyncEngine, members: Members, mail: AlertMail) -> None:
        self._engine = engine
        self._members = members
        self._mail = mail

    async def raise_alert(
        self,
        ctx: TenantContext,
        condition: AlertCondition,
        subject_kind: str,
        subject_id: str,
        details: dict[str, str],
        *,
        event_id: uuid.UUID | None = None,
    ) -> None:
        """Match, record, then deliver. ``event_id``, when the raise comes from an event, is
        recorded per rule (``alert_events``), so a retried or re-read event never counts or sends
        again, inside the 24-hour window or after it."""
        del details  # the contract's argument; nothing a tenant wrote is stored or sent
        if condition not in get_args(AlertCondition):
            raise _invalid("condition")
        if not _is_subject(condition, subject_kind, subject_id):
            raise _invalid("subject")
        due = await self._record(ctx, condition, subject_kind, subject_id, event_id)
        for item in due:
            await self._deliver(ctx, item)

    async def _record(
        self,
        ctx: TenantContext,
        condition: str,
        subject_kind: str,
        subject_id: str,
        event_id: uuid.UUID | None,
    ) -> list[_Due]:
        due: list[_Due] = []
        about = (condition, subject_kind, subject_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            lock = f"alert|{ctx.tenant_id}|{condition}|{subject_kind}|{subject_id}"
            await conn.execute(_LOCK, {"key": lock})
            rules = (
                await conn.execute(_MATCHING_RULES, {"condition": condition, "subject": subject_id})
            ).all()
            for rule in rules:
                # A rule whose channel is not delivered this phase cannot exist (refused when made),
                # but one written by a later release and read by this one is passed over.
                if rule.channel not in AVAILABLE_CHANNELS:
                    continue
                tenant = to_uuid(ctx.tenant_id, "ten")
                if event_id is not None:
                    # This rule has acted on this event already, in any window: a retry neither
                    # counts nor sends again; it only finishes a delivery that had not run.
                    seen = (
                        await conn.execute(_SEEN, {"rule": rule.id, "event": event_id})
                    ).one_or_none()
                    if seen is not None:
                        if seen.delivery_state == "pending":
                            due.append(_Due(seen.id, rule.id, list(rule.target), *about))
                        continue
                args = {
                    "rule": rule.id,
                    "condition": condition,
                    "kind": subject_kind,
                    "subject": subject_id,
                }
                recent = (await conn.execute(_RECENT, args)).one_or_none()
                if recent is not None:
                    alert = recent.id
                    await conn.execute(_REPEAT, {"id": alert})
                    if recent.delivery_state == "pending":
                        due.append(_Due(alert, rule.id, list(rule.target), *about))
                else:
                    alert = (
                        await conn.execute(_INSERT_ALERT, {**args, "tenant": tenant})
                    ).scalar_one()
                    await _event(
                        conn,
                        ctx,
                        "observability.alert.raised",
                        {
                            "alert_id": from_uuid(alert, "alt"),
                            "rule_id": from_uuid(rule.id, "alr"),
                            "condition": condition,
                            "subject_kind": subject_kind,
                            "subject_id": subject_id,
                            "channel": rule.channel,
                        },
                    )
                    due.append(_Due(alert, rule.id, list(rule.target), *about))
                if event_id is not None:
                    await conn.execute(
                        _MARK_SEEN,
                        {"tenant": tenant, "rule": rule.id, "event": event_id, "alert": alert},
                    )
            # A workflow rule's alert is delivered by its job, queued here in the alert's own
            # transaction: one job per alert however often it is raised or retried.
            mailed: list[_Due] = []
            for item in due:
                if self._channel_of(rules, item) == "workflow":
                    await conn.execute(_ENQUEUE_WORKFLOW, {"alert": item.alert_id})
                else:
                    mailed.append(item)
        return mailed

    @staticmethod
    def _channel_of(rules: Sequence[Any], item: _Due) -> str:
        return next(str(r.channel) for r in rules if r.id == item.rule_id)

    async def _deliver(self, ctx: TenantContext, item: _Due) -> None:
        roles = cast(list[Role], item.rule_target)
        contacts = await self._members.list_members_with_role(ctx, roles)
        by_address: dict[str, MemberContact] = {}
        for contact in contacts:
            by_address.setdefault(contact.email, contact)
        statuses: list[str] = []
        for address in sorted(by_address):
            language: Literal["en", "es"] = "es" if by_address[address].language == "es" else "en"
            params = {
                "condition": CONDITION_TEXT[language][item.condition],
                "subject_kind": SUBJECT_KIND_TEXT[language][item.subject_kind],
                "subject_id": item.subject_id,
                "alert_id": from_uuid(item.alert_id, "alt"),
            }
            result = await self._mail.send_alert(
                ctx, address, language, params, alert_mail_key(item.alert_id, address)
            )
            statuses.append(result.status)
        if not statuses:
            state = "no_recipient"
        elif all(s == "not_configured" for s in statuses):
            state = "not_configured"
        else:
            state = "delivered"
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(_SETTLE, {"id": item.alert_id, "state": state})


# --- default rules for a new workspace (oaf_worker, under the job credential) -------------------

_TENANT_LOCK = text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))")
_HAS_RULE = text(
    "SELECT EXISTS (SELECT 1 FROM m13_observability.alert_rules WHERE condition = :condition)"
)


class DefaultAlertRules:
    """``DEFAULT_CONDITIONS``' rules for the tenant of the job's credential, over the worker's
    login (``GRANT INSERT`` on ``alert_rules``, ``0010_default_alert_rules``). The tenant is the
    credential's, which M2's ``enqueue_event_job`` took from its own event row, so no caller can
    name another workspace."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def ensure(self, ctx: TenantContext) -> list[AlertRule]:
        """Create each default rule the tenant does not have yet; the rules created."""
        if ctx.credential != "job":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        made: list[AlertRule] = []
        tenant = to_uuid(ctx.tenant_id, "ten")
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(_TENANT_LOCK, {"key": f"alert-defaults|{ctx.tenant_id}"})
            for condition in DEFAULT_CONDITIONS:
                if (await conn.execute(_HAS_RULE, {"condition": condition})).scalar_one():
                    continue
                row = (
                    await conn.execute(
                        _INSERT_RULE,
                        {
                            "tenant": tenant,
                            "condition": condition,
                            "filter": None,
                            "channel": "email",
                            "target": list(DEFAULT_TARGET),
                        },
                    )
                ).one()
                rule = _rule_of(row)
                await _event(
                    conn,
                    ctx,
                    "observability.alert_rule.changed",
                    {"alert_rule_id": rule.id, "change": "created"},
                )
                made.append(rule)
        return made


# --- a workflow rule's delivery (oaf_worker, under the job credential bound to the rule) --------


class StartsRuns(Protocol):
    """M8's ``current_published`` and M9's ``start_run``, under the bound job credential."""

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> int: ...

    async def start_run(
        self,
        ctx: TenantContext,
        workflow_id: str,
        version: int,
        run_input: dict[str, Any],
        key: str,
    ) -> None: ...


_DEQUEUE_ALERT_JOB = text(
    "SELECT job_id, job_tenant_id, alert_id, workflow_id, attempts, credential "
    "FROM oaf.dequeue_alert_job()"
)
_FINISH_ALERT_JOB = text("SELECT oaf.finish_alert_job(:job, :ok)")
_ALERT_ABOUT = text(
    "SELECT condition, subject_kind, subject_id, delivery_state "
    "FROM m13_observability.alerts WHERE id = :id"
)
#: What M8 or M9 answer when the rule's workflow is no longer live: the alert is settled
#: ``not_configured``, never retried.
_NOT_LIVE = frozenset({"workflow.not_published", "run.definition_not_published"})


def alert_run_key(alert_id: uuid.UUID) -> str:
    """The one run of one alert: the same on every attempt of its job."""
    return f"{from_uuid(alert_id, 'alt')}:workflow"


class AlertWorkflowDelivery:
    """Takes one ``alert_workflow`` job, starts its rule's workflow, settles the alert."""

    def __init__(self, engine: AsyncEngine, runs: StartsRuns) -> None:
        self._engine = engine
        self._runs = runs

    async def run_once(self) -> int:
        """``1`` when a job was taken, ``0`` when none is due."""
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_DEQUEUE_ALERT_JOB)).one_or_none()
        if row is None:
            return 0
        ctx = TenantContext(
            tenant_id=from_uuid(row.job_tenant_id, "ten"),
            actor=Actor(kind="job", id=from_uuid(row.job_id, "job")),
            credential="job",
            credential_hash=SecretStr(hashlib.sha256(row.credential.encode()).hexdigest()),
            source="system",
            request_id=new_id("req"),
        )
        job, alert_id, workflow = row.job_id, row.alert_id, from_uuid(row.workflow_id, "wf")
        del row  # the bearer value: nothing below needs it
        ok = False
        try:
            with bind_credential(ctx):
                await self._deliver(ctx, alert_id, workflow)
            ok = True
        except Exception as exc:  # noqa: BLE001 -- any failure is a retry, named by type
            logger.warning("alert job %s failed (%s)", ctx.actor.id, type(exc).__name__)
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                outcome = (
                    await conn.execute(_FINISH_ALERT_JOB, {"job": job, "ok": ok})
                ).scalar_one()
        except Exception as exc:  # noqa: BLE001 -- the lease runs out and the job is taken again
            logger.warning("alert job %s could not be finished (%s)", job, type(exc).__name__)
            return 1
        if outcome == "cancelled":
            logger.error("alert job %s cancelled after its last attempt", ctx.actor.id)
        return 1

    async def _deliver(self, ctx: TenantContext, alert_id: uuid.UUID, workflow: str) -> None:
        async with scoped_transaction(self._engine, ctx) as conn:
            about = (await conn.execute(_ALERT_ABOUT, {"id": alert_id})).one_or_none()
        if about is None or about.delivery_state != "pending":
            return  # settled by an earlier attempt, or gone with its rule
        state = "delivered"
        try:
            version = await self._runs.current_published(ctx, workflow)
            await self._runs.start_run(
                ctx,
                workflow,
                version,
                {
                    "alert_id": from_uuid(alert_id, "alt"),
                    "condition": about.condition,
                    "subject_kind": about.subject_kind,
                    "subject_id": about.subject_id,
                },
                alert_run_key(alert_id),
            )
        except ApiError as exc:
            if exc.code not in _NOT_LIVE:
                raise
            state = "not_configured"
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(_SETTLE, {"id": alert_id, "state": state})
