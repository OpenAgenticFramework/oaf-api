# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``file_link`` and bound ``job`` credentials, as the rest of M1 reads them (oaf-api#27).

Both kinds are minted by definers other modules call -- ``oaf.mint_file_link_credential`` from
M18's ``oaf.redeem_file_link``, ``oaf.mint_bound_job_credential`` from M5's and M11's own paths
(``m01_identity/0026_link_and_bound_job``) -- so nothing here mints. What is here is what runs
under such a credential, inside the caller's ``scoped_transaction``:

* ``current_file_link`` and ``current_job_binding``: what the credential in scope is bound to, read
  through the two self-scoped definers (``oaf_app`` holds no privilege on ``oaf.credentials``).
  ``authorize``'s step 1 decides on them.
* ``spend_bound_job``: the OAuth callback's credential is single use. M1 revokes it when the token
  store completes, in the store's own transaction (so a store that fails and rolls back leaves it
  usable for the retry), or when the callback ends. ``spend_if_single_use`` is the store's form:
  it spends an ``oauth_flow`` credential and leaves every other kind as it is.
* An ``oauth_refresh`` credential (oaf-api#43) is the refresh job's: minted by the refresh dequeue
  bound to the job row, it reaches its one connection and that connection's two secrets.
"""

import re
import uuid
from dataclasses import dataclass
from typing import Any, Literal, cast

from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, ActionSpec, Target, TargetRef
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

Method = Literal["GET", "PUT"]
SourceKind = Literal[
    "oauth_flow",
    "oauth_refresh",
    "webhook_firing",
    "schedule_firing",
    "watcher_poll",
    "email_firing",
    "test_firing",
]
#: The firings whose credential reaches its own trigger's firing actions and nothing else
#: (M01 *Amendments (2026-11-17, oaf-api#420)* items 5 and 6). A watcher poll reaches those too,
#: plus ``secret.use`` on the one secret its scope names.
TRIGGER_FIRINGS = frozenset(
    {"webhook_firing", "schedule_firing", "watcher_poll", "email_firing", "test_firing"}
)

#: M13's delivery of an alert whose channel is a workflow (M01, M08 and M09 *Amendments
#: (2026-11-20, glue#372)*, P4S-40): ``bound_scope`` ``{"alert_rule_id", "workflow_id"}``.
ALERT_RULE = "alert_rule"
#: The ``job_ok`` actions only a binding reaches: a plain job (sweeps, deliveries, event jobs) is
#: refused them, so ``workflow.run`` is never reached by holding a job credential alone.
BOUND_ONLY_ACTIONS = frozenset({"workflow.run"})
#: The operations whose ``workflow.read`` an alert rule's job reaches, on its own workflow only.
ALERT_READ_OPERATIONS = frozenset({"current_published", "get_frozen"})

# The one action each method reaches (R27).
FILE_LINK_ACTION: dict[str, str] = {"GET": "file.read_content", "PUT": "file.write_content"}
# What an OAuth flow's credential reaches, by action: the scope key naming the one secret.
OAUTH_SCOPE: dict[str, str] = {
    "secret.use": "client_secret_id",
    "secret.replace": "connection_secret_id",
}
# What an OAuth refresh job's credential reaches (oaf-api#43): the refresh token and the client
# secret read, the token set replaced, and its one connection used. Never another secret.
REFRESH_SCOPE: dict[str, frozenset[str]] = {
    "secret.use": frozenset({"client_secret_id", "connection_secret_id"}),
    "secret.replace": frozenset({"connection_secret_id"}),
}

_CURRENT_LINK = text("SELECT link_id, file_id, method FROM oaf.current_file_link()")
_JOB_BINDING = text("SELECT source_kind, scope, live FROM oaf.current_job_binding()")
_SPEND = text("SELECT oaf.revoke_current_bound_job_credential()")
# A boundary id: a short prefix and 32 lowercase hex. The prefix is decoration; what names the row
# is the uuid, compared with what the binding recorded, and the target's kind.
_BOUNDARY = re.compile(r"[a-z]{2,5}_([0-9a-f]{32})")


@dataclass(frozen=True)
class FileLink:
    """The one file and method a ``file_link`` credential reaches, and the link it came from."""

    link_id: uuid.UUID
    file_id: uuid.UUID
    method: Method


@dataclass(frozen=True)
class JobBinding:
    """The ``job`` credential in scope as its row says: its source kind (``None`` for a plain job),
    the scope its binding definer answered (``client_secret_id`` and ``connection_secret_id``; or
    ``trigger_id`` and, for a firing, its ``firing_key``, or a watcher poll's ``secret_id``), and
    whether it is live now."""

    source_kind: SourceKind | None
    scope: dict[str, str]
    live: bool


async def current_file_link(conn: AsyncConnection) -> FileLink | None:
    """The link of the live ``file_link`` credential in scope; ``None`` under any other."""
    row = (await conn.execute(_CURRENT_LINK)).first()
    if row is None or row.link_id is None or row.file_id is None:
        return None
    if row.method not in FILE_LINK_ACTION:
        return None
    return FileLink(link_id=row.link_id, file_id=row.file_id, method=cast(Method, row.method))


async def current_job_binding(conn: AsyncConnection) -> JobBinding | None:
    """The ``job`` credential the scope names, live or not; ``None`` when the scope names no job
    row at all. A caller must refuse on ``None`` and on ``live`` false: neither means "plain"."""
    row = (await conn.execute(_JOB_BINDING)).first()
    if row is None:
        return None
    scope: Any = row.scope
    return JobBinding(
        source_kind=cast(SourceKind | None, row.source_kind),
        scope={str(k): str(v) for k, v in (scope or {}).items() if v is not None},
        live=bool(row.live),
    )


async def spend_bound_job(conn: AsyncConnection) -> None:
    """Revoke the bound ``job`` credential in scope, in ``conn``'s transaction. Raises when there is
    none: a caller that thinks it holds one and does not is a defect, not a no-op."""
    await conn.execute(_SPEND)


async def spend_if_single_use(conn: AsyncConnection) -> bool:
    """The token store's half (M05 R28, fix round 3): spend the credential in scope when it is an
    OAuth callback's, in ``conn``'s transaction, which must be the store's own. Any other
    credential is left as it is. True when one was spent."""
    binding = await current_job_binding(conn)
    if binding is None or binding.source_kind != "oauth_flow":
        return False
    await spend_bound_job(conn)
    return True


def ref_uuid(ref: TargetRef) -> uuid.UUID | None:
    """The uuid inside a target's boundary id, or ``None`` for any other shape (which matches
    nothing)."""
    found = _BOUNDARY.fullmatch(ref.id)
    return None if found is None else uuid.UUID(hex=found.group(1))


def file_link_allows(link: FileLink, spec: ActionSpec, target: Target | None) -> bool:
    """One file and one method (R27): never the issuing credential's scope, never another file."""
    return (
        target is not None
        and spec.name == FILE_LINK_ACTION[link.method]
        and target.ref.kind == "file"
        and ref_uuid(target.ref) == link.file_id
    )


def bound_job_allows(binding: JobBinding, spec: ActionSpec, target: Target | None) -> bool:
    """Only what ``bound_scope`` names, never any other ``job_ok`` action (fix round 3).

    An OAuth flow: ``secret.use`` of its client secret and ``secret.replace`` of its connection's
    secret. An OAuth refresh job: ``connection.use`` of its connection, ``secret.use`` of that
    connection's token set and its app's client secret, ``secret.replace`` of the token set. A
    firing (webhook, schedule, email, test button): its trigger's firing actions. A watcher poll:
    those, and ``secret.use`` of the one connection secret its scope names, when it names one
    (oaf-api#421). Side-effect free: the OAuth credential is spent by ``spend_bound_job``, never by
    a decision, so a check first or a failed store leaves it usable.
    """
    if not spec.job_ok or target is None:
        return False
    wanted = ref_uuid(target.ref)
    if wanted is None:
        return False
    if not binding.live:
        return False
    if binding.source_kind == "oauth_flow":
        key = OAUTH_SCOPE.get(spec.name)
        return (
            key is not None
            and target.ref.kind == "secret"
            and binding.scope.get(key) == str(wanted)
        )
    if binding.source_kind == "oauth_refresh":
        if spec.name == "connection.use":
            return target.ref.kind == "connection" and binding.scope.get("connection_id") == str(
                wanted
            )
        keys = REFRESH_SCOPE.get(spec.name, frozenset())
        return target.ref.kind == "secret" and any(
            binding.scope.get(k) == str(wanted) for k in keys
        )
    if binding.source_kind == ALERT_RULE:
        # ``workflow.run`` on the rule's one workflow, and ``workflow.read`` of it only while
        # serving the two reads M9's start makes; no other workflow, action or operation.
        if target.ref.kind != "workflow" or binding.scope.get("workflow_id") != str(wanted):
            return False
        if spec.name == "workflow.run":
            return True
        return spec.name == "workflow.read" and CURRENT_OPERATION.get() in ALERT_READ_OPERATIONS
    if binding.source_kind in TRIGGER_FIRINGS:
        if target.ref.kind == "trigger":
            return binding.scope.get("trigger_id") == str(wanted)
        if binding.source_kind == "watcher_poll" and spec.name == "secret.use":
            return target.ref.kind == "secret" and binding.scope.get("secret_id") == str(wanted)
        return False
    return False
