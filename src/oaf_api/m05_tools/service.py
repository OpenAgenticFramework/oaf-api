# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresConnections``: M5's connections over its own schema (contract M05 sections 2 to 4;
slice 2's S10-1, completed by phase 3 Task 2, oaf-api#42).

Every transaction opens through the kernel's ``scoped_transaction(engine, ctx)``, so the tenant
wall is the database's and not a filter in a handler.

**What this module never holds.** A connection's token lives in M3, written through
``M03.create_secret`` on create and removed through ``M03.delete_secret`` on delete. This service
knows only the handle M3 gave it. The token passes through this process once, inside the
``SecretValue`` handed to M3, and is never written to a row, a log, an audit entry or an error,
and no answer -- public, in-process or internal -- carries it or its handle to a client
(``ConnectionInfo.secret_id`` is the in-process and internal shape, read by M3 to find the
secret and by the broker's route spec; it is a name, not a value).

**Five permissions, and M1 decides each** (``M01.authorize`` over the kernel's M05 actions;
rules 6.1, P3S-3):

* ``connection.read`` -- see a connection's settings (``getConnection``, ``listConnections``); the
  only one the assistant's run is admitted to, for the two list reads (``OPERATION_ACTIONS``).
* ``connection.use`` -- bind it at publish (``check_usable``), and, under a run credential, reach
  it at all: M1 admits a run only for a connection in its recorded ``bound_connection_ids``
  (``run_scope="bound_connection"``), which is what makes ``route_specs`` refuse an unbound one.
  A ``job`` (a watcher poll, R6) holds it too.
* ``connection.manage`` -- create, change, replace the secret of, test and delete.
* ``connection.enters_box`` -- tenant admin: mark a connection as one that enters the box (6.3
  way 3), and only a kind that can (``imap_smtp``).
* ``connection.hosts`` -- change ``secret_hosts`` (R29) or an HTTP kind's ``limits``: **the
  connection's creator or a tenant admin**, which M5 checks on top of M1's answer, so a share of
  the action never widens it.

Read, use, manage and hosts are shareable, so below admin a connection is its creator's until it
is shared (M1 keeps the creator, ``register_resource``, and the shares).

**Where a secret may go** (R29). A connection's secret goes only to its ``secret_hosts``: the
connection test refuses a host outside them before any fetch or secret read
(``connection.host_not_allowed``), and ``route_specs`` names no route whose base URL is outside
them. Every platform-side fetch goes through ``M10.proxy_fetch`` (R18).

**Events** (section 4) are written to ``m05_tools.outbox`` in the change's own transaction (R10),
with the audit entry: ``tools.connection.created``, ``.updated``, ``.deleted``, ``.tested`` and
``.needs_attention``. Payloads carry ids, names and codes, never a value.
"""

import asyncio
import base64
import json
import logging
import re
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, Target, TargetRef
from oaf_kernel.contracts.m03_vault import SecretMeta, SecretValue
from oaf_kernel.contracts.m05_tools import ACTIONS as KERNEL_ACTIONS
from oaf_kernel.contracts.m05_tools import (
    CONNECTION_ASSIGNED_EVENT,
    CONNECTION_UNASSIGNED_EVENT,
    RESTRICTED_CONNECTION_KINDS,
    AssignmentTarget,
    ConnectionAssignment,
    ConnectionInfo,
    MintSpec,
    RouteSpec,
    TokenRefreshOutcome,
    check_repository,
    route_specs_for,
    run_target,
)
from oaf_kernel.contracts.m10_runner import (
    CONNECT_TIMEOUT_S,
    EGRESS_UNREACHABLE,
    FETCH_TIMEOUT_S,
    AllowedRequest,
    EgressFetch,
    OutboundRequest,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.mail_routes import sender_valid
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import BaseModel, SecretStr, ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.import_routes import ImportCandidate, ImportRoutes
from oaf_api.m05_tools.kinds import (
    DEFAULT_KEY_HEADER,
    KindDefinition,
    TemplateDefinition,
    check_base_url,
    check_header_name,
    check_host,
    check_sender,
    url_host,
)
from oaf_api.m05_tools.kinds import KINDS as CATALOGUE
from oaf_api.m05_tools.mail_routes import mail_specs
from oaf_api.m05_tools.types import (
    LIMIT_PATH_PATTERN,
    Connection,
    ConnectionKind,
    ConnectionLimit,
    ConnectionSecret,
    ConnectionSettings,
    ConnectionTest,
    ConnectionUsage,
    CreateConnectionRequest,
    NewConnectionSettings,
    ReplaceConnectionSecretRequest,
    SetupNeeded,
    TargetConnection,
    UpdateConnectionRequest,
)

__all__ = [
    "ACTIONS",
    "NEEDS_ATTENTION_REASONS",
    "ConnectionAudit",
    "ConnectionAuthorizer",
    "ConnectionSecrets",
    "ConnectionSecretUse",
    "PostgresConnections",
    "RunScopes",
    "TargetConnections",
]

logger = logging.getLogger(__name__)

SCHEMA = "m05_tools"
READ = "connection.read"
USE = "connection.use"
MANAGE = "connection.manage"
ENTERS_BOX = "connection.enters_box"
HOSTS = "connection.hosts"

#: M05's actions, registered with M1 by the process that serves this module: the kernel's
#: declarations (P3S-3, C78), the ``connection.*`` ones, ``mcp_server.manage`` (oaf-api#44), and
#: ``oauth_app.manage`` with the two a bound OAuth job credential is admitted for
#: (``secret.use``, ``secret.replace``; oaf-api#43), and ``tool.read`` (oaf-api#66): M18 checks it
#: on a file of owner kind ``openapi_import`` or ``extension_package``, and an action no module of
#: the process declares is refused, so without it no uploaded OpenAPI document could be read.
ACTIONS = tuple(
    a
    for a in KERNEL_ACTIONS
    if a.name.startswith("connection.")
    or a.name
    in (
        "mcp_server.manage",
        "oauth_app.manage",
        "secret.use",
        "secret.replace",
        "tool.read",
        # OpenAgenticFramework#598, B3.
        "openapi_import.manage",
        "api_catalogue.manage",
    )
)

#: Why a connection needs attention (section 4's ``reason_code``), plus M3's ``mint_refused``
#: (``minting.MINT_REFUSED``, the provider refusing to issue a minted token).
NEEDS_ATTENTION_REASONS = frozenset({"revoked", "refresh_failed", "test_failed", "mint_refused"})
#: The out-of-run reason M3 audits a connection test's secret read under (6.3).
TEST_REASON = "connection_test"
#: ``testConnection``'s ``reason_code`` when the service answered the test request with no key as
#: well as with it, so the key was never checked (OpenAgenticFramework#757).
KEY_NOT_CHECKED = "key_not_checked"
#: The longest the credential-bearing test request may hold the connection row: M10's per-hop
#: connect timeout and whole-fetch timeout, and a margin for the internal call around them.
TEST_HOLD_S = CONNECT_TIMEOUT_S + FETCH_TIMEOUT_S + 5

# Credential kinds each operation accepts (M05 section 2's callers table; section 3's for the
# public API). ``run (on-behalf-of)`` on the public reads (R20) is the assistant's (oaf-api#47).
_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_WITH_DELEGATION: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})
#: The two reads the assistant's ``connections.list`` wraps (M05 section 3: ``run (on-behalf-of)``,
#: OpenAgenticFramework#667). ``run`` is that run only: M1 admits a run to ``connection.read`` on
#: behalf of its user, while it serves the operation (``OPERATION_ACTIONS``), and no other run.
_ASSISTED_READ: frozenset[CredentialKind] = _WITH_DELEGATION | {"run"}
_ASSISTED_KINDS: frozenset[CredentialKind] = _PUBLIC | {"run"}
#: Assigning and removing, and ``createConnection``'s ``assign_to`` (OpenAgenticFramework#671 item
#: 7, owner decision 5): a signed-in person, and nothing else.
_PERSON: frozenset[CredentialKind] = frozenset({"session"})
#: The poll's own binding (P4S-30). Read with this module's own query rather than through M01's
#: helper, as M08's alert-rule path reads its binding: a module asks the ``oaf`` definer, it does
#: not import another module's code. ``live`` false and no row are both refusals -- neither means
#: "plain" -- and the scope's ``connection_id`` is the uuid the dequeue copied from the job row.
_WATCHER_BINDING = text(
    "SELECT b.source_kind, b.live, b.scope ->> 'connection_id' AS connection_id "
    "FROM oaf.current_job_binding() b"
)

#: The public reads the assistant's run may serve and the action each checks: the route table M1
#: confines that run by (R12), declared with the registry in ``app.py``.
OPERATION_ACTIONS: dict[str, str] = {"listConnections": READ, "listConnectionKinds": READ}

KINDS_BY_OPERATION: dict[str, frozenset[CredentialKind]] = {
    "list_connection_kinds": _ASSISTED_KINDS,
    "list_connections": _ASSISTED_READ,
    "get": _WITH_DELEGATION,
    "create": _PUBLIC,
    "update": _PUBLIC,
    "replace_secret": _PUBLIC,
    "delete": _PUBLIC,
    "test": _PUBLIC,
    "user_connected": _PUBLIC,
    "get_connection": frozenset({"session", "api_key", "delegation", "run", "job"}),
    # P4S-30: a connector watcher's poll, and nothing else; the kernel declares ``kinds={"job"}``.
    "get_watcher_connection": frozenset({"job"}),
    "check_usable": _WITH_DELEGATION,
    "usable_kinds": _WITH_DELEGATION,
    "check_bindable_on_runner": _WITH_DELEGATION,
    "route_specs": frozenset({"run"}),
    "mint_spec": frozenset({"run"}),
    "report_needs_attention": frozenset({"run", "session", "api_key", "job"}),
    "refresh_access_token": frozenset({"job"}),
    # The broker after a 401 on an ``oauth`` route (amended 2026-11-20, oaf-runner#5).
    "request_token_refresh": frozenset({"run"}),
    # OpenAgenticFramework#671: M03's last check before it releases a restricted connection's
    # value, and the two lists of release 1 (item 8), a person's or a key's.
    "record_first_use": frozenset({"run"}),
    "list_connection_assignments": _PUBLIC,
    "list_target_connections": _PUBLIC,
    # Release 2 (item 7): decided on the kind alone, before the connection or the target is read.
    "assign_connection": _PERSON,
    "unassign_connection": _PERSON,
    "assign_to": _PERSON,
}

_COLUMNS = (
    "id, kind, name, status, secret_id, repository, settings, secret_hosts, enters_box, limits, "
    "allows_imported_operations, last_tested_at, last_used_at, created_by, created_at, "
    "assignment_required"
)
# The columns ``updateConnection`` may set, by request field: fixed names, never caller text.
_UPDATABLE = {
    "name": "name",
    "enters_box": "enters_box",
    "secret_hosts": "secret_hosts",
    "limits": "limits",
    "allows_imported_operations": "allows_imported_operations",
}


class ConnectionSecrets(Protocol):
    """M3's ``Secrets``, the calls this module makes (contract M05 *Depends on*). Named by
    module number rather than by package: the database-access lint reads every name here."""

    async def create_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None = None,
        purpose: Literal["general", "webhook_signing"] = "general",
        bound_ref: str | None = None,
    ) -> SecretMeta: ...

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None: ...


class ConnectionSecretUse(Protocol):
    """M3's ``use_secret`` through ``vault.for_module("M5")``: the 6.3 out-of-run use, audited by
    M3 with its reason (``connection_test``)."""

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue: ...


class ConnectionAuthorizer(Protocol):
    """M1's ``Authorizer``, the seven calls this module makes."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: list[Target]
    ) -> list[Target]: ...

    async def reach(self, ctx: TenantContext, action: str, kind: str) -> frozenset[str] | None: ...

    async def user_may(
        self, ctx: TenantContext, user_id: str, action: str, target: Target
    ) -> bool: ...

    async def run_user_may(self, ctx: TenantContext, action: str, target: Target) -> bool: ...

    async def register_resource(self, ctx: TenantContext, ref: TargetRef) -> None: ...

    async def forget_resource(self, ctx: TenantContext, ref: TargetRef) -> None: ...


class OAuthRefresh(Protocol):
    """``oauth.OAuthService.refresh``: the one call ``refresh_access_token`` hands on."""

    async def refresh(self, ctx: TenantContext, connection_id: str) -> None: ...


class OAuthSetup(Protocol):
    """``oauth.OAuthService.setup_needed``: per OAuth kind, what the install still needs."""

    async def setup_needed(self, ctx: TenantContext) -> Mapping[str, tuple[SetupNeeded, ...]]: ...


class RefreshQueue(Protocol):
    """``refresh_worker.OAuthRefreshWorker.refresh_now``: queue this connection's refresh job
    (A19) and run due refresh jobs, each under its own bound ``job`` credential, until this
    connection's has run or none is due."""

    async def refresh_now(self, connection_id: str) -> None: ...


class RunScopes(Protocol):
    """M1's ``run_scope`` (OpenAgenticFramework#671 item 4): the recorded scope of the credential's
    **own** run, whose ``version_ref`` is the one place the agent or workflow a run executes is
    read from. M1 refuses any run id but the credential's subject."""

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope: ...


class TargetConnections(Protocol):
    """The API layer's read of an agent or workflow under the caller's credential (item 7): M05
    depends on neither M06 nor M08, so the process hands it this. The connections the target's
    draft or live version names; ``connection.assign_target_not_found`` for a target the caller
    may not read, the answer an unknown id and another tenant's get."""

    async def named_connections(
        self, ctx: TenantContext, target: AssignmentTarget
    ) -> frozenset[str]: ...

    async def check_assignable(self, ctx: TenantContext, target: AssignmentTarget) -> None:
        """Release 2 (item 7): the target as the caller may read it
        (``connection.assign_target_not_found``) and edit it (``connection.assign_forbidden``)."""
        ...

    async def connection_users(self, ctx: TenantContext, connection_id: str) -> ConnectionUsage:
        """oaf-ui#138: the agents and workflows whose draft or live version names the
        connection, less the ones the caller may not read."""
        ...


class ConnectionAudit(Protocol):
    """M13's tenant audit stream, the one call this module makes into it."""

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


@dataclass(frozen=True)
class _Row:
    """One connection row: the public view, plus the vault handle and settings it never returns
    in that form."""

    row_id: uuid.UUID
    connection: Connection
    secret_id: uuid.UUID | None
    settings: dict[str, Any]
    allowed: tuple[AllowedRequest, ...]
    #: ``assignment_required`` (OpenAgenticFramework#671 item 1): usable only by the agents and
    #: workflows it is assigned to. Always false in release 1 (the schema's ``CHECK``).
    restricted: bool = False

    @property
    def public_id(self) -> str:
        return self.connection.id

    @property
    def handle(self) -> str | None:
        return None if self.secret_id is None else from_uuid(self.secret_id, "sec")

    def target(self) -> Target:
        return _target(self.public_id)

    def info(self) -> ConnectionInfo:
        if self.handle is None:
            # An OAuth connection before its consent: no secret to read and no route, so the
            # run-side reads do not find it rather than answer a handle that names nothing.
            raise ApiError("connection.not_found", status=404)
        c = self.connection
        return ConnectionInfo(
            connection_id=c.id,
            name=c.name,
            kind=c.kind,
            status=c.status,
            repository=c.settings.repository,
            secret_hosts=tuple(c.secret_hosts),
            # A mark left on an ``imap_smtp`` connection from before #668 reads false: its routes
            # are the broker's mail routes, so M03's way 3 refuses it ``vault.not_injectable`` if
            # anything ever asks. (M03's own way-3 tests plant marks on other kinds directly.)
            enters_box=c.enters_box and not CATALOGUE[c.kind].mail_routes,
            secret_id=self.handle,
        )


#: The public view's fields that no audit entry records (OpenAgenticFramework#671 item 8), and
#: ``getConnection``'s ``used_by`` (oaf-ui#138), which is a read of other modules, not the record.
_VIEW_ONLY: set[str] = {"assignment_required", "may_assign", "used_by"}


def _target(connection_id: str) -> Target:
    return Target(ref=TargetRef(kind="connection", id=connection_id))


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _limits(stored: Any) -> list[dict[str, Any]]:
    entries = (stored or {}).get("allowed", [])
    return [e for e in entries if isinstance(e, dict)]


def _row(record: Any) -> _Row:
    settings = dict(record.settings or {})
    limits = _limits(record.limits)
    restricted = bool(record.assignment_required)
    return _Row(
        row_id=record.id,
        secret_id=record.secret_id,
        settings=settings,
        allowed=tuple(AllowedRequest.model_validate(e) for e in limits),
        restricted=restricted,
        connection=Connection(
            id=from_uuid(record.id, "conn"),
            name=record.name,
            kind=record.kind,
            status=record.status,
            settings=ConnectionSettings(repository=record.repository, **settings),
            secret_hosts=list(record.secret_hosts or ()),
            enters_box=record.enters_box,
            limits=[ConnectionLimit(**e) for e in limits],
            allows_imported_operations=bool(record.allows_imported_operations),
            last_tested_at=record.last_tested_at,
            last_used_at=record.last_used_at,
            created_by=record.created_by,
            created_at=record.created_at,
            assignment_required=restricted,
        ),
    )


def _row_uuid(connection_id: str) -> uuid.UUID:
    """The UUID inside a ``conn_`` id, or ``connection.not_found`` -- the answer a missing one
    gets, so a malformed id is no oracle for which of two mistakes the caller made (M4's
    ``_names_nothing`` reading)."""
    try:
        return to_uuid(connection_id, "conn")
    except ApiError:
        raise ApiError("connection.not_found", status=404) from None


def _kind_view(kind: KindDefinition, setup_needed: Sequence[SetupNeeded] = ()) -> ConnectionKind:
    return ConnectionKind(
        kind=kind.kind,
        auth_method=kind.auth_method,
        secret_fields=list(kind.secret_fields),
        settings=list(kind.settings),
        optional_settings=list(kind.optional_settings),
        secret_hosts=list(kind.secret_hosts),
        hosts_from=list(kind.hosts_from),
        delivery=kind.delivery,
        mintable=kind.mintable,
        can_enter_box=kind.can_enter_box,
        setup_needed=list(setup_needed),
    )


def _unique(entries: Iterable[Any]) -> list[AssignmentTarget]:
    """``assign_to``'s targets, each once, in the order first submitted (item 7: within the bound
    a repeat is one assignment)."""
    seen: dict[tuple[str, str], AssignmentTarget] = {}
    for entry in entries:
        seen.setdefault(
            (entry.target_kind, entry.target_id),
            AssignmentTarget(target_kind=entry.target_kind, target_id=entry.target_id),
        )
    return list(seen.values())


def _not_assigned(row: _Row, target: AssignmentTarget | None) -> ApiError:
    """The refusal as M05 item 4 writes it. The connection's name is the one place a refused run
    learns it (owner decision, 2 Dec 2026: shown); remove ``connection_name`` here to stop that."""
    return ApiError(
        "connection.not_assigned",
        status=403,
        details={
            "connection_id": row.public_id,
            "connection_name": row.connection.name,
            "target_kind": None if target is None else target.target_kind,
            "target_id": None if target is None else target.target_id,
        },
    )


def _invalid() -> ApiError:
    return ApiError("request.validation", status=400)


def _secret_value(kind: KindDefinition, secret: ConnectionSecret | None) -> SecretValue:
    """The kind's secret, each field trimmed of surrounding whitespace (the phase 1 rule), or
    ``connection.secret_required`` when one is missing or blank. A field the kind does not take
    is ``request.validation``, refused without echoing it."""
    given: dict[str, SecretStr] = {}
    if secret is not None:
        given = {k: v for k, v in secret if isinstance(v, SecretStr)}
    if set(given) - set(kind.secret_fields):
        raise _invalid()
    fields: dict[str, SecretStr] = {}
    for name in kind.secret_fields:
        value = given.get(name)
        trimmed = None if value is None else value.get_secret_value().strip()
        if not trimmed:
            raise ApiError("connection.secret_required", status=400)
        fields[name] = SecretStr(trimmed)
    return SecretValue.model_validate({"kind": kind.secret_kind, "fields": fields})


def _settings(
    kind: KindDefinition, given: NewConnectionSettings | None
) -> tuple[str | None, dict[str, str], list[str]]:
    """``(repository, other settings, secret_hosts)`` for a new connection of ``kind``.

    Each setting is checked here: ``repository`` with the kernel's ``check_repository``
    (``connection.repository_invalid``, absent included), a base URL as an ``https`` URL, a
    header name as a header the platform does not own, a server as a host, a sender as one email
    address. A setting the kind does not take, or one it needs left out, is ``request.validation``.
    ``secret_hosts`` starts as the kind's upstream hosts and the hosts its settings name (R29).
    """
    values = {} if given is None else {k: v for k, v in given if v is not None}
    if set(values) - set(kind.settings):
        raise _invalid()
    repository: str | None = None
    other: dict[str, str] = {}
    for name in kind.settings:
        value = values.get(name)
        if name == "repository":
            if value is None:
                raise ApiError("connection.repository_invalid", status=400)
            repository = check_repository(value)
        elif name == "base_url":
            if value is None:
                raise _invalid()
            other[name] = check_base_url(value)
        elif name == "header_name":
            other[name] = check_header_name(value or DEFAULT_KEY_HEADER)
        elif value is None:  # imap_host, smtp_host, sender
            if name not in kind.optional_settings:
                raise _invalid()
        elif name == "sender":
            other[name] = check_sender(value)
        else:
            other[name] = check_host(value)
    hosts = list(kind.secret_hosts)
    for name in kind.hosts_from:
        value = other.get(name)
        if value is None:
            continue
        hosts.append(url_host(value) if name == "base_url" else value)
    return repository, other, list(dict.fromkeys(hosts))


def _check_mail_sender(
    kind: KindDefinition, settings: Mapping[str, Any], secret: SecretValue
) -> None:
    """A mail connection that only sends must have an address to send from: its ``sender``, or a
    user name that is an address. Without either the broker would refuse every send. One that
    also reads is not asked, because it is of use without sending."""
    if not kind.mail_routes or "imap_host" in settings or "sender" in settings:
        return
    if not sender_valid(secret.fields["username"].get_secret_value()):
        raise ApiError("request.validation", status=400, details={"field": "sender"})


def _test_path(kind: KindDefinition, row: _Row) -> str:
    """The path the connection test asks (OpenAgenticFramework#757): for a kind whose route takes
    the connection's own ``limits``, the first ``GET`` among them -- a literal path the person has
    already allowed this connection to ask, so the test can reach one that needs the key -- and
    otherwise the kind's own test path."""
    assert kind.test is not None
    if any(t.allowed_from == "limits" for t in kind.route_templates):
        for allowed in row.allowed:
            if allowed.method == "GET":
                return allowed.path
    return kind.test.path


def _resolve(value: str, settings: Mapping[str, Any]) -> str:
    """A template value that names a setting as ``{setting}`` takes the setting's value."""
    if value.startswith("{") and value.endswith("}"):
        found = settings.get(value[1:-1])
        if not isinstance(found, str):
            raise ApiError("platform.internal", status=500)
        return found
    return value


def _json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


class PostgresConnections:
    """M5's ``Connections`` and its section 3 connection operations."""

    def __init__(
        self,
        engine: AsyncEngine,
        secrets: ConnectionSecrets,
        audit: ConnectionAudit,
        authorizer: ConnectionAuthorizer,
        *,
        secret_use: ConnectionSecretUse | None = None,
        egress: EgressFetch | None = None,
        kinds: Mapping[str, KindDefinition] = CATALOGUE,
        clock: Callable[[], datetime] | None = None,
        scopes: RunScopes | None = None,
    ) -> None:
        """``secrets`` is M3's ``Secrets`` (``create_secret``, ``delete_secret``), the only way a
        connection's secret is stored or removed; a replacement is a new secret
        (``replace_secret``).
        ``secret_use`` is M3's ``for_module("M5")`` door and ``egress`` M10's ``proxy_fetch``:
        the connection test needs both, and without either it answers ``platform.unavailable``.
        ``scopes`` is M1's ``run_scope``, read only when a run meets a restricted connection
        (OpenAgenticFramework#671); without it that use answers ``platform.unavailable``.
        """
        self._engine = engine
        self._secrets = secrets
        self._secret_use = secret_use
        self._egress = egress
        self._audit = audit
        self._authorizer = authorizer
        self._kinds = dict(kinds)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._oauth: OAuthRefresh | None = None
        self._refresh_queue: RefreshQueue | None = None
        self._import_routes: ImportRoutes | None = None
        self._setup: OAuthSetup | None = None
        self._scopes = scopes
        self._targets: TargetConnections | None = None

    def use_targets(self, targets: TargetConnections) -> None:
        """Bind the API layer's read of an agent or workflow (``listTargetConnections``), late,
        because M6's and M8's services are built over this one. Unbound, that list answers
        ``platform.unavailable``: which connections a target names cannot be read without it."""
        self._targets = targets

    def use_import_routes(self, routes: ImportRoutes) -> None:
        """Bind the imported-API routes (``import_routes.py``, OpenAgenticFramework#598 B5), whose
        pin reader is built over M6, after this service: late, as ``use_oauth`` is. Unbound, a
        bound connection with a live import answers ``platform.unavailable`` from
        ``route_specs``: its routes cannot be built without the run's pins."""
        self._import_routes = routes

    def use_oauth(self, oauth: "OAuthRefresh") -> None:
        """Bind the OAuth service (``oauth.py``), which is built over this one: late, as M3's
        ``use_run_credentials`` is. Unbound, a refresh answers ``platform.unavailable``."""
        self._oauth = oauth

    def use_oauth_setup(self, setup: OAuthSetup) -> None:
        """Bind what ``listConnectionKinds`` reads ``setup_needed`` from, late, as ``use_oauth``
        is: the API process's OAuth service, the one that knows the install's public origin."""
        self._setup = setup

    def use_refresh_queue(self, queue: RefreshQueue) -> None:
        """Bind the refresh worker ``request_token_refresh`` drives (``refresh_worker.py``).
        Unbound, a refresh the run asks for answers ``failed`` (``refresh_failed``) after its ask
        is recorded, and the provider is not asked."""
        self._refresh_queue = queue

    # --- plumbing --------------------------------------------------------------------------------

    def now(self) -> datetime:
        return self._clock()

    @staticmethod
    def _admit(operation: str, ctx: TenantContext) -> None:
        if ctx.credential not in KINDS_BY_OPERATION[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    @staticmethod
    async def _load(
        conn: AsyncConnection, connection_id: str, *, lock: bool = False, share: bool = False
    ) -> _Row:
        """One connection of ctx's tenant. Another tenant's is not found, because the wall hides it
        and this read adds no predicate of its own."""
        found = (
            await conn.execute(
                text(
                    f"SELECT {_COLUMNS} FROM {SCHEMA}.connections WHERE id = :id"
                    + (" FOR UPDATE" if lock else " FOR SHARE" if share else "")
                ),
                {"id": _row_uuid(connection_id)},
            )
        ).first()
        if found is None:
            raise ApiError("connection.not_found", status=404)
        return _row(found)

    async def _read(self, ctx: TenantContext, connection_id: str) -> _Row:
        async with scoped_transaction(self._engine, ctx) as conn:
            return await self._load(conn, connection_id)

    async def _record(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        target_id: str,
        before: BaseModel | Mapping[str, Any] | None,
        after: BaseModel | Mapping[str, Any] | None,
    ) -> None:
        """The audit entry, written **on the change's own connection**, so the change and its
        record commit together or not at all: a failed audit write rolls the change back. M13's
        log joins a published connection only when it is bound to this same context, which the
        ``scoped_transaction`` that opened ``conn`` has done."""

        def shape(value: BaseModel | Mapping[str, Any] | None) -> dict[str, Any] | None:
            if value is None:
                return None
            if isinstance(value, Connection):
                # The view-only fields (``_VIEW_ONLY``) are not part of the record: ``may_assign``
                # is the caller's, ``used_by`` other modules', and every audit entry stays as it
                # was before.
                return value.model_dump(mode="json", exclude=_VIEW_ONLY)
            if isinstance(value, BaseModel):
                return value.model_dump(mode="json")
            return dict(value)

        published = current_connection.set(conn)
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=action,
                    target_kind="connection",
                    target_id=target_id,
                    before=shape(before),
                    after=shape(after),
                    at=self.now(),
                    request_id=ctx.request_id,
                ),
            )
        finally:
            current_connection.reset(published)

    @staticmethod
    async def _emit(
        conn: AsyncConnection, ctx: TenantContext, type_: str, payload: Mapping[str, Any]
    ) -> None:
        """One event in this module's own outbox, in the transaction of the change (R10)."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
            ),
            {
                "t": _ten(ctx),
                "type": type_,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": _json(payload),
            },
        )

    def _kind(self, slug: str) -> KindDefinition:
        found = self._kinds.get(slug)
        if found is None:
            raise ApiError("connection.kind_not_found", status=400)
        return found

    async def _forbidden_as(
        self, code: str, ctx: TenantContext, action: str, target: Target | None
    ) -> None:
        """``authorize``, with ``auth.forbidden`` answered as ``code``."""
        try:
            await self._authorizer.authorize(ctx, action, target)
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError(code, status=403) from None
            raise

    async def _authorize_person(self, ctx: TenantContext, action: str, target: Target) -> None:
        """``authorize``, and where M1 refuses it, whether the person the assistant's run acts for
        may do it (M1's ``run_user_may``; oaf-api#686). For the checks M06 and M08 make of a
        publish's or a test's connections under the person's context: M1 decides from the credential
        in the database, which for the assistant is its run's and holds no ``connection.use``. M1
        answers no for every other credential, so those are decided by ``authorize`` alone."""
        try:
            await self._authorizer.authorize(ctx, action, target)
        except ApiError as exc:
            if exc.code != "auth.forbidden" or not await self._authorizer.run_user_may(
                ctx, action, target
            ):
                raise

    async def _usable(self, ctx: TenantContext, row: _Row) -> None:
        """``connection.use`` on ``row`` for the person publishing or testing, else
        ``connection.use_forbidden``."""
        try:
            await self._authorize_person(ctx, USE, row.target())
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError("connection.use_forbidden", status=403) from None
            raise

    async def _creator_or_admin(self, ctx: TenantContext, row: _Row) -> None:
        """R29: only the connection's creator or a tenant admin decides where its secret may go.
        M1 answers the action (role floor, tenant state, creator or share); M5 then requires the
        creator or an admin, so a share of ``connection.hosts`` does not widen it."""
        code = "connection.hosts_admin_only"
        await self._forbidden_as(code, ctx, HOSTS, row.target())
        if row.connection.created_by == ctx.actor.id:
            return
        # ``connection.enters_box`` is the module's tenant-admin action and is not shareable.
        await self._forbidden_as(code, ctx, ENTERS_BOX, None)

    async def _mark_needs_attention(
        self, conn: AsyncConnection, ctx: TenantContext, row: _Row, reason: str
    ) -> bool:
        """Set ``needs_attention`` and emit the event M13 alerts on, **on the transition only**:
        a connection already waiting for a person is not reported again, so one revoked grant is
        one alert however many calls fail on it. True when it changed."""
        if row.connection.status == "needs_attention":
            return False
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.connections SET status = 'needs_attention', updated_at = :at "
                "WHERE id = :id"
            ),
            {"id": row.row_id, "at": self.now()},
        )
        await self._emit(
            conn,
            ctx,
            "tools.connection.needs_attention",
            {"connection_id": row.public_id, "reason_code": reason},
        )
        return True

    # --- public API (section 3) ------------------------------------------------------------------

    async def list_connection_kinds(
        self, ctx: TenantContext, params: PageParams
    ) -> Page[ConnectionKind]:
        """The shipped catalogue, and what this install still needs before a connection of each
        kind can be completed (``setup_needed``, OpenAgenticFramework#667). Every member may see
        which kinds exist; a run only as the assistant's, for a user who may read connections."""
        self._admit("list_connection_kinds", ctx)
        if ctx.credential == "run":
            await self._authorizer.authorize(ctx, READ)
        rows = [self._kinds[k] for k in sorted(self._kinds)]
        start = 0
        if params.cursor is not None:
            found = decode_cursor(params.cursor, ctx).get("o")
            if not isinstance(found, int) or isinstance(found, bool) or found < 0:
                raise ApiError("request.bad_cursor", status=400)
            start = found
        page = rows[start : start + params.limit]
        end = start + len(page)
        cursor = encode_cursor({"o": end}, ctx) if end < len(rows) else None
        needed = {} if self._setup is None else await self._setup.setup_needed(ctx)
        items = [_kind_view(k, needed.get(k.kind, ())) for k in page]
        return Page[ConnectionKind](items=items, next_cursor=cursor)

    async def create(self, ctx: TenantContext, body: CreateConnectionRequest) -> Connection:
        """Store the secret in M3, record the creator with M1, then write the row, its audit entry
        and ``tools.connection.created`` in one transaction.

        Every check runs before the secret is stored, so a refused request leaves nothing behind.
        If anything after the secret fails -- the creator record, the row, or the audit entry,
        which rolls the row back with it -- the secret and the creator record are removed again: a
        secret with no connection naming it is the failure rules 6 is about, and nothing would
        report it. An OAuth kind is created with no secret: its tokens arrive with the consent
        (oaf-api#43), and a secret posted for it is refused.

        Release 2 of secret assignments (OpenAgenticFramework#671 items 1 and 7): a connection of
        kind ``http_api_key`` or ``http_bearer`` is created **restricted**, whoever creates it.
        ``assign_to`` is a signed-in person's only, refused on the kind alone before anything is
        read or stored; then a restricted kind's only (``connection.not_restricted``), each target
        checked as an assignment, all before the secret is stored, and the assignments written in
        the row's own transaction. The answer is the caller's view (``may_assign``), decided
        without another question once the row is committed: the caller is the creator, so it may
        assign a restricted connection exactly when it is signed in.
        """
        self._admit("create", ctx)
        # ``assign_to`` sent at all -- ``null`` or ``[]`` included -- is a signed-in person's (item
        # 7): the field's presence decides, never its value.
        sent = "assign_to" in body.model_fields_set
        if sent:
            self._admit("assign_to", ctx)
        targets = _unique(body.assign_to or ())
        await self._authorizer.authorize(ctx, MANAGE)
        kind = self._kind(body.kind)
        restricted = kind.kind in RESTRICTED_CONNECTION_KINDS
        repository, settings, hosts = _settings(kind, body.settings)
        if sent and not restricted:
            raise ApiError("connection.not_restricted", status=409)
        for target in targets:
            await self._check_target(ctx, target)
        value: SecretValue | None = None
        if kind.is_oauth:
            if body.secret is not None and any(v is not None for _, v in body.secret):
                raise _invalid()
        else:
            value = _secret_value(kind, body.secret)
            _check_mail_sender(kind, settings, value)
        connection_id = new_id("conn")
        meta: SecretMeta | None = None
        if value is not None:
            meta = await self._secrets.create_secret(
                ctx,
                f"connection:{connection_id}",
                value,
                description=f"The secret of connection {connection_id} ({kind.kind}).",
            )
        ref = _target(connection_id).ref
        try:
            await self._authorizer.register_resource(ctx, ref)
            async with scoped_transaction(self._engine, ctx) as conn:
                inserted = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.connections (id, tenant_id, name, kind, "
                            "secret_id, repository, settings, secret_hosts, status, created_by, "
                            "created_at, updated_at, assignment_required) VALUES (:id, :t, "
                            ":name, :kind, :secret, :repository, CAST(:settings AS jsonb), "
                            f":hosts, 'untested', :by, :at, :at, :restricted) RETURNING {_COLUMNS}"
                        ),
                        {
                            "id": to_uuid(connection_id, "conn"),
                            "t": _ten(ctx),
                            "name": body.name,
                            "kind": kind.kind,
                            "secret": None if meta is None else to_uuid(meta.id, "sec"),
                            "repository": repository,
                            "settings": _json(settings),
                            "hosts": hosts,
                            "by": ctx.actor.id,
                            "at": self.now(),
                            "restricted": restricted,
                        },
                    )
                ).one()
                row = _row(inserted)
                await self._record(
                    conn, ctx, "connection.create", row.public_id, None, row.connection
                )
                await self._emit(
                    conn,
                    ctx,
                    "tools.connection.created",
                    {"connection_id": row.public_id, "kind": kind.kind, "name": body.name},
                )
                for target in targets:
                    await self._insert_assignment(conn, ctx, row, target)
        except Exception:
            await self._undo_create(ctx, ref, None if meta is None else meta.id)
            raise
        # What ``_view`` answers for the creator, with nothing left that can fail after the commit
        # (a failed M1 read here would answer an error for a connection that was stored).
        if row.restricted and ctx.credential == "session":
            return row.connection.model_copy(update={"may_assign": True})
        return row.connection

    async def _undo_create(self, ctx: TenantContext, ref: TargetRef, secret_id: str | None) -> None:
        """Best effort: M1's creator record and the secret (the row was never committed). A
        failure here is logged and swallowed, because re-raising it would replace the answer the
        caller is owed with one about the clean-up."""
        try:
            await self._authorizer.forget_resource(ctx, ref)
        except Exception:
            logger.exception("could not forget a connection that was not created")
        if secret_id is None:
            return
        try:
            await self._secrets.delete_secret(ctx, secret_id)
        except Exception:
            logger.exception("could not remove the secret of a connection that was not created")

    async def get(self, ctx: TenantContext, connection_id: str) -> Connection:
        """``getConnection``: not found first, then ``connection.read`` on it, so another tenant's
        id is answered exactly as one that names nothing."""
        self._admit("get", ctx)
        row = await self._read(ctx, connection_id)
        await self._authorizer.authorize(ctx, READ, row.target())
        return await self._view(ctx, row)

    async def get_with_usage(self, ctx: TenantContext, connection_id: str) -> Connection:
        """``getConnection``'s answer: ``get``, then what uses the connection (``used_by``,
        oaf-ui#138), read only once the caller may read the connection. Unbound from M6 and M8,
        ``used_by`` stays null: unknown, never "nothing"."""
        found = await self.get(ctx, connection_id)
        if self._targets is None:
            return found
        usage = await self._targets.connection_users(ctx, found.id)
        return found.model_copy(update={"used_by": usage})

    async def _readable_ids(self, ctx: TenantContext) -> list[uuid.UUID] | None:
        """The connections the caller may read, for a list to page over, or ``None`` for all."""
        reached = await self._authorizer.reach(ctx, READ, "connection")
        return None if reached is None else [to_uuid(c, "conn") for c in reached]

    async def list_connections(
        self,
        ctx: TenantContext,
        kind: str | None,
        status: str | None,
        params: PageParams,
    ) -> Page[Connection]:
        """``listConnections``: the caller's tenant's connections that the caller may read.

        Keyset-paged on ``(created_at, id)`` over the rows M1 says the caller may read
        (``reach``), so neither a page nor its cursor depends on a connection the caller may not
        see (oaf-api#186). M1 still decides each row read (``filter_authorized``): one whose access
        ended since is left out, and only then does a page hold fewer than ``limit`` items and
        still carry a cursor. The cursor follows the last row read, so nothing is skipped or
        repeated.
        """
        self._admit("list_connections", ctx)
        if ctx.credential == "run":
            # A plain run is refused, not answered with an empty list.
            await self._authorizer.authorize(ctx, READ)
        after = _keyset(params, ctx)
        readable = await self._readable_ids(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.connections "
                        "WHERE (CAST(:readable AS uuid[]) IS NULL "
                        "OR id = ANY(CAST(:readable AS uuid[]))) "
                        "AND (CAST(:kind AS text) IS NULL OR kind = :kind) "
                        "AND (CAST(:status AS text) IS NULL OR status = :status) "
                        "AND (CAST(:at AS timestamptz) IS NULL "
                        "OR (created_at, id) > (CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY created_at, id LIMIT :limit"
                    ),
                    {
                        "readable": readable,
                        "kind": kind,
                        "status": status,
                        "at": after[0],
                        "id": after[1],
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = [_row(r) for r in rows[: params.limit]]
        cursor = (
            encode_cursor(
                {"at": rows[params.limit - 1].created_at.isoformat(), "id": str(page[-1].row_id)},
                ctx,
            )
            if len(rows) > params.limit
            else None
        )
        admitted = {
            t.ref.id
            for t in await self._authorizer.filter_authorized(ctx, READ, [r.target() for r in page])
        }
        return Page[Connection](
            items=[await self._view(ctx, r) for r in page if r.public_id in admitted],
            next_cursor=cursor,
        )

    async def user_connected(self, ctx: TenantContext, user_id: str, kind: str) -> bool:
        """Whether ``user_id`` may **use** a set-up connection of ``kind`` now
        (OpenAgenticFramework#667), as that user's own session would be decided
        (``connection.use``): status ``ok``, or ``untested`` for a kind that is not OAuth, whose
        key is stored when it is created and which may have no test. An OAuth connection is
        ``untested`` until its consent, and it and ``needs_attention`` are not connected. Asked by
        the gateway under the answering person's credential, for the user the form is for."""
        self._admit("user_connected", ctx)
        definition = self._kinds.get(kind)
        if definition is None:
            return False
        ready = ("ok",) if definition.is_oauth else ("ok", "untested")
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.connections WHERE kind = :kind "
                        "AND status = ANY (:ready) AND secret_id IS NOT NULL "
                        "ORDER BY created_at, id"
                    ),
                    {"kind": kind, "ready": list(ready)},
                )
            ).all()
        for row in rows:
            if await self._authorizer.user_may(ctx, user_id, USE, _row(row).target()):
                return True
        return False

    async def update(
        self, ctx: TenantContext, connection_id: str, body: UpdateConnectionRequest
    ) -> Connection:
        """``updateConnection``: each field given is checked before anything is written.

        Each field is its own permission, so holding one never stands in for another:

        * ``name`` (and an empty body) -- ``connection.manage``.
        * ``enters_box`` -- a tenant admin (``connection.enters_box_admin_only``), and only for a
          kind that can enter the box (``connection.kind_cannot_enter_box``): every kind that can
          be brokered or minted never does (6.3).
        * ``secret_hosts``, ``limits`` and ``allows_imported_operations`` (M05 B3) -- the creator
          or a tenant admin (``connection.hosts_admin_only``, R29). ``limits`` are an HTTP kind's
          exact route entries; another kind takes none.

        The row, its audit entry and ``tools.connection.updated`` (the changed field names) commit
        together.
        """
        self._admit("update", ctx)
        row = await self._read(ctx, connection_id)
        others = (
            body.enters_box,
            body.secret_hosts,
            body.limits,
            body.allows_imported_operations,
        )
        if body.name is not None or all(v is None for v in others):
            await self._authorizer.authorize(ctx, MANAGE, row.target())
        kind = self._kind(row.connection.kind)
        values: dict[str, Any] = {}
        if body.enters_box is not None:
            await self._forbidden_as("connection.enters_box_admin_only", ctx, ENTERS_BOX, None)
            if body.enters_box and not kind.can_enter_box:
                raise ApiError("connection.kind_cannot_enter_box", status=400)
            values["enters_box"] = body.enters_box
        if (
            body.secret_hosts is not None
            or body.limits is not None
            or body.allows_imported_operations is not None
        ):
            await self._creator_or_admin(ctx, row)
        if body.allows_imported_operations is not None:
            values["allows_imported_operations"] = body.allows_imported_operations
        if body.secret_hosts is not None:
            values["secret_hosts"] = list(dict.fromkeys(check_host(h) for h in body.secret_hosts))
        if body.limits is not None:
            if not any(t.allowed_from == "limits" for t in kind.route_templates):
                raise _invalid()
            entries: list[dict[str, Any]] = []
            for limit in body.limits:
                _check_limit_path(limit.path)
                try:
                    entry = AllowedRequest(
                        method=limit.method,
                        path=limit.path,
                        query_keys=frozenset(limit.query_keys),
                    )
                except ValidationError:
                    raise _invalid() from None
                entries.append(
                    {
                        "method": entry.method,
                        "path": entry.path,
                        "query_keys": sorted(entry.query_keys),
                    }
                )
            values["limits"] = _json({"allowed": entries})
        if body.name is not None:
            values["name"] = body.name
        if not values:
            return await self._view(ctx, row)
        sets = ", ".join(
            f"{_UPDATABLE[k]} = CAST(:{k} AS jsonb)" if k == "limits" else f"{_UPDATABLE[k]} = :{k}"
            for k in values
        )
        async with scoped_transaction(self._engine, ctx) as conn:
            updated = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.connections SET {sets}, updated_at = :at "
                        f"WHERE id = :id RETURNING {_COLUMNS}"
                    ),
                    {**values, "id": row.row_id, "at": self.now()},
                )
            ).first()
            if updated is None:
                raise ApiError("connection.not_found", status=404)
            after = _row(updated)
            await self._record(
                conn, ctx, "connection.update", row.public_id, row.connection, after.connection
            )
            await self._emit(
                conn,
                ctx,
                "tools.connection.updated",
                {"connection_id": row.public_id, "changed": sorted(values)},
            )
        return await self._view(ctx, after)

    async def replace_secret(
        self, ctx: TenantContext, connection_id: str, body: ReplaceConnectionSecretRequest
    ) -> Connection:
        """``replaceConnectionSecret``, as a new version that only the audited change puts in
        force.

        1. The new value is stored as a **new** M3 secret (``create_secret``); nothing points at
           it yet, so the connection still uses the old one.
        2. One transaction locks the row, points ``secret_id`` at the new secret, sets
           ``untested``, and writes the audit entry and ``tools.connection.updated``. If any of it
           fails, the row still names the old secret and the new one is deleted again: the old
           credential stays in force and no change goes unaudited.
        3. Only after that commits is the secret the row named under the lock deleted. If that
           delete fails, the old value is an orphan nobody can reach through M5 (the safe
           failure), logged by its handle, never its value.

        An OAuth connection's tokens come from its consent, so a pasted one is refused.
        """
        self._admit("replace_secret", ctx)
        row = await self._read(ctx, connection_id)
        await self._authorizer.authorize(ctx, MANAGE, row.target())
        kind = self._kind(row.connection.kind)
        if kind.is_oauth or row.handle is None:
            raise _invalid()
        value = _secret_value(kind, body.secret)
        _check_mail_sender(kind, row.settings, value)
        meta = await self._secrets.create_secret(
            ctx,
            f"connection:{row.public_id}:{uuid.uuid4().hex[:12]}",
            value,
            description=f"The secret of connection {row.public_id} ({kind.kind}).",
        )
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                current = await self._load(conn, connection_id, lock=True)
                updated = (
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.connections SET secret_id = :secret, "
                            "status = 'untested', last_test_error = NULL, updated_at = :at "
                            f"WHERE id = :id RETURNING {_COLUMNS}"
                        ),
                        {
                            "id": current.row_id,
                            "secret": to_uuid(meta.id, "sec"),
                            "at": self.now(),
                        },
                    )
                ).one()
                after = _row(updated)
                await self._record(
                    conn,
                    ctx,
                    "connection.replace_secret",
                    row.public_id,
                    current.connection,
                    after.connection,
                )
                await self._emit(
                    conn,
                    ctx,
                    "tools.connection.updated",
                    {"connection_id": row.public_id, "changed": ["secret"]},
                )
        except Exception:
            try:
                await self._secrets.delete_secret(ctx, meta.id)
            except Exception:
                logger.exception(
                    "connection %s: an unused replacement secret %s could not be removed",
                    row.public_id,
                    meta.id,
                )
            raise
        if current.handle is not None:
            try:
                await self._secrets.delete_secret(ctx, current.handle)
            except Exception:
                logger.exception(
                    "connection %s: its replaced secret %s could not be removed and is left "
                    "orphaned",
                    row.public_id,
                    current.handle,
                )
        return await self._view(ctx, after)

    async def delete(self, ctx: TenantContext, connection_id: str) -> None:
        """``deleteConnection``: the row, its audit entry and ``tools.connection.deleted`` first,
        in one transaction, then M1's record of it, then the secret.

        Allowed while published versions bind it (Gaps 12): their runs then meet
        ``connection.needs_attention`` (``route_specs``). This order means no failure leaves a
        connection naming a secret that is gone: if the audit write fails, the row and the secret
        both stay, untouched. If the vault delete fails after the row is gone, the secret is an
        orphan nobody can reach through M5 -- the safe failure -- and it is logged by its handle
        (never its value) so an operator can remove it. A secret already gone is not an error.
        """
        self._admit("delete", ctx)
        row = await self._read(ctx, connection_id)
        await self._authorizer.authorize(ctx, MANAGE, row.target())
        async with scoped_transaction(self._engine, ctx) as conn:
            # The handle is the one the row names under this transaction's lock, so a
            # replacement that committed after the read above is the secret deleted, never left
            # orphaned (``replace_secret`` flips ``secret_id`` under the same row lock).
            # A connection deleted by a concurrent call since the read above is not found here:
            # that call answered 204 and audited it.
            row = await self._load(conn, connection_id, lock=True)
            await conn.execute(
                text(f"DELETE FROM {SCHEMA}.connections WHERE id = :id"), {"id": row.row_id}
            )
            await self._record(conn, ctx, "connection.delete", row.public_id, row.connection, None)
            await self._emit(
                conn, ctx, "tools.connection.deleted", {"connection_id": row.public_id}
            )
        await self._authorizer.forget_resource(ctx, row.target().ref)
        if row.handle is not None:
            try:
                await self._secrets.delete_secret(ctx, row.handle)
            except ApiError as exc:
                if exc.code != "vault.secret_not_found":
                    logger.error(
                        "connection %s deleted; its secret %s could not be removed (%s) and is "
                        "left orphaned",
                        row.public_id,
                        row.handle,
                        exc.code,
                    )
            except Exception:
                logger.exception(
                    "connection %s deleted; its secret %s could not be removed and is left "
                    "orphaned",
                    row.public_id,
                    row.handle,
                )

    async def test(self, ctx: TenantContext, connection_id: str) -> ConnectionTest:
        """``testConnection``: the kind's one test request, through ``M10.proxy_fetch`` (R18).

        In this order, and the order is the point:

        1. ``connection.manage`` on the connection.
        2. **The host** of the test request must be in ``secret_hosts``
           (``connection.host_not_allowed``), before any fetch and before the secret is read.
        3. **Vetted without the secret**: the same request with no credential. The proxy answers
           one ``egress.unreachable`` for a refused address and an unreachable one alike, and this
           process cannot tell an address may be reached until it has asked, so the secret never
           travels to an address the proxy has not let through (M4's key test reading).
        4. **The secret** is read through ``for_module("M5")`` with reason ``connection_test``
           (6.3, audited by M3) and sent only in ``injected_headers``, which the proxy drops on any
           hop to another origin.

        A kind with no test request (OAuth before oaf-api#43, ``imap_smtp``, which is not HTTP),
        or a connection with no secret yet, is ``connection.test_failed`` and nothing is recorded.
        Otherwise the outcome is recorded with its audit entry and ``tools.connection.tested``; a
        pass makes the connection ``ok``, a failure ``needs_attention`` (reason ``test_failed``).
        A failure answers ``connection.test_failed`` whatever caused it, so a refused address reads
        exactly as an unreachable one (R18); the recorded reason is ``rejected`` (401 or 403),
        ``unreachable`` (no answer, or a 5xx) or ``unexpected_status`` (any other non-2xx). The
        answer's ``details.reason`` is that recorded reason (``no_test`` or ``no_secret`` when
        nothing was asked), so a person knows what to change (OpenAgenticFramework#704).

        A 2xx with the key **and** a 2xx to the same request without it is not a pass: the key made
        no difference, so the test says nothing about it (a public page, OpenAgenticFramework#757).
        It answers ``ok: false`` with ``reason_code`` ``key_not_checked``, is recorded and evented
        with that reason, and never leaves the status ``ok``, which reads "Working": an ``ok`` from
        an earlier test becomes ``untested``. Nothing failed, so it marks nothing
        ``needs_attention``, and any other status stays. The request asked is ``_test_path``'s.
        """
        self._admit("test", ctx)
        row = await self._read(ctx, connection_id)
        await self._authorizer.authorize(ctx, MANAGE, row.target())
        kind = self._kind(row.connection.kind)
        spec = kind.test
        if spec is None or row.handle is None:
            untested = "no_test" if spec is None else "no_secret"
            raise ApiError("connection.test_failed", status=422, details={"reason": untested})
        url = _resolve(spec.base_url, row.settings) + _test_path(kind, row)
        if url_host(url) not in row.connection.secret_hosts:
            raise ApiError("connection.host_not_allowed", status=403)
        if self._egress is None or self._secret_use is None:
            raise ApiError("platform.unavailable", status=503)
        reason = await self._probe(ctx, row, kind, url)
        ok = reason is None
        # Reached, and the key made no difference: not a pass, so an ``ok`` from an earlier test no
        # longer stands and reads ``untested``; and not a failure, so nothing is marked
        # ``needs_attention`` and a status already there stays (OpenAgenticFramework#757).
        unchecked = reason == KEY_NOT_CHECKED
        status = ", status = 'ok'" if ok else ""
        if unchecked:
            status = ", status = CASE WHEN status = 'ok' THEN 'untested' ELSE status END"
        async with scoped_transaction(self._engine, ctx) as conn:
            current = await self._load(conn, connection_id, lock=True)
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.connections SET last_tested_at = :at, "
                    "last_test_error = :reason, updated_at = :at" + status + " WHERE id = :id"
                ),
                {"id": current.row_id, "at": self.now(), "reason": reason},
            )
            outcome = {"ok": ok, "reason_code": reason}
            await self._record(conn, ctx, "connection.test", row.public_id, None, outcome)
            await self._emit(
                conn, ctx, "tools.connection.tested", {"connection_id": row.public_id, **outcome}
            )
            if not ok and not unchecked:
                await self._mark_needs_attention(conn, ctx, current, "test_failed")
        if unchecked:
            return ConnectionTest(ok=False, reason_code=KEY_NOT_CHECKED)
        if not ok:
            raise ApiError("connection.test_failed", status=422, details={"reason": reason})
        return ConnectionTest(ok=True, reason_code=None)

    async def _probe(
        self, ctx: TenantContext, row: _Row, kind: KindDefinition, url: str
    ) -> str | None:
        """The test's two requests: ``None`` for a pass, else the recorded reason.

        ``secret_hosts`` is read again after the credential-free request and before the secret is
        read or sent: a host taken out of ``secret_hosts`` while the first request was in flight
        is ``connection.host_not_allowed``, and the secret goes nowhere (R29). Only a 2xx is a
        pass, and only when the credential-free request was not answered 2xx as well (that is
        ``key_not_checked``); 401 and 403 are ``rejected``, a 5xx or no answer ``unreachable``, and
        any other status (404, 429, ...) ``unexpected_status``.
        """
        assert self._egress is not None and self._secret_use is not None and kind.test is not None
        spec = kind.test
        try:
            vetted = await self._egress.proxy_fetch(
                ctx, OutboundRequest(method=spec.method, url=url, route_kind="key_test")
            )
        except ApiError as exc:
            if exc.code == EGRESS_UNREACHABLE:
                return "unreachable"
            raise
        # The row is held FOR SHARE from the re-check through the secret read and the
        # credential-bearing fetch, so a change of ``secret_hosts`` (or of the secret) waits for
        # the test to end rather than landing between the check and the send. The fetch's own
        # bound (M10's connect and fetch timeouts) bounds the hold.
        async with scoped_transaction(self._engine, ctx) as held:
            current = await self._load(held, row.public_id, share=True)
            hosts = current.connection.secret_hosts
            if url_host(url) not in hosts or current.handle != row.handle:
                raise ApiError("connection.host_not_allowed", status=403)
            assert row.handle is not None
            value = await self._secret_use.use_secret(ctx, row.handle, TEST_REASON)
            fields = [value.fields[f].get_secret_value() for f in kind.secret_fields]
            if spec.inject_encoding == "basic_pair":
                credential = base64.b64encode(":".join(fields).encode()).decode()
            else:
                credential = fields[0]
            if spec.inject_scheme:
                credential = f"{spec.inject_scheme} {credential}"
            name = _resolve(spec.inject_header, row.settings)
            place = "injected_query" if spec.inject_encoding == "query" else "injected_headers"
            try:
                answer = await asyncio.wait_for(
                    self._egress.proxy_fetch(
                        ctx,
                        OutboundRequest.model_validate(
                            {
                                "method": spec.method,
                                "url": url,
                                "route_kind": "key_test",
                                place: {name: SecretStr(credential)},
                            }
                        ),
                    ),
                    timeout=TEST_HOLD_S,
                )
            except TimeoutError:
                return "unreachable"
            except ApiError as exc:
                if exc.code == EGRESS_UNREACHABLE:
                    return "unreachable"
                raise
        if 200 <= answer.status < 300:
            # The same request with no key was answered too: the key made no difference, so the
            # test says nothing about it (a public page, OpenAgenticFramework#757).
            return KEY_NOT_CHECKED if 200 <= vetted.status < 300 else None
        if answer.status in (401, 403):
            return "rejected"
        if answer.status >= 500:
            return "unreachable"
        return "unexpected_status"

    # --- internal interface (section 2) -----------------------------------------------------------

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        """Connection metadata with the vault handle, never a value.

        Under a ``run`` credential the check is ``connection.use``, which M1 admits only for a
        connection in the run's ``bound_connection_ids``; it runs **before** the row is read, so a
        run naming a connection it is not bound to learns nothing about whether it exists. A
        ``job`` (a watcher poll, R6) is checked the same way, and the tenant wall keeps it to its
        own tenant. Under a person's or key's credential it is ``connection.read`` on the row.

        Then, under a ``run`` credential and for a restricted connection only, its assignment to
        the agent or workflow the run executes (``_assigned``, OpenAgenticFramework#671), and the
        answer carries the instance found. An unrestricted connection makes no further read and is
        answered exactly as before.
        """
        self._admit("get_connection", ctx)
        if ctx.credential in ("run", "job"):
            await self._authorizer.authorize(ctx, USE, _target(connection_id))
            row = await self._read(ctx, connection_id)
            info = row.info()
            if ctx.credential == "run" and row.restricted:
                found = await self._assigned(ctx, [row], await self._run_target(ctx))
                info = info.model_copy(update={"assignment_id": found[row.row_id]})
            return info
        row = await self._read(ctx, connection_id)
        await self._authorize_person(ctx, READ, row.target())
        return row.info()

    async def get_watcher_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> ConnectionInfo:
        """The connection a connector watcher's poll polls -- **the one its own binding names, and
        no other** (P4S-30, oaf-api#566).

        The poll holds a ``job`` credential its dequeue minted, bound to the watcher's trigger with
        the connection M11's own definer read from its ``watchers`` row (``oaf/0032``). That binding
        is the authority: this reads it from the credential in scope and compares, so nothing the
        caller sends decides which connection it gets. A credential whose binding names another
        connection, or names none, or is no longer live, is ``auth.forbidden`` **before the row is
        read**, so it learns nothing about whether that connection exists.

        The answer is the metadata and the vault **handle** the poll then hands to
        ``M03.use_secret``; never a value. The tenant wall keeps the read to the poll's own tenant,
        so a binding naming another tenant's connection reads what an unknown one reads.
        """
        self._admit("get_watcher_connection", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            binding = (await conn.execute(_WATCHER_BINDING)).first()
        if binding is None or not binding.live or binding.source_kind != "watcher_poll":
            raise ApiError("auth.forbidden", status=403)
        if binding.connection_id is None:
            # A sample watcher's poll: bound to a trigger, naming no connection. There is nothing
            # for it to read here, and saying so is not the same as saying the connection is gone.
            raise ApiError("auth.forbidden", status=403)
        try:
            asked = to_uuid(connection_id, "conn")
        except ApiError:
            raise ApiError("auth.forbidden", status=403) from None
        if str(binding.connection_id) != str(asked):
            raise ApiError("auth.forbidden", status=403)
        return (await self._read(ctx, connection_id)).info()

    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None:
        """Publishing binds connections (6.1): ``connection.use_forbidden`` unless the caller holds
        ``connection.use`` on every one; ``connection.not_found`` for one the tenant does not have.

        Seeing a connection (``connection.read``) is not enough, and neither is being able to
        edit it: M1 is asked about ``connection.use`` itself, on each connection.

        Then (OpenAgenticFramework#671 item 6) ``connection.not_assigned`` unless every restricted
        one is assigned to ``target``: use first for every connection, then assignments, so an
        unusable connection is refused as before whatever its assignments. ``target`` has no
        default; ``None`` is M14's check of a binding before the installed item exists, and asks
        ``connection.use`` only. A list with no restricted connection makes no further read.
        """
        self._admit("check_usable", ctx)
        rows: list[_Row] = []
        for connection_id in dict.fromkeys(connection_ids):
            row = await self._read(ctx, connection_id)
            await self._usable(ctx, row)
            rows.append(row)
        restricted = [row for row in rows if row.restricted]
        if target is not None and restricted:
            await self._assigned(ctx, restricted, target)

    async def usable_kinds(self, ctx: TenantContext, connection_ids: list[str]) -> dict[str, str]:
        """Each connection's kind, and nothing else of it, for a caller who may **use** it: M8's
        check that a step's connection fits its tool (``connection_fits``). In process only.

        ``connection.use`` is asked here and not left to the caller's own ``check_usable``, so a
        kind is never answered to anyone who may not use the connection; ``connection.read`` is
        not, because seeing a connection's settings is a separate permission (6.1) and the kind
        alone decides the fit. The refusals are ``check_usable``'s.
        """
        self._admit("usable_kinds", ctx)
        kinds: dict[str, str] = {}
        for connection_id in dict.fromkeys(connection_ids):
            row = await self._read(ctx, connection_id)
            await self._usable(ctx, row)
            kinds[connection_id] = row.connection.kind
        return kinds

    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None:
        """ADR 0017 point 12: a connection that enters the box is never bound on a remote runner
        (``connection.enters_box_on_remote_runner``). Each connection is one the caller may read;
        ``check_usable`` is the publish-time check of using it."""
        self._admit("check_bindable_on_runner", ctx)
        for connection_id in dict.fromkeys(connection_ids):
            row = await self._read(ctx, connection_id)
            await self._authorize_person(ctx, READ, row.target())
            # A mark left on a kind that can no longer enter the box (``imap_smtp`` before #668)
            # means nothing: its routes are brokered, so a remote runner serves them.
            if (
                remote
                and row.connection.enters_box
                and self._kind(row.connection.kind).can_enter_box
            ):
                raise ApiError("connection.enters_box_on_remote_runner", status=409)

    async def route_specs(self, ctx: TenantContext, connection_ids: list[str]) -> list[RouteSpec]:
        """Broker routes for the run's bound connections, never a value (ADR 0019 rule 1, S10-1).

        ``ctx`` is a run credential. Each connection is checked with ``connection.use`` **before**
        it is read, so one outside the run's ``bound_connection_ids`` is ``auth.forbidden``
        whether or not it exists (kernel ruling 3 on oaf-kernel#124). A bound connection that has
        since been deleted is ``connection.needs_attention`` (Gaps 12). The whole list is refused
        if one connection is: a broker never holds routes for half of what it asked about.

        A route is named only when everything it needs is there, and otherwise left out, which
        the broker refuses as an unknown route (fail closed): **its base URL's host is in the
        connection's ``secret_hosts``** (R29); the connection has a secret; and an HTTP kind's
        route has at least one exact entry in the connection's ``limits``. A kind that enters the
        box has no route at all.

        Beside them, one route per live OpenAPI import of a connection that the run pins a tool
        of, built from the pinned versions (``import_routes.py``, OpenAgenticFramework#598 B5).

        After every scope check and every row read, each restricted connection's assignment to the
        run's own target (``_assigned``, OpenAgenticFramework#671): one refusal is the whole
        list's, imported-API routes included. A list of unrestricted connections makes exactly the
        reads it made before.
        """
        self._admit("route_specs", ctx)
        unique = list(dict.fromkeys(connection_ids))
        for connection_id in unique:
            await self._authorizer.authorize(ctx, USE, _target(connection_id))
        rows: list[_Row] = []
        for connection_id in unique:
            try:
                rows.append(await self._read(ctx, connection_id))
            except ApiError as exc:
                if exc.code == "connection.not_found":
                    raise ApiError("connection.needs_attention", status=409) from None
                raise
        # Every scope check first, then every assignment (OpenAgenticFramework#671 item 4): one
        # restricted connection not assigned to the run's own target refuses the whole list.
        restricted = [row for row in rows if row.restricted]
        if restricted:
            await self._assigned(ctx, restricted, await self._run_target(ctx))
        specs: list[RouteSpec] = []
        candidates: list[ImportCandidate] = []
        for row in rows:
            specs.extend(self._routes(row))
            if row.handle is not None and not row.connection.enters_box:
                candidates.append(
                    ImportCandidate(
                        row_id=row.row_id,
                        connection_id=row.public_id,
                        kind=self._kind(row.connection.kind),
                        secret_id=row.handle,
                        settings=row.settings,
                    )
                )
        imports = self._import_routes or ImportRoutes(self._engine, None)
        specs.extend(await imports.routes(ctx, candidates))
        return specs

    # --- assignments (OpenAgenticFramework#671, release 1) ---------------------------------------

    async def _run_target(self, ctx: TenantContext) -> AssignmentTarget | None:
        """The agent or workflow the credential's **own** run executes: M1's recorded
        ``version_ref`` read through the kernel's ``run_target``, never a request field (item 4).
        ``None`` for any other shape, which no assignment matches. M1's own refusal passes
        through; anything else that stops the read is ``platform.unavailable``, never an answer."""
        if self._scopes is None:
            logger.error("a restricted connection was met with no M1 run scopes bound; 503")
            raise ApiError("platform.unavailable", status=503)
        try:
            scope = await self._scopes.run_scope(ctx, ctx.actor.id)
        except ApiError:
            raise
        except Exception as exc:  # noqa: BLE001 - a read that failed is never an answer
            logger.warning("a run's scope could not be read (%s); 503", type(exc).__name__)
            raise ApiError("platform.unavailable", status=503) from None
        return run_target(scope.version_ref)

    async def _read_assignments(
        self, ctx: TenantContext, row_ids: Sequence[uuid.UUID], target: AssignmentTarget
    ) -> dict[uuid.UUID, uuid.UUID]:
        """The committed assignments of these connections to ``target``, connection -> instance,
        in a transaction of its own that begins now (item 4): nothing decided earlier in the run,
        or by an earlier request, is kept."""
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT connection_id, id FROM {SCHEMA}.connection_assignments "
                        "WHERE connection_id = ANY(:ids) AND target_kind = :kind "
                        "AND target_id = :target"
                    ),
                    {"ids": list(row_ids), "kind": target.target_kind, "target": target.target_id},
                )
            ).all()
        return {r.connection_id: r.id for r in found}

    async def _assigned(
        self, ctx: TenantContext, rows: Sequence[_Row], target: AssignmentTarget | None
    ) -> dict[uuid.UUID, str]:
        """Each of these restricted connections' assignment to ``target``, connection -> its
        ``asg_`` instance; ``connection.not_assigned`` for the first in order that has none
        (``details``: the connection, its name, and the target, both ``None`` when the run
        executes neither agent nor workflow). A failed read is ``platform.unavailable``."""
        found: dict[uuid.UUID, uuid.UUID] = {}
        if target is not None:
            try:
                found = await self._read_assignments(ctx, [r.row_id for r in rows], target)
            except ApiError:
                raise
            except Exception as exc:  # noqa: BLE001 - a read that failed is never an answer
                logger.warning("an assignment could not be read (%s); 503", type(exc).__name__)
                raise ApiError("platform.unavailable", status=503) from None
        for row in rows:
            if row.row_id not in found:
                raise _not_assigned(row, target)
        return {row.row_id: from_uuid(found[row.row_id], "asg") for row in rows}

    async def run_assignment(self, ctx: TenantContext, connection_id: str) -> str:
        """The assignment of a restricted connection to the agent or workflow the run credential's
        own run executes, as ``get_connection`` checks it: its ``asg_`` instance, or
        ``connection.not_assigned``. For ``mcp_routes``, which has already found the connection
        through a server the run pins and asks this only for a restricted one."""
        self._admit("record_first_use", ctx)  # a run credential, and nothing else
        row = await self._read(ctx, connection_id)
        if not row.restricted:
            raise ApiError("platform.internal", status=500)  # the caller asked about the wrong one
        found = await self._assigned(ctx, [row], await self._run_target(ctx))
        return found[row.row_id]

    async def record_first_use(
        self, ctx: TenantContext, connection_id: str, assignment_id: str
    ) -> None:
        """M03's last check before it releases a restricted connection's value (item 8): **this**
        instance still exists, of this connection, for the run's own target, on a restricted
        connection; and the first time, its first use, with the ``connection.first_use`` audit
        entry, in one transaction. The row is held ``FOR UPDATE`` while it is checked, so a removal
        is ordered either before this (refused) or after it (this request finishes). Concurrent
        first uses write one record: the update applies only while ``first_used_at`` is null.

        Anything else -- gone, another connection's, another target's, another tenant's, an
        unrestricted connection, an id that names nothing -- is ``connection.not_assigned`` and
        writes nothing. A run credential only."""
        self._admit("record_first_use", ctx)
        target = await self._run_target(ctx)
        refused = ApiError(
            "connection.not_assigned", status=403, details={"connection_id": connection_id}
        )
        try:
            row_id, instance = to_uuid(connection_id, "conn"), to_uuid(assignment_id, "asg")
        except ApiError:
            raise refused from None
        if target is None:
            raise refused
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT a.first_used_at FROM {SCHEMA}.connection_assignments a "
                        f"JOIN {SCHEMA}.connections c "
                        "ON c.tenant_id = a.tenant_id AND c.id = a.connection_id "
                        "WHERE a.id = :id AND a.connection_id = :conn AND a.target_kind = :kind "
                        "AND a.target_id = :target AND c.assignment_required FOR UPDATE OF a"
                    ),
                    {
                        "id": instance,
                        "conn": row_id,
                        "kind": target.target_kind,
                        "target": target.target_id,
                    },
                )
            ).first()
            if found is None:
                raise refused
            if found.first_used_at is not None:
                return
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.connection_assignments "
                    "SET first_used_run = :run, first_used_at = :at "
                    "WHERE id = :id AND first_used_at IS NULL"
                ),
                {"run": ctx.actor.id, "at": self.now(), "id": instance},
            )
            await self._record(
                conn,
                ctx,
                "connection.first_use",
                connection_id,
                None,
                {"assignment_id": assignment_id, "run": ctx.actor.id},
            )

    # --- assignments, release 2 (OpenAgenticFramework#671 item 7) ---------------------------------

    async def _check_target(self, ctx: TenantContext, target: AssignmentTarget) -> None:
        """The target as the caller may read and edit it, read at the API layer (M6, M8)."""
        if self._targets is None:
            logger.error("an assignment with no target reader bound; 503")
            raise ApiError("platform.unavailable", status=503)
        await self._targets.check_assignable(ctx, target)

    async def _assigner(self, ctx: TenantContext, connection_id: str, operation: str) -> _Row:
        """Credential kind, connection, who, restricted: in that order (item 7, M05 amendment of
        2026-12-02 point 3). A refused kind learns nothing; one who may not read the connection
        gets the answer an unknown id gets; one who may read it and is neither its creator nor a
        workspace admin learns nothing of the target. A connection made with an API key has the
        key for creator, which may not assign, so an admin alone assigns it (owner decision,
        2026-12-02)."""
        self._admit(operation, ctx)
        row = await self._readable(ctx, connection_id)
        try:
            await self._creator_or_admin(ctx, row)
        except ApiError as exc:
            if exc.code == "connection.hosts_admin_only":
                raise ApiError("connection.assign_forbidden", status=403) from None
            raise
        if not row.restricted:
            raise ApiError("connection.not_restricted", status=409)
        return row

    async def _insert_assignment(
        self, conn: AsyncConnection, ctx: TenantContext, row: _Row, target: AssignmentTarget
    ) -> ConnectionAssignment:
        """The assignment, on ``conn``: a new instance with its audit entry and event, or the one
        that exists, answered as it is (idempotent, its instance, ``assigned_by`` and first use
        kept).

        One statement, so the answer and the row are the same row: on a conflict the existing row
        is updated to itself (``first_used_run`` set to its own value, the one column a session's
        grant reaches), which **locks** it until this transaction ends. A removal committed by
        another transaction is therefore ordered either before this statement (the pair is gone and
        this inserts a new instance) or after this transaction (it removes the instance answered
        here). ``xmax = 0`` tells the row this statement inserted from the one it locked."""
        found = (
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.connection_assignments (tenant_id, connection_id, "
                    "target_kind, target_id, assigned_by, assigned_at) "
                    "VALUES (:t, :conn, :kind, :target, :by, :at) "
                    "ON CONFLICT (tenant_id, connection_id, target_kind, target_id) DO UPDATE "
                    f"SET first_used_run = {SCHEMA}.connection_assignments.first_used_run "
                    "RETURNING target_kind, target_id, assigned_by, assigned_at, first_used_at, "
                    "(xmax = 0) AS inserted"
                ),
                {
                    "t": _ten(ctx),
                    "conn": row.row_id,
                    "kind": target.target_kind,
                    "target": target.target_id,
                    "by": ctx.actor.id,
                    "at": self.now(),
                },
            )
        ).one()
        if found.inserted:
            await self._assignment_changed(
                conn, ctx, "connection.assign", CONNECTION_ASSIGNED_EVENT, row, target
            )
        return ConnectionAssignment(
            target_kind=found.target_kind,
            target_id=found.target_id,
            assigned_by=found.assigned_by,
            assigned_at=found.assigned_at,
            first_used_at=found.first_used_at,
        )

    async def _assignment_changed(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        event: str,
        row: _Row,
        target: AssignmentTarget,
    ) -> None:
        """``connection.assign`` or ``.unassign`` and its event, in the change's transaction."""
        changed = {"target_kind": target.target_kind, "target_id": target.target_id}
        await self._record(conn, ctx, action, row.public_id, None, changed)
        await self._emit(conn, ctx, event, {"connection_id": row.public_id, **changed})

    async def assign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> ConnectionAssignment:
        """``assignConnection`` (item 7): a signed-in person who may read the connection and is
        its creator or a workspace admin, on a restricted connection, for a target they may read
        and edit. Idempotent: an assignment that exists is answered as it is."""
        await self._assigner(ctx, connection_id, "assign_connection")
        await self._check_target(ctx, target)
        async with scoped_transaction(self._engine, ctx) as conn:
            # Held while the row is written, so a connection deleted meanwhile is not found
            # rather than a foreign-key failure.
            held = await self._load(conn, connection_id, share=True)
            return await self._insert_assignment(conn, ctx, held, target)

    async def unassign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> None:
        """``unassignConnection`` (item 7): as ``assignConnection``, and nothing on the target, so
        it answers the same for one that is assigned, one that is not and one the caller may not
        read. Idempotent. Takes effect for every check that begins after it answers (item 5): the
        delete commits before the answer."""
        row = await self._assigner(ctx, connection_id, "unassign_connection")
        async with scoped_transaction(self._engine, ctx) as conn:
            removed = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.connection_assignments WHERE connection_id = :conn "
                        "AND target_kind = :kind AND target_id = :target RETURNING id"
                    ),
                    {"conn": row.row_id, "kind": target.target_kind, "target": target.target_id},
                )
            ).first()
            if removed is not None:
                await self._assignment_changed(
                    conn, ctx, "connection.unassign", CONNECTION_UNASSIGNED_EVENT, row, target
                )

    async def _readable(self, ctx: TenantContext, connection_id: str) -> _Row:
        """The connection, if the caller may read it; else ``connection.not_found`` with no
        details, the answer an unknown id and another tenant's get (item 8)."""
        row = await self._read(ctx, connection_id)
        try:
            await self._authorizer.authorize(ctx, READ, row.target())
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError("connection.not_found", status=404) from None
            raise
        return row

    async def list_connection_assignments(
        self, ctx: TenantContext, connection_id: str, params: PageParams
    ) -> Page[ConnectionAssignment]:
        """``listConnectionAssignments`` (item 8): a connection's assignments, for who may read
        the connection (``connection.read``; ``connection.use`` is another permission and shows
        nothing), less the agents and workflows the caller may not read (``M01.filter_authorized``
        of ``agent.read`` or ``workflow.read``). A session or a key, decided on the kind alone.

        Keyset-paged on ``(assigned_at, id)`` over the assignments whose target the caller may
        read, as ``list_connections`` pages (oaf-api#186)."""
        self._admit("list_connection_assignments", ctx)
        row = await self._readable(ctx, connection_id)
        after = _keyset(params, ctx)
        agents = await self._authorizer.reach(ctx, "agent.read", "agent")
        workflows = await self._authorizer.reach(ctx, "workflow.read", "workflow")
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "SELECT id, target_kind, target_id, assigned_by, assigned_at, "
                        f"first_used_at FROM {SCHEMA}.connection_assignments "
                        "WHERE connection_id = :conn "
                        "AND CASE target_kind "
                        "WHEN 'agent' THEN CAST(:agents AS text[]) IS NULL "
                        "OR target_id = ANY(CAST(:agents AS text[])) "
                        "WHEN 'workflow' THEN CAST(:workflows AS text[]) IS NULL "
                        "OR target_id = ANY(CAST(:workflows AS text[])) END "
                        "AND (CAST(:at AS timestamptz) IS NULL "
                        "OR (assigned_at, id) > (CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY assigned_at, id LIMIT :limit"
                    ),
                    {
                        "conn": row.row_id,
                        "agents": None if agents is None else list(agents),
                        "workflows": None if workflows is None else list(workflows),
                        "at": after[0],
                        "id": after[1],
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"at": page[-1].assigned_at.isoformat(), "id": str(page[-1].id)}, ctx)
            if len(rows) > params.limit
            else None
        )
        items = []
        for r in page:
            target = Target(ref=TargetRef(kind=r.target_kind, id=r.target_id))
            if await self._authorizer.filter_authorized(ctx, f"{r.target_kind}.read", [target]):
                items.append(
                    ConnectionAssignment(
                        target_kind=r.target_kind,
                        target_id=r.target_id,
                        assigned_by=r.assigned_by,
                        assigned_at=r.assigned_at,
                        first_used_at=r.first_used_at,
                    )
                )
        return Page[ConnectionAssignment](items=items, next_cursor=cursor)

    async def list_target_connections(
        self, ctx: TenantContext, target: AssignmentTarget, params: PageParams
    ) -> Page[TargetConnection]:
        """``listTargetConnections`` (item 8): the connections assigned to an agent or workflow
        or named by its draft or live version, each with whether it is assigned to it and whether
        it is restricted, less the connections the caller may not read (``connection.read``).
        ``connection.assign_target_not_found`` for a target the caller may not read, the answer an
        unknown one gets (the API layer's read, ``TargetConnections``). A session or a key.

        Ordered by connection id over the ones the caller may read, as ``list_connections`` pages
        (oaf-api#186); the cursor is the last id read."""
        self._admit("list_target_connections", ctx)
        if self._targets is None:
            logger.error("listTargetConnections with no target reader bound; 503")
            raise ApiError("platform.unavailable", status=503)
        named = await self._targets.named_connections(ctx, target)
        named_ids = set()
        for connection_id in named:
            try:
                named_ids.add(to_uuid(connection_id, "conn"))
            except ApiError:
                continue  # an id that names no connection names nothing here either
        after = _id_cursor(params, ctx)
        readable = await self._readable_ids(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            assigned = {
                r.connection_id
                for r in (
                    await conn.execute(
                        text(
                            f"SELECT connection_id FROM {SCHEMA}.connection_assignments "
                            "WHERE target_kind = :kind AND target_id = :target"
                        ),
                        {"kind": target.target_kind, "target": target.target_id},
                    )
                ).all()
            }
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.connections WHERE id = ANY(:ids) "
                        "AND (CAST(:readable AS uuid[]) IS NULL "
                        "OR id = ANY(CAST(:readable AS uuid[]))) "
                        "AND (CAST(:after AS uuid) IS NULL OR id > CAST(:after AS uuid)) "
                        "ORDER BY id LIMIT :limit"
                    ),
                    {
                        "ids": sorted(assigned | named_ids),
                        "readable": readable,
                        "after": after,
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = [_row(r) for r in rows[: params.limit]]
        cursor = (
            encode_cursor({"id": str(page[-1].row_id)}, ctx) if len(rows) > params.limit else None
        )
        admitted = {
            t.ref.id
            for t in await self._authorizer.filter_authorized(ctx, READ, [r.target() for r in page])
        }
        items = [
            TargetConnection(
                connection=await self._view(ctx, r),
                assigned=r.row_id in assigned,
                restricted=r.restricted,
            )
            for r in page
            if r.public_id in admitted
        ]
        return Page[TargetConnection](items=items, next_cursor=cursor)

    async def _view(self, ctx: TenantContext, row: _Row) -> Connection:
        """The public view, with ``may_assign`` for this caller (item 8): a restricted connection,
        a signed-in person, and its creator or a workspace admin. An unrestricted one is answered
        as stored, with no further question asked."""
        if not row.restricted or ctx.credential != "session":
            return row.connection
        try:
            await self._creator_or_admin(ctx, row)
        except ApiError as exc:
            if exc.code != "connection.hosts_admin_only":
                raise
            return row.connection
        return row.connection.model_copy(update={"may_assign": True})

    def _routes(self, row: _Row) -> list[RouteSpec]:
        if row.handle is None:
            return []
        kind = self._kind(row.connection.kind)
        if kind.mail_routes:
            return mail_specs(row.info(), row.settings)
        hosts = set(row.connection.secret_hosts)
        fixed = kind.kernel_spec()
        if fixed is not None:
            expanded = route_specs_for(row.info(), fixed)
            return [s for s in expanded if s.base_url is not None and url_host(s.base_url) in hosts]
        return [
            spec
            for template in kind.route_templates
            if (spec := self._limits_route(row, kind, template, hosts)) is not None
        ]

    @staticmethod
    def _limits_route(
        row: _Row, kind: KindDefinition, template: TemplateDefinition, hosts: set[str]
    ) -> RouteSpec | None:
        if template.allowed_from != "limits" or not row.allowed or row.handle is None:
            return None
        base_url = _resolve(template.base_url, row.settings)
        if url_host(base_url) not in hosts:
            return None
        return RouteSpec(
            route=f"{row.public_id}.{template.name}",
            connection_id=row.public_id,
            template=template.name,
            delivery="brokered",
            base_url=base_url,
            inject_header=_resolve(template.inject_header, row.settings),
            inject_scheme=template.inject_scheme,
            inject_encoding=template.inject_encoding,
            secret_id=row.handle,
            secret_field=kind.secret_fields[0],
            allowed=row.allowed,
            # M05 point 3 (oaf-kernel#248): what a 401 on the route means.
            auth=kind.route_auth,
        )

    async def mint_spec(self, ctx: TenantContext, connection_id: str) -> MintSpec:
        """What M3 needs to mint for this connection (6.3 way 2): its kind and the **handle** of
        the secret, never a value, and at most an hour. ``connection.cannot_mint`` for a kind
        that cannot mint, or a connection with no secret yet. M3 itself refuses every OAuth kind
        in phase 3 (the ruling on oaf-api#40): which kinds M3 has a recipe for is M3's."""
        self._admit("mint_spec", ctx)
        await self._authorizer.authorize(ctx, USE, _target(connection_id))
        row = await self._read(ctx, connection_id)
        kind = self._kind(row.connection.kind)
        if not kind.mintable or row.handle is None:
            raise ApiError("connection.cannot_mint", status=409)
        return MintSpec(connection_id=row.public_id, kind=kind.kind, secret_id=row.handle)

    async def report_needs_attention(
        self, ctx: TenantContext, connection_id: str, reason: str
    ) -> None:
        """Mark the connection ``needs_attention`` (a revoked grant, a failed refresh or test, a
        refused mint) and emit ``tools.connection.needs_attention``, which M13 alerts on (6.3,
        6.13); audited. A connection already marked is left as it is, with no second event.

        The caller must hold ``connection.use`` on it: a run only for a bound connection and a job
        by its kind, both checked before the row is read; a person or key on the row.
        """
        self._admit("report_needs_attention", ctx)
        if reason not in NEEDS_ATTENTION_REASONS:
            raise _invalid()
        if ctx.credential in ("run", "job"):
            await self._authorizer.authorize(ctx, USE, _target(connection_id))
        else:
            row = await self._read(ctx, connection_id)
            await self._authorizer.authorize(ctx, USE, row.target())
        async with scoped_transaction(self._engine, ctx) as conn:
            current = await self._load(conn, connection_id, lock=True)
            if await self._mark_needs_attention(conn, ctx, current, reason):
                await self._record(
                    conn,
                    ctx,
                    "connection.needs_attention",
                    current.public_id,
                    None,
                    {"reason_code": reason},
                )

    async def _run_bound(self, ctx: TenantContext, connection_id: str) -> None:
        """A connection the run credential's own run uses (M05 amendment of 2026-11-20 points 1
        and 2): ``connection.use``, which M1 admits for a run only inside its recorded
        ``bound_connection_ids``, asked **before** the row is read. Refused, it is
        ``connection.not_found``, the answer a connection of another tenant and an unknown id get
        from the row read, so the three cannot be told apart."""
        try:
            await self._authorizer.authorize(ctx, USE, _target(connection_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError("connection.not_found", status=404) from None
            raise

    async def report_run_needs_attention(self, ctx: TenantContext, connection_id: str) -> None:
        """``ToolsInternalV1.report_connection_needs_attention`` (amended 2026-11-20,
        oaf-runner#5): the broker marks a connection its run uses ``needs_attention`` with reason
        ``revoked``. A run credential only; one the run is not bound to is ``connection.not_found``
        (``_run_bound``). Idempotent on the status (``_mark_needs_attention``)."""
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        await self._run_bound(ctx, connection_id)
        await self.report_needs_attention(ctx, connection_id, "revoked")

    async def request_token_refresh(
        self, ctx: TenantContext, connection_id: str
    ) -> TokenRefreshOutcome:
        """``Connections.request_token_refresh`` (amended 2026-11-20, oaf-runner#5): the broker,
        after a 401 on an ``oauth`` route, asks for one refresh of a connection its run uses.

        In order: a ``run`` credential only; ``connection.not_found`` for a connection the run is
        not bound to, another tenant's or an unknown one (``_run_bound``, then the walled read);
        ``connection.not_oauth`` for a kind that is not OAuth. Then, under the connection's row
        lock in one transaction: one already ``needs_attention`` answers ``failed``
        (``needs_attention``) with no provider call; one whose ``last_refresh_run`` is this run
        answers ``already_asked``; otherwise this run is written to ``last_refresh_run`` and the
        transaction commits **before** the provider is asked, so a second ask of the same run --
        from any broker process -- never reaches the provider.

        The refresh itself is the scheduled one (R6): ``oaf.enqueue_oauth_refresh`` queues the
        connection's job and the refresh worker runs it under that job's bound ``job``
        credential, through ``M10.proxy_fetch`` route kind ``oauth`` and
        ``M03.replace_secret_value``; a refusal by the provider marks ``refresh_failed`` there,
        with its one event. The answer is read from the row afterwards: a token version that
        moved is ``refreshed``; anything else is ``failed`` (``refresh_failed``). **Never a
        token**: the outcome names no value."""
        if ctx.credential not in KINDS_BY_OPERATION["request_token_refresh"]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        await self._run_bound(ctx, connection_id)
        row = await self._read(ctx, connection_id)
        if not self._kind(row.connection.kind).is_oauth:
            raise ApiError("connection.not_oauth", status=400)
        run = to_uuid(ctx.actor.id, "run")
        async with scoped_transaction(self._engine, ctx) as conn:
            current = await self._load(conn, connection_id, lock=True)
            if current.connection.status == "needs_attention":
                return TokenRefreshOutcome(outcome="failed", reason_key="needs_attention")
            seen = (
                await conn.execute(
                    text(
                        f"SELECT last_refresh_run, oauth_token_version FROM {SCHEMA}.connections "
                        "WHERE id = :id"
                    ),
                    {"id": current.row_id},
                )
            ).one()
            if seen.last_refresh_run == run:
                return TokenRefreshOutcome(outcome="already_asked")
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.connections SET last_refresh_run = :run, updated_at = :at "
                    "WHERE id = :id"
                ),
                {"run": run, "at": self.now(), "id": current.row_id},
            )
        if self._refresh_queue is not None:
            try:
                await self._refresh_queue.refresh_now(connection_id)
            except Exception as exc:  # noqa: BLE001 -- the answer is read from the row below
                logger.warning(
                    "on-use oauth refresh of %s did not run (%s)", connection_id, type(exc).__name__
                )
        async with scoped_transaction(self._engine, ctx) as conn:
            after = (
                await conn.execute(
                    text(
                        f"SELECT status, oauth_token_version FROM {SCHEMA}.connections "
                        "WHERE id = :id"
                    ),
                    {"id": current.row_id},
                )
            ).first()
        if (
            after is not None
            and after.status != "needs_attention"
            and after.oauth_token_version > seen.oauth_token_version
        ):
            return TokenRefreshOutcome(outcome="refreshed")
        return TokenRefreshOutcome(outcome="failed", reason_key="refresh_failed")

    async def refresh_access_token(self, ctx: TenantContext, connection_id: str) -> None:
        """Refresh an OAuth access token (R6): a ``job`` credential only, the token request through
        ``M10.proxy_fetch`` (R18), the new token set through ``M03.replace_secret_value``. The
        work is the OAuth service's (``oauth.py``)."""
        self._admit("refresh_access_token", ctx)
        if self._oauth is None:
            raise ApiError("platform.unavailable", status=503)
        await self._oauth.refresh(ctx, connection_id)


#: What a limit's path may hold: the RFC 3986 path characters but ``%``, ``{`` and ``}``. The
#: broker matches ``{number}`` as a variable segment (M10 ``allowed_path_matches``) and compares
#: the raw path before percent-decoding, and no contract defines a placeholder for a connection's
#: own limits, so a limit is a literal path and nothing else: the root ``/`` exactly, or segments
#: with no placeholder, no percent-encoded spelling of one path as another, no ``.`` or ``..``
#: segment and no empty one.
_LIMIT_PATH = re.compile(LIMIT_PATH_PATTERN)


def _check_limit_path(path: str) -> None:
    """``request.validation`` unless ``path`` is one literal path (``_LIMIT_PATH``)."""
    if (
        len(path) > 500
        or not _LIMIT_PATH.fullmatch(path)
        or any(seg in (".", "..") for seg in path.split("/"))
    ):
        raise _invalid()


def _id_cursor(params: PageParams, ctx: TenantContext) -> str | None:
    """The connection id a ``listTargetConnections`` cursor carries; ``request.bad_cursor`` for
    anything else."""
    if params.cursor is None:
        return None
    identifier = decode_cursor(params.cursor, ctx).get("id")
    try:
        return str(uuid.UUID(str(identifier)))
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None


def _keyset(params: PageParams, ctx: TenantContext) -> tuple[str | None, str | None]:
    """The ``(created_at, id)`` a connection cursor carries: a keyset, so an insert during paging
    cannot make a page repeat or skip a row."""
    if params.cursor is None:
        return None, None
    position = decode_cursor(params.cursor, ctx)
    at, identifier = position.get("at"), position.get("id")
    if not isinstance(at, str) or not isinstance(identifier, str):
        raise ApiError("request.bad_cursor", status=400)
    try:
        datetime.fromisoformat(at)
        uuid.UUID(identifier)
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None
    return at, identifier
