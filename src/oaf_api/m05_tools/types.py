# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The public shapes of M5's slice 2 routes (contract M05 section 3, *Tools* and *Connections*).

**Why these are declared here and not imported from the kernel.** The kernel's ``m05_tools``
contract carries what crosses a process boundary -- ``ConnectionInfo``, ``RouteSpec`` and the
descriptors -- because another repository compiles against them. ``Connection``,
``ConnectionKind`` and ``Tool`` are this document's own response shapes, so they live with the
routes that answer them, the way M4's and M6's page types do.

**Nothing here carries a secret or its handle.** ``ConnectionSecret.token`` is a ``SecretStr``, so
the generated document marks it ``writeOnly``; no response model in this file has a field for a
secret value **or** for the vault handle (``ConnectionInfo.secret_id`` is the in-process and
internal shape, never the public one).

**Request and response shapes are separate models** where both directions carry the same idea
(``NewConnectionSettings`` and ``ConnectionSettings``): a model FastAPI sees in a body and in a
response is split into ``-Input`` and ``-Output`` schemas, names the kernel's schema-name rule
refuses (the same measurement M4's ``SpendLimitChange`` and M6's ``AgentModelChoice`` record).
"""

from typing import Any, Literal

from oaf_kernel.contracts.m05_tools import (
    MAX_ASSIGN_TO,
    AssignmentTargetKind,
    ConnectionAssignment,
    ConnectionStatus,
    ToolDescriptor,
)
from oaf_kernel.contracts.m05_tools import ToolSummary as CatalogueToolSummary
from oaf_kernel.pagination import Page
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr, field_validator

__all__ = [
    "AssignTo",
    "Connection",
    "ConnectionLimit",
    "ConnectionTest",
    "NewConnectionLimit",
    "ReplaceConnectionSecretRequest",
    "UpdateConnectionRequest",
    "ConnectionKind",
    "ConnectionKindPage",
    "ConnectionPage",
    "ConnectionSecret",
    "ConnectionSettings",
    "NewConnectionSettings",
    "CreateConnectionRequest",
    "CreateOAuthAppRequest",
    "OAuthApp",
    "OAuthAppPage",
    "OAuthProvider",
    "StartConnectionOAuthRequest",
    "StartConnectionOAuthResponse",
    "Tool",
    "ToolSummary",
    "ToolSummaryPage",
]

_REQUEST = ConfigDict(extra="forbid", hide_input_in_errors=True)


class ConnectionSecret(BaseModel):
    """``createConnection``'s and ``replaceConnectionSecret``'s ``secret``: the kind's secret
    fields, **write-only**.

    ``github_token`` and ``http_bearer`` take ``token``, ``http_api_key`` ``api_key``,
    ``http_basic`` and ``imap_smtp`` ``username`` and ``password``; an OAuth kind takes none (its
    tokens come from the consent, oaf-api#43). Each field is optional at the schema so that a
    missing one is answered ``connection.secret_required`` by the service, as the contract names
    it, rather than a generic validation error. An unknown field is refused, and refused without
    echoing what was sent (``hide_input_in_errors``): a value posted under a misspelt key is still
    a secret.
    """

    model_config = _REQUEST

    token: SecretStr | None = Field(default=None, max_length=1000)
    api_key: SecretStr | None = Field(default=None, max_length=1000)
    username: SecretStr | None = Field(default=None, max_length=320)
    password: SecretStr | None = Field(default=None, max_length=1000)


class NewConnectionSettings(BaseModel):
    """``createConnection``'s ``settings``: the kind's non-secret settings (S10-1; oaf-api#42).

    Plain strings at the schema, checked by the service, so that every malformed value is
    answered with the code the contract names for it (``connection.repository_invalid`` for a
    repository) and not a generic 422 for some shapes and that code for others. A setting the
    kind does not take is ``request.validation``.
    """

    model_config = ConfigDict(extra="forbid", title="NewConnectionSettings")

    repository: str | None = Field(default=None, max_length=300)
    base_url: str | None = Field(default=None, max_length=300)
    header_name: str | None = Field(default=None, max_length=64)
    imap_host: str | None = Field(default=None, max_length=253)
    smtp_host: str | None = Field(default=None, max_length=253)
    sender: str | None = Field(default=None, max_length=320)


#: The root ``/`` exactly, or one or more non-empty segments of RFC 3986 path characters but ``%``,
#: ``{`` and ``}``.
LIMIT_PATH_PATTERN = r"^(/|(/[A-Za-z0-9._~!$&'()*+,;=:@-]+)+)$"


class NewConnectionLimit(BaseModel):
    """One exact request a connection's HTTP route admits (``updateConnection``'s ``limits``): a
    method, a path under the connection's base URL, and the query keys it may carry. Never a
    prefix: the broker matches each entry exactly (M10 section 3)."""

    model_config = ConfigDict(extra="forbid", title="NewConnectionLimit")

    method: str = Field(pattern=r"^(GET|HEAD|POST|PUT|PATCH|DELETE)$")
    #: A literal path: the root ``/`` exactly, or segments with no ``{`` or ``}`` (the broker's
    #: placeholder syntax), no ``%``, and no empty, ``.`` or ``..`` segment. The service checks
    #: it again (``_check_limit_path``).
    path: str = Field(min_length=1, max_length=500, pattern=LIMIT_PATH_PATTERN)
    query_keys: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("path")
    @classmethod
    def _no_dot_segment(cls, path: str) -> str:
        if any(segment in (".", "..") for segment in path.split("/")):
            raise ValueError("a limit's path has no '.' or '..' segment")
        return path


class UpdateConnectionRequest(BaseModel):
    """``updateConnection``'s body. Each field is changed only when given. ``team_id`` (team
    sharing) is deferred, so it is not accepted here rather than accepted and ignored."""

    model_config = _REQUEST

    name: str | None = Field(default=None, min_length=1, max_length=120)
    enters_box: bool | None = None
    secret_hosts: list[str] | None = Field(default=None, max_length=20)
    limits: list[NewConnectionLimit] | None = Field(default=None, max_length=50)
    #: Whether imported API operations may use this connection's secret (M05 B3; the creator or a
    #: tenant admin only, as for ``secret_hosts``).
    allows_imported_operations: bool | None = None


class ReplaceConnectionSecretRequest(BaseModel):
    """``replaceConnectionSecret``'s body: the new secret, **write-only**."""

    model_config = _REQUEST

    secret: ConnectionSecret | None = None


class ConnectionTest(BaseModel):
    """``testConnection``'s answer when nothing failed. A failed test is
    ``connection.test_failed``, whatever made it fail (R18).

    ``ok`` is true only when the key was checked and accepted. When the service answered the test
    request without the key as well, nothing says the key works: ``ok`` is false and
    ``reason_code`` is ``key_not_checked`` (OpenAgenticFramework#757)."""

    ok: bool = Field(description="True only when the service accepted the key on the test request.")
    reason_code: str | None = Field(
        description=(
            "null when the key was checked and accepted; `key_not_checked` when the service "
            "answered the test request without the key too, so the key was not checked."
        )
    )


class AssignTo(BaseModel):
    """One agent or workflow of ``createConnection``'s ``assign_to``: the kernel's
    ``AssignmentTarget``, bounded as the stored row is."""

    model_config = _REQUEST

    target_kind: AssignmentTargetKind
    target_id: str = Field(min_length=1, max_length=80)


class CreateConnectionRequest(BaseModel):
    """``createConnection``'s body. ``team_id`` (team sharing) is deferred, so it is not accepted
    here rather than accepted and ignored."""

    model_config = _REQUEST

    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(min_length=1, max_length=60)
    secret: ConnectionSecret | None = None
    settings: NewConnectionSettings | None = None
    #: The agents and workflows that may use the new connection (OpenAgenticFramework#671 item
    #: 7, release 2): a restricted kind's only, a signed-in person's only, each checked as an
    #: assignment. At most 20 entries **submitted**, a repeat counted; within the bound a repeat is
    #: one assignment. Absent, the request is the one every earlier release took.
    assign_to: list["AssignTo"] | None = Field(default=None, max_length=MAX_ASSIGN_TO)


class ConnectionSettings(BaseModel):
    """A connection's non-secret settings as the API answers them: ``None`` for a setting its
    kind does not take."""

    repository: str | None
    base_url: str | None = None
    header_name: str | None = None
    imap_host: str | None = None
    smtp_host: str | None = None
    sender: str | None = None


class ConnectionLimit(BaseModel):
    """One exact request the connection's HTTP route admits, as the API answers it."""

    method: str
    path: str
    query_keys: list[str]


class ConnectionUser(BaseModel):
    """One agent or workflow that uses a connection (oaf-ui#138)."""

    id: str
    name: str


class ConnectionUsage(BaseModel):
    """What uses a connection (oaf-ui#138): the agents and workflows whose draft or live version
    names it, as ``listTargetConnections`` reads a target, oldest first. Only the ones the caller
    may read are listed; the others in the caller's workspace are only counted in ``hidden``, with
    no id and no name, so removing it can say "and N more you cannot see". An agent whose draft
    the caller may not see (neither edit nor test rights) is listed only when its published
    version names the connection, under that version's name, as ``getAgent`` shows it."""

    agents: list[ConnectionUser]
    workflows: list[ConnectionUser]
    #: Agents and workflows in the caller's workspace that use it and the caller may not read.
    hidden: int = Field(ge=0)


class Connection(BaseModel):
    """One connection as ``createConnection``, ``getConnection`` and ``listConnections`` answer it.

    No secret and no handle to one (rules 6). ``secret_hosts`` is where the connection's secret may
    ever be sent (R29); ``enters_box`` is set only by a tenant admin, and only for a kind that can
    enter the box (6.3 way 3). ``limits`` are the exact requests an HTTP kind's route admits.
    """

    id: str
    name: str
    kind: str
    status: ConnectionStatus
    settings: ConnectionSettings
    secret_hosts: list[str]
    enters_box: bool
    limits: list[ConnectionLimit] = Field(default_factory=list)
    allows_imported_operations: bool = False
    last_tested_at: AwareDatetime | None
    last_used_at: AwareDatetime | None
    created_by: str
    created_at: AwareDatetime
    #: OpenAgenticFramework#671 item 8: usable only by the agents and workflows it is assigned to.
    #: False for every connection in release 1.
    assignment_required: bool = False
    #: Whether the caller may choose who uses it: it is restricted, the caller is a signed-in
    #: person, and they are its creator or a workspace admin (item 7). Release 1 registers no
    #: operation that assigns, and no connection is restricted, so it is false.
    may_assign: bool = False
    #: ``getConnection`` only (oaf-ui#138): the agents and workflows that use it. Null on every
    #: other answer, and when this process cannot read M6 and M8.
    used_by: ConnectionUsage | None = None


class ConnectionPage(Page[Connection]):
    """``listConnections``' response; a titled subclass for the reason ``ProviderPage`` gives."""

    model_config = ConfigDict(title="ConnectionPage")


class ConnectionAssignmentPage(Page[ConnectionAssignment]):
    """``listConnectionAssignments``' response (OpenAgenticFramework#671 item 8): one connection's
    assignments, less the agents and workflows the caller may not read."""

    model_config = ConfigDict(title="ConnectionAssignmentPage")


class TargetConnection(BaseModel):
    """``listTargetConnections``' row (OpenAgenticFramework#671 item 8): a connection assigned to
    the agent or workflow, or named by its draft or live version, as the caller may read it;
    whether it is assigned to that target, and whether it is restricted."""

    model_config = ConfigDict(title="TargetConnection")

    connection: Connection
    assigned: bool
    restricted: bool


class TargetConnectionPage(Page[TargetConnection]):
    """``listTargetConnections``' response."""

    model_config = ConfigDict(title="TargetConnectionPage")


#: What the operator must set up before a connection of a kind can be completed on this install
#: (OpenAgenticFramework#667): the workspace's OAuth app for the kind's provider, an API address
#: the provider accepts as a redirect, or the mail route the email kind needs.
SetupNeeded = Literal["oauth_app", "public_https_address", "mail_route"]


class ConnectionKind(BaseModel):
    """One shipped connection kind as ``listConnectionKinds`` answers it.

    What a client needs to build the connection form: which secret fields to ask for, which
    settings, and where the secret will be sent. The route templates and their allowlists are the
    broker's business and are not part of this answer.
    """

    kind: str
    auth_method: Literal["api_key", "oauth", "basic", "ssh_key", "aws_key_pair"]
    secret_fields: list[str]
    settings: list[str]
    #: The ones of ``settings`` a connection may leave out.
    optional_settings: list[str] = Field(default_factory=list)
    secret_hosts: list[str]
    #: The settings whose host starts a new connection's ``secret_hosts``, for a kind with no
    #: fixed upstream.
    hosts_from: list[str]
    delivery: Literal["brokered", "injected"]
    mintable: bool
    can_enter_box: bool
    #: Empty when a connection of this kind can be completed here. Guidance, never a permission.
    setup_needed: list[SetupNeeded] = Field(default_factory=list)


class ConnectionKindPage(Page[ConnectionKind]):
    model_config = ConfigDict(title="ConnectionKindPage")


def _no_default(schema: dict[str, Any]) -> None:
    """A field left out of the answer at its default: the document must not promise the value."""
    schema.pop("default", None)


class ToolSummary(CatalogueToolSummary):
    """The kernel's ``ToolSummary``, and whether only the assistant can use the tool."""

    #: A tool of ``oaf/assistant``: listed, because an approval card and a run's page read
    #: its name here, and refused in an agent or a workflow, so nothing should offer it for one
    #: (oaf-api#175).
    #: Left out of the answer when false, so the document shows it as optional, with no default.
    assistant_only: bool = Field(
        default=False,
        exclude_if=lambda v: v is False,
        json_schema_extra=_no_default,
    )


class ToolSummaryPage(Page[ToolSummary]):
    """``listTools``' response: a page of matches and, on the first page of a query with
    ``with_general``, the general web tools that did not match (M05 B7, the kernel's
    ``ToolList``)."""

    model_config = ConfigDict(title="ToolSummaryPage")

    general: list[ToolSummary] = Field(default_factory=list)


class Tool(ToolDescriptor):
    """``getTool``'s response: the newest schema version's descriptor, and every schema version
    of the tool (section 3)."""

    schema_versions: list[int] = Field(min_length=1)


# --------------------------------------------------------------------------- OAuth (oaf-api#43)

#: The OAuth providers a tenant's own app may be for in phase 3 (P3S-2): the providers of the
#: shipped OAuth kinds, ``gmail`` and ``google_calendar`` (Google) and ``github_oauth`` (GitHub).
OAuthProvider = Literal["google", "github"]


class OAuthApp(BaseModel):
    """A tenant's own OAuth client (contract M05 section 3, *Connections*). Never its secret, and
    never the vault handle of it."""

    id: str
    provider: str
    client_id: str
    created_by: str
    created_at: AwareDatetime


class OAuthAppPage(Page[OAuthApp]):
    """``listOAuthApps``' response; titled for the reason ``ConnectionPage`` is."""

    model_config = ConfigDict(title="OAuthAppPage")


class CreateOAuthAppRequest(BaseModel):
    """``createOAuthApp``. ``provider`` is a plain string at the schema so an unknown one is
    answered ``oauth_app.provider_unknown``, as the contract names it; ``client_secret`` is
    write-only. ``installation_id`` (a per-buyer app) is phase 5 and refused before then."""

    model_config = _REQUEST

    provider: str = Field(min_length=1, max_length=60)
    client_id: str = Field(min_length=1, max_length=512)
    client_secret: SecretStr = Field(min_length=1, max_length=4096)
    installation_id: str | None = Field(default=None, max_length=80)


class StartConnectionOAuthRequest(BaseModel):
    """``startConnectionOAuth``. ``oauth_app`` is ``tenant`` in phase 3; ``platform`` and a
    per-buyer app id answer ``oauth_app.not_found`` (P3S-2). ``redirect_after`` must be on one of
    the installation's recorded UI origins."""

    model_config = _REQUEST

    oauth_app: str = Field(min_length=1, max_length=80)
    redirect_after: str = Field(min_length=1, max_length=2048)


class StartConnectionOAuthResponse(BaseModel):
    """Where to send the browser for the consent."""

    authorize_url: str
