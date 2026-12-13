# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The shipped connection kinds (contract M05 section 1; phase 3 Task 2, oaf-api#42).

``kinds.json`` is the catalogue, read once at import. Each entry is a ``KindDefinition``: the
kernel's ``ConnectionKind`` fields, plus what a phase 3 kind needs that the kernel model cannot
say yet:

* ``mail_routes`` (``imap_smtp``; M05 and M10 *Amendments (2026-11-20,
  OpenAgenticFramework#382)*, built for #668): the kind's two routes are the broker's mail routes,
  ``mail_read`` and ``mail_send``, expanded by the kernel's ``mail_route_specs`` from the
  connection's ``imap_host`` and ``smtp_host``; it is brokered, and its password never enters a
  box. ``delivery`` ``injected`` (P3S-4) is superseded and no shipped kind uses it.
* ``optional_settings``: the settings a connection may leave out. An ``imap_smtp`` connection
  with no ``imap_host`` only sends, and one with no ``sender`` sends from its user name;
* ``hosts_from``: the settings whose host starts the connection's ``secret_hosts``, for a kind
  with no fixed upstream (the three HTTP kinds name their own ``base_url``; ``imap_smtp`` its two
  servers). R29: ``secret_hosts`` starts as the kind's upstream host, and that host is the
  connection's here.
* a route template whose allowlist is **the connection's own** ``limits`` (``allowed_from``
  ``limits``), for the HTTP kinds: the kernel's routes carry exact entries only, never a path
  prefix, and only the connection's creator or an admin knows which exact requests an outside
  API should admit. A template whose base URL or header is ``{setting}`` takes that setting.
* ``test``: the one request ``testConnection`` makes (``M10.proxy_fetch``), and how the secret is
  added to it. ``basic_pair`` (``Basic base64(user:password)``) is a platform-side encoding only:
  the broker's encodings are ``raw`` and ``basic_x_access_token``, so ``http_basic`` has a test
  and no broker route. ``query`` (oaf-kernel#42) puts the key in the query string, under the name
  ``inject_header`` gives, for a service that takes it nowhere else (``serpapi``).

``kernel_spec()`` is the kernel's ``ConnectionKind`` for a kind whose routes the kernel can expand
by itself (``github_token``), so ``route_specs_for`` stays the one expansion of a fixed allowlist.
"""

import json
import re
from collections.abc import Mapping
from importlib import resources
from typing import Any, Literal
from urllib.parse import urlsplit

from oaf_kernel.contracts.m05_tools import ConnectionKind as KernelKind
from oaf_kernel.contracts.m05_tools import RouteAuth, RouteTemplate
from oaf_kernel.contracts.m10_runner import AllowedRequest, InjectEncoding
from oaf_kernel.errors import ApiError
from oaf_kernel.mail_routes import sender_valid
from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = [
    "KINDS",
    "KindDefinition",
    "KindTest",
    "TemplateDefinition",
    "check_base_url",
    "check_header_name",
    "check_host",
    "check_sender",
    "load_kinds",
]

_MODEL = ConfigDict(frozen=True, extra="forbid")

#: Settings each kind may take, and the one place their spelling is checked.
SETTING_NAMES = ("repository", "base_url", "header_name", "imap_host", "smtp_host", "sender")
#: ``http_api_key``'s header when the connection names none.
DEFAULT_KEY_HEADER = "X-API-Key"

# One DNS name or IPv4 address, lower case: labels of letters, digits and '-', 1-253 in all.
_HOST = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_HEADER = re.compile(r"^[A-Za-z0-9-]{1,64}$")
# Headers the platform or the transport owns: an API key is never sent under one of these.
_RESERVED_HEADERS = frozenset(
    {
        "host",
        "cookie",
        "set-cookie",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "te",
        "upgrade",
        "proxy-authorization",
        "forwarded",
    }
)


def _invalid() -> ApiError:
    return ApiError("request.validation", status=400)


def check_host(value: str) -> str:
    """A host name as ``secret_hosts`` holds it, lower case; ``request.validation`` otherwise."""
    host = value.strip().lower()
    if not _HOST.fullmatch(host):
        raise _invalid()
    return host


def check_sender(value: str) -> str:
    """One email address, by the rule the broker applies before it sends."""
    sender = value.strip()
    if not sender_valid(sender):
        raise _invalid()
    return sender


def check_base_url(value: str) -> str:
    """An ``https`` URL with a host and no user, query or fragment; a trailing ``/`` dropped."""
    if len(value) > 300 or any(c.isspace() for c in value) or "\\" in value:
        raise _invalid()
    parts = urlsplit(value)
    try:
        port = parts.port
    except ValueError:
        raise _invalid() from None
    if (
        parts.scheme != "https"
        or not parts.hostname
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
        or value.endswith(("?", "#"))
        or port == 0
    ):
        raise _invalid()
    check_host(parts.hostname)
    return value.rstrip("/")


def check_header_name(value: str) -> str:
    if not _HEADER.fullmatch(value):
        raise _invalid()
    lowered = value.lower()
    if lowered in _RESERVED_HEADERS or lowered.startswith(("x-forwarded-", "x-oaf-")):
        raise _invalid()
    return value


def url_host(url: str) -> str:
    host = urlsplit(url).hostname
    if host is None:  # pragma: no cover - every URL here was checked by check_base_url
        raise ValueError("a URL without a host")
    return host.lower()


class TemplateDefinition(BaseModel):
    """One route template. ``allowed_from`` ``kind`` is the kernel's ``RouteTemplate`` exactly;
    ``limits`` takes the connection's own exact entries, and ``base_url`` and ``inject_header``
    may name a setting as ``{setting}``."""

    model_config = _MODEL

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    base_url: str = Field(min_length=1)
    inject_header: str = Field(min_length=1)
    inject_scheme: str | None = None
    inject_encoding: InjectEncoding = "raw"
    allowed: tuple[AllowedRequest, ...] = ()
    allowed_from: Literal["kind", "limits"] = "kind"

    @model_validator(mode="after")
    def _a_kind_template_lists_its_requests(self) -> "TemplateDefinition":
        if (self.allowed_from == "kind") != bool(self.allowed):
            raise ValueError("a kind's template lists its requests; a limits template none")
        return self

    def kernel(self) -> RouteTemplate:
        return RouteTemplate(
            name=self.name,
            base_url=self.base_url,
            inject_header=self.inject_header,
            inject_scheme=self.inject_scheme,
            inject_encoding=self.inject_encoding,
            allowed=self.allowed,
        )


class KindTest(BaseModel):
    """The request ``testConnection`` makes and where the secret goes in it."""

    model_config = _MODEL

    base_url: str = Field(min_length=1)
    method: Literal["GET", "HEAD"] = "GET"
    path: str = Field(pattern=r"^/")
    inject_header: str = Field(min_length=1)
    inject_scheme: str | None = None
    inject_encoding: Literal["raw", "basic_pair", "query"] = "raw"

    @model_validator(mode="after")
    def _a_query_key_is_sent_as_it_is(self) -> "KindTest":
        if self.inject_encoding == "query" and self.inject_scheme is not None:
            raise ValueError("a key in the query string has no scheme")
        return self


class KindDefinition(BaseModel):
    """One ``kinds.json`` entry (the module docstring says what each field beyond the kernel's
    is for)."""

    model_config = _MODEL

    kind: str = Field(pattern=r"^[a-z][a-z0-9_]{0,59}$")
    auth_method: Literal["api_key", "oauth", "basic", "ssh_key", "aws_key_pair"]
    secret_kind: str = Field(min_length=1)
    secret_fields: tuple[str, ...] = Field(min_length=1)
    settings: tuple[str, ...] = ()
    #: The settings a connection may leave out.
    optional_settings: tuple[str, ...] = ()
    secret_hosts: tuple[str, ...] = ()
    hosts_from: tuple[str, ...] = ()
    delivery: Literal["brokered", "injected"]
    mintable: bool
    can_enter_box: bool
    route_templates: tuple[TemplateDefinition, ...] = ()
    test: KindTest | None = None
    #: The kind's routes are the broker's two mail routes (see the module docstring).
    mail_routes: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> "KindDefinition":
        if any(s not in SETTING_NAMES for s in self.settings):
            raise ValueError(f"{self.kind}: an unknown setting")
        if not set(self.optional_settings) <= set(self.settings):
            raise ValueError(f"{self.kind}: only its own settings are optional")
        if self.hosts_from and set(self.hosts_from) <= set(self.optional_settings):
            raise ValueError(f"{self.kind}: at least one host is always named")
        if not set(self.hosts_from) <= set(self.settings):
            raise ValueError(f"{self.kind}: hosts come from its own settings")
        if not self.secret_hosts and not self.hosts_from:
            raise ValueError(f"{self.kind}: a secret goes to at least one host")
        if self.delivery == "injected" or self.can_enter_box:
            # OpenAgenticFramework#668, the fix for #713: no connection secret is ever written into
            # a box, so the catalogue refuses a kind that would enter one (M05 amendment of
            # 2026-12-02, point 4). A kind added to way 3 needs a ruling first.
            raise ValueError(f"{self.kind}: no kind enters the box")
        if self.mail_routes and (
            self.delivery != "brokered"
            or self.route_templates
            or self.hosts_from != ("imap_host", "smtp_host")
        ):
            raise ValueError(f"{self.kind}: mail routes are brokered, from the two mail hosts")
        return self

    @property
    def is_oauth(self) -> bool:
        return self.auth_method == "oauth"

    @property
    def route_auth(self) -> RouteAuth:
        """What a 401 on this kind's routes means (M05 amendment of 2026-11-20 point 3): ``oauth``
        exactly when the route's credential is a stored OAuth access token -- the auth method is
        ``oauth`` and the delivery ``brokered`` -- and ``api_key`` for every other kind. The
        kernel's ``route_auth_for`` decides the same for a kernel kind; ``kernel_spec`` routes get
        it from there, ``limits`` routes from here."""
        return "oauth" if self.auth_method == "oauth" and self.delivery == "brokered" else "api_key"

    def kernel_spec(self) -> KernelKind | None:
        """The kernel's kind, when every template is a fixed one the kernel expands."""
        if (
            self.delivery != "brokered"
            or not self.route_templates
            or any(t.allowed_from != "kind" for t in self.route_templates)
        ):
            return None
        return KernelKind(
            kind=self.kind,
            auth_method=self.auth_method,
            secret_kind=self.secret_kind,
            secret_fields=self.secret_fields,
            settings=self.settings,
            secret_hosts=self.secret_hosts,
            delivery="brokered",
            mintable=self.mintable,
            can_enter_box=self.can_enter_box,
            route_templates=tuple(t.kernel() for t in self.route_templates),
        )


def load_kinds(document: Mapping[str, Any]) -> dict[str, KindDefinition]:
    """The kinds of ``{"kinds": [...]}``, by slug. A defect is the release's: it fails at import."""
    kinds = [KindDefinition.model_validate(item) for item in document["kinds"]]
    by_slug = {k.kind: k for k in kinds}
    if len(by_slug) != len(kinds):
        raise ValueError("a connection kind is listed twice")
    return by_slug


def _read() -> Any:
    return json.loads(
        resources.files(__package__).joinpath("kinds.json").read_text(encoding="utf-8")
    )


KINDS: dict[str, KindDefinition] = load_kinds(_read())
