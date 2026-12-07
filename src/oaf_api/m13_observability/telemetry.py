# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenTelemetry export settings (contract M13 sections 1-3, ``Telemetry``; design 6.13, 9).

**Opt-in, and off until an operator turns it on.** ``telemetry_settings`` is one row, created
disabled with no endpoint. ``setup_telemetry`` exports nothing unless the row is enabled, and the
table's own ``CHECK`` refuses an enabled row with no endpoint, so "on" always names somewhere to
send to.

**No setting can hold a secret** (section 1, fix round 1; README C33). There is no header column
at all: a backend that needs an authentication header is reached through an OpenTelemetry Collector
the operator runs. The request is exactly ``{enabled, endpoint, protocol}``; any other key -- a
``headers`` map among them -- is ``telemetry.settings_invalid`` and nothing is stored. The endpoint
is the other place a credential could ride, so it is refused when it carries one of the URL parts
credentials are put in: a user or password (``user:pass@host``), a query or a fragment. The same
rule is the table's ``CHECK``, so a write that skipped this module still could not store one.

**What leaves the process is the kernel's business.** ``setup_telemetry`` puts every span, metric
and log record behind ``ALLOWED_ATTRIBUTES`` and the masking filter before any exporter sees it, so
ids, timings and counts leave and tenant data, credentials and their hashes do not (section 2,
*The OpenTelemetry rule*). This module only decides whether, where and how.

**Read at start, with no credential** (section 2's ``telemetry_settings`` row: "every service at
start", kinds none). A change is picked up by each process at its next start; OpenTelemetry keeps
one provider per process, set once. A read that fails leaves export off and says so in the log:
telemetry is never a reason for a process not to start.
"""

import logging
import re
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection
from oaf_kernel.telemetry import ALLOWED_ATTRIBUTES, setup_telemetry
from oaf_kernel.telemetry import TelemetrySettings as ExportSettings
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m13_observability.audit import PostgresAuditLog

__all__ = [
    "ENDPOINT",
    "PostgresTelemetry",
    "TelemetrySettings",
    "export_settings",
    "start_telemetry",
]

logger = logging.getLogger(__name__)

ExportProtocol = Literal["grpc", "http/protobuf"]

# ``scheme://host[:port][/path]``: no user or password, no query and no fragment, no whitespace.
# The migration's ``CHECK`` is the same pattern, so the two cannot disagree about what is stored.
ENDPOINT = re.compile(r"https?://[^\s/?#@]+(/[^\s?#@]*)?")
ENDPOINT_MAX = 2048

_READ = text(
    "SELECT enabled, endpoint, protocol FROM m13_observability.telemetry_settings WHERE only_row"
)
_WRITE = text(
    "UPDATE m13_observability.telemetry_settings "
    "SET enabled = :enabled, endpoint = :endpoint, protocol = :protocol, updated_at = now() "
    "WHERE only_row"
)

AUDIT_ACTION = "telemetry.settings_changed"


class TelemetrySettings(BaseModel):
    """``updateTelemetrySettings``' body and both operations' answer: exactly the three fields.

    ``endpoint`` and ``protocol`` may be absent only while export is off; turning it on names both.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool
    endpoint: str | None = None
    protocol: ExportProtocol | None = None

    @field_validator("endpoint")
    @classmethod
    def _no_credential_in_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) > ENDPOINT_MAX or ENDPOINT.fullmatch(value) is None:
            raise ValueError("endpoint is an http(s) URL with no user, password, query or fragment")
        # The pattern admits any characters after the host; the port is checked here, at PUT, so
        # a value the exporters cannot use is refused before it is stored. ``port`` raises for a
        # port that is not a number in 0-65535.
        parts = urlsplit(value)
        port = parts.port
        if not parts.hostname or port == 0:
            raise ValueError("endpoint names a host and, if any, a port from 1 to 65535")
        return value

    @model_validator(mode="after")
    def _on_names_where(self) -> "TelemetrySettings":
        if self.enabled and (self.endpoint is None or self.protocol is None):
            raise ValueError("an enabled export names its endpoint and protocol")
        return self


def _invalid() -> ApiError:
    return ApiError("telemetry.settings_invalid", status=400)


def parse_change(body: Any) -> TelemetrySettings:
    """The body as sent, validated whole. Anything that is not exactly the three fields with
    valid values is ``telemetry.settings_invalid``; the validation error is not echoed, since its
    ``input`` would repeat whatever the caller put in the field."""
    if not isinstance(body, dict):
        raise _invalid()
    try:
        return TelemetrySettings.model_validate(body)
    except ValidationError:
        raise _invalid() from None


def export_settings(stored: TelemetrySettings) -> ExportSettings | None:
    """What ``setup_telemetry`` is handed: the kernel's settings when export is on, else
    ``None`` -- which is "export nothing", never a default endpoint."""
    if not stored.enabled or stored.endpoint is None or stored.protocol is None:
        return None
    return ExportSettings(enabled=True, endpoint=stored.endpoint, protocol=stored.protocol)


class PostgresTelemetry:
    """M13's ``Telemetry``, and the operator's two operations, over ``telemetry_settings``."""

    def __init__(self, engine: AsyncEngine, audit: PostgresAuditLog | None = None) -> None:
        self._engine = engine
        self._audit = audit

    async def stored(self) -> TelemetrySettings:
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_READ)).one()
        return TelemetrySettings(enabled=row.enabled, endpoint=row.endpoint, protocol=row.protocol)

    async def telemetry_settings(self) -> dict[str, Any]:
        """Section 2's ``telemetry_settings``: endpoint, protocol, enabled and the attribute
        allow-list. Never a secret -- there is none to return."""
        return {
            **(await self.stored()).model_dump(),
            "allowed_attributes": sorted(ALLOWED_ATTRIBUTES),
        }

    async def update_telemetry_settings(self, ctx: TenantContext, body: Any) -> TelemetrySettings:
        """``updateTelemetrySettings``. The caller has run M1's operator check; this validates,
        stores and records the change on the installation stream. The entry names the switch and
        the protocol, not the endpoint: an address is not a secret, but the audit stream is read
        for what was decided, and a hostname adds nothing to that."""
        change = parse_change(body)
        if self._audit is None:
            # No change is stored without its entry; a process built without the audit log cannot
            # make one.
            raise ApiError("platform.unavailable", status=503)
        # One transaction: the row and its installation entry commit together or not at all. M13's
        # audit joins a published connection only when it is bound to this same context, which
        # ``scoped_transaction`` has just done (the pattern of M1's ``configureSignInProvider``).
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(_WRITE, change.model_dump())
            published = current_connection.set(conn)
            try:
                await self._audit.record_installation_audit(
                    ctx,
                    AuditEntry(
                        scope="installation",
                        tenant_id=None,
                        actor=Actor(kind=ctx.actor.kind, id=ctx.actor.id),
                        source=ctx.source,
                        action=AUDIT_ACTION,
                        target_kind="telemetry_settings",
                        target_id="installation",
                        before=None,
                        after={"enabled": change.enabled, "protocol": change.protocol},
                        at=datetime.now(UTC),
                        request_id=ctx.request_id,
                    ),
                )
            finally:
                current_connection.reset(published)
        return change


# OpenTelemetry keeps one provider of each kind per process; a second ``setup_telemetry`` would
# warn and be ignored. Tests build many apps in one process, so the first start decides.
_started: dict[str, bool] = {"done": False}


async def start_telemetry(
    service_name: str, engine: AsyncEngine, *, service_version: str | None = None
) -> bool:
    """Read the settings and start the exporters; ``True`` when export was turned on.

    Off when the row is disabled (the default), and off -- logged by exception type only -- when
    the row cannot be read (an installation that has not migrated yet, a login without the
    privilege) or when the exporters cannot be built from what is stored. A stored setting never
    stops a service from starting, and the log line names no endpoint. Never raises.
    """
    if _started["done"]:
        return False
    try:
        settings = export_settings(await PostgresTelemetry(engine).stored())
    except Exception as exc:  # noqa: BLE001 -- export is optional; starting is not
        logger.warning(
            "telemetry settings not read (%s): OpenTelemetry export is off", type(exc).__name__
        )
        return False
    if settings is None:
        return False
    try:
        setup_telemetry(service_name, settings, service_version=service_version)
    except Exception as exc:  # noqa: BLE001 -- a bad stored endpoint must not stop the service
        logger.warning(
            "telemetry exporters not started (%s): OpenTelemetry export is off",
            type(exc).__name__,
        )
        return False
    _started["done"] = True
    logger.info("OpenTelemetry export on (protocol %s)", settings.protocol)
    return True
