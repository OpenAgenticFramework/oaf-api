# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin set-origins``: record a new address for an install (OpenAgenticFramework#108).

The recorded origins decide who the install trusts (CORS and the sign-in cookie, ADR 0009), so
the environment never replaces them: a stale or edited ``.env`` must not change that on a restart.
A restore brings back the old host's origins, and an operator who can no longer reach that address
cannot sign in to change them through ``PUT /v1/operator/origins``. This command makes the same
change from the host, under ``oaf_maint``, with the same checks and the same audit action.

It changes a recorded pair and never makes the first one: until setup records an address the
environment answers, and a row written here would end that early.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, TextIO

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.ids import new_id
from sqlalchemy import text

from oaf_api.db.login import login_engine
from oaf_api.m13_observability.audit import record_maintenance_entry
from oaf_api.m17_setup.origins import warnings_for

__all__ = ["COMMAND", "NothingRecorded", "add_parser", "set_origins"]

COMMAND = "set-origins"

_LOCK = text(
    "SELECT api_public_origin, ui_origins FROM m17_setup.install_settings WHERE id = 1 FOR UPDATE"
)
_UPDATE = text(
    "UPDATE m17_setup.install_settings SET api_public_origin = :api, "
    "ui_origins = CAST(:uis AS text[]), recorded_at = clock_timestamp() WHERE id = 1"
)


class NothingRecorded(Exception):
    """This install has recorded no origins, so there is nothing to move."""

    def __str__(self) -> str:
        return (
            "this install has not recorded an address yet, so nothing was changed. Setup records "
            "it from the environment when the first administrator is created"
        )


def add_parser(commands: Any, maint_role: str) -> None:
    sub = commands.add_parser(
        COMMAND,
        help="record a new address for this install, for example after a restore onto another host",
    )
    sub.add_argument(
        "--api", required=True, metavar="ORIGIN", help="the API's address, as a browser reaches it"
    )
    sub.add_argument(
        "--ui",
        action="append",
        required=True,
        metavar="ORIGIN",
        help="the UI's address (repeat for each one; links use the first)",
    )
    sub.add_argument(
        "--no-prompt",
        action="store_true",
        help=f"refuse rather than ask for the {maint_role} password",
    )


async def set_origins(conninfo: str, *, api: str, uis: Sequence[str], out: TextIO) -> None:
    """Replace the recorded pair, with its audit entry in the same transaction.

    The caller has checked ``api`` and ``uis`` with ``origins.check_origins``; the table's own
    constraints hold the same grammar.
    """
    after = {"api_public_origin": api, "ui_origins": list(uis)}
    engine = login_engine(conninfo)
    try:
        async with maintenance_transaction(engine) as conn:
            row = (await conn.execute(_LOCK)).one_or_none()
            if row is None:
                raise NothingRecorded
            before = {"api_public_origin": row.api_public_origin, "ui_origins": row.ui_origins}
            await conn.execute(_UPDATE, {"api": api, "uis": list(uis)})
            await record_maintenance_entry(
                conn,
                AuditEntry(
                    scope="installation",
                    tenant_id=None,
                    actor=Actor(kind="system", id="oaf-admin"),
                    source="system",
                    action="setup.origins_recorded",
                    target_kind="installation",
                    target_id="installation",
                    before=before,
                    after=after,
                    at=datetime.now(UTC),
                    request_id=new_id("req"),
                ),
            )
    finally:
        await engine.dispose()
    print(f"API address: {before['api_public_origin']} -> {api}", file=out)
    print(f"UI addresses: {', '.join(before['ui_origins'])} -> {', '.join(uis)}", file=out)
    for warning in warnings_for(api, list(uis)):
        print(f"warning: {_WARNINGS[warning]}", file=out)
    # Every sign-in check reads the record. File links, approval messages and webhook addresses
    # are still built from the environment.
    print("Sign-in uses the new addresses now. File, message and webhook links need them", file=out)
    print("in the install's .env too. Set these, then run `docker compose up -d`:", file=out)
    print(f"  OAF_API_PUBLIC_ORIGIN={api}", file=out)
    print(f"  OAF_ALLOWED_ORIGINS={json.dumps(list(uis))}", file=out)


_WARNINGS = {
    "not_https": "an address is plain http, so sign-ins and data are not encrypted on the network",
    "cross_site": "the UI and the API are on different sites, which some browsers restrict",
}
