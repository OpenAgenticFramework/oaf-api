# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What a trigger firing's ``job`` credential may read of M6 and M8 (oaf-kernel#218, oaf-api#513).

A triggered start runs under the firing's bound ``job`` credential (ruling R6). M9 then reads, with
that credential, the definition the trigger pins: ``current_published`` (is the pin still the live
version) and ``get_frozen`` (the pinned version itself). M1's ``authorize`` admits a firing on its
own trigger only, so neither read can go through ``workflow.read`` or ``agent.read``: the
admission is the **binding**, never the kind and never a role.

The pin is M11's, read through ``oaf.bound_trigger_target()`` in the caller's scoped transaction,
as M9's ``start_triggered_run`` reads it. That definer takes the trigger from the calling
credential's own binding (never an argument), answers only for a live firing binding, only in the
caller's tenant, and holds the row ``FOR SHARE``. No row -- a plain job, a revoked or expired
firing, a trigger gone -- is ``None``, and every caller here refuses on ``None``.

The definer ships with ``oaf-triggers`` (``m11_triggers/0009_bound_trigger_target``) and is granted
to ``oaf_app``, the login every listener of this image runs as.
"""

from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_BINDING = text("SELECT source_kind, live FROM oaf.current_job_binding()")
_BOUND_TARGET = text(
    "SELECT target_kind, target_id, target_version FROM oaf.bound_trigger_target()"
)
#: The binding kinds M11's definer answers for (oaf-triggers' 0009).
FIRING_KINDS = frozenset(
    {"webhook_firing", "schedule_firing", "watcher_poll", "email_firing", "test_firing"}
)


@dataclass(frozen=True)
class TriggerPin:
    """The target the calling firing's trigger pins now: ``agent``, ``workflow`` or
    ``diagnostic``, its id and its version."""

    kind: str
    id: str
    version: int


async def bound_trigger_pin(conn: AsyncConnection) -> TriggerPin | None:
    """The pin of the trigger the ``job`` credential in scope is bound to, or ``None`` when the
    credential is bound to no live firing of this tenant.

    M1's own binding is read first, so a plain job (``oaf-triggers``' worker reading
    ``current_published``) never reaches M11's definer: it is answered ``None`` here and decided
    by ``job_ok`` as before. M11's definer checks the binding again itself."""
    binding = (await conn.execute(_BINDING)).first()
    if binding is None or not binding.live or binding.source_kind not in FIRING_KINDS:
        return None
    row = (await conn.execute(_BOUND_TARGET)).first()
    if row is None or row.target_kind is None or row.target_id is None:
        return None
    if row.target_version is None:
        return None
    return TriggerPin(
        kind=str(row.target_kind), id=str(row.target_id), version=int(row.target_version)
    )


def pins(pin: TriggerPin | None, kind: str, target_id: str, version: int | None = None) -> bool:
    """True when ``pin`` names exactly this definition (and this version, when one is given)."""
    if pin is None or pin.kind != kind or pin.id != target_id:
        return False
    return version is None or pin.version == version
