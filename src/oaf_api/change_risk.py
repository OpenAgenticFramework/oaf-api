# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The write boundary's check of an approved change (OpenAgenticFramework#597; contract M09
*Changing a target that has been published*, "The write enforces it"), shared by M06 and M08.

The classification itself is M09's (``oaf_kernel.contracts.m09_orchestrator.classify_call``);
this module only decides whether the ledger entry a write names approved exactly that write.
"""

import json
from collections.abc import Sequence
from typing import Any

from oaf_kernel.contracts.m06_agents import ChangedElement
from oaf_kernel.contracts.m09_orchestrator import CHANGE_RISK_TOOL_WRITES, LedgerEntry

__all__ = ["approval_covers"]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def approval_covers(
    entry: LedgerEntry,
    target_id: str,
    revision: int,
    elements: Sequence[ChangedElement],
    operation_id: str,
) -> bool:
    """Whether ``entry``'s ``change_risk`` admits this write: the entry is unsettled
    (``intended``: one key, one call), its tool makes ``operation_id``, a person approved it or
    the workspace setting waived it, and it names this target, this revision (the write's
    ``If-Match``) and **every** element the write changes, each with the same value. An approval
    to allow one host does not allow another, nor carry an edit the card did not show."""
    risk = entry.change_risk
    if (
        entry.state != "intended"
        or CHANGE_RISK_TOOL_WRITES.get(entry.tool.tool_id) != operation_id
        or risk is None
        or not risk.authorises()
        or risk.target != target_id
        or risk.revision != revision
    ):
        return False
    stored = {c.element: c.value for c in risk.changes}
    wanted = {e.element: e.value for e in elements}
    return stored.keys() == wanted.keys() and all(
        _canonical(stored[k]) == _canonical(wanted[k]) for k in wanted
    )
