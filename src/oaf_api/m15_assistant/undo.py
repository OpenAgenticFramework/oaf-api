# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The assistant's undo (contract M15 rule 7, rulings R19 and R32; oaf-api#53, phase 3 Task 9).

**Where a reversal comes from.** ``record_change`` derives it once, server side, from the audit
entry of the forward call; the box never supplies one. Two derivations, one per kind of entry:

* the kernel's ``derive_reversal`` (``oaf_kernel.undo``), the undo table: ``createAgent`` and
  ``createWorkflow`` reverse to a delete of what they created, ``updateAgentDraft`` to the audited
  ``before`` values of exactly the fields it changed. M6 audits those values.
* ``derive_draft_edit_reversal`` (here) for ``updateWorkflowDraft``. M8's audit entry names the
  changed fields and the revision on each side, **never their values** (a graph carries code node
  source and settings text, which can hold a secret; oaf-api#503), so the kernel's derivation
  answers "not undoable" for it. M8 keeps each draft write's replaced values in its own
  ``draft_edits`` table (its revision ``0005_draft_edits``), and the reversal recorded here is a
  **reference** to that edit: ``body`` is ``{"restore_edit": {"revision_before": B, "fields":
  [...]}}`` and ``if_match`` the revision the edit left. The values themselves are read from M8 at
  undo time, under the undoing user's own session, and never stored in M15 or returned by
  ``listAssistantChanges``.

**What undo checks, in order** (``PostgresAssistant.undo``): the change is the caller's own
conversation's (an admin is ``auth.forbidden``, anyone else ``assistant.change_not_found``); it has
a reversal and is still ``applied`` (else ``assistant.change_not_undoable``); its target's draft
revision is still the one the change left, for an agent its robot is still the one the change left
(``changes.robot_after``), and, for the undo of a create, the target has no published version (else
``assistant.change_superseded``, and the change is marked so).

**Why the robot too.** The kernel's guarantee (``oaf_kernel.undo``) is that an undo never
overwrites a person's later edit, and the revision is how that is seen. An agent's robot is
metadata: a change of ``avatar_seed`` alone moves no draft revision (M6's ``_robot_only``), so the
revision cannot see that edit and the robot is compared beside it. Every other person's edit of an
agent, and every edit of a workflow, still moves the revision. Only then
is the edit lock taken and the reversing call made, under ``M01.on_behalf_of_undo_context`` bound
to that operation, that target, the call's body digest and its ``If-Match``; nothing is written
when any check fails. The change row stays locked for the whole undo and moves to ``undone`` in
that transaction, so a concurrent second undo is ``already_undone``.
"""

from typing import Any

from oaf_kernel.audit import AuditEntry
from oaf_kernel.contracts.m15_assistant import ChangeIn, ReversingCall
from oaf_kernel.undo import REVISION_KEY, audited_revision, derive_reversal

__all__ = [
    "DELETES",
    "DRAFT_EDIT_KEY",
    "LOCK_OPERATIONS",
    "audited_robot",
    "derive",
    "derive_draft_edit_reversal",
    "draft_edit_reference",
]

#: The forward operation whose reversal is a reference to M8's draft edit history.
_DRAFT_EDIT_OPERATION = "updateWorkflowDraft"
_DRAFT_EDIT_ACTION = "workflows.draft.updated"
#: The key of a reversing call's body that names a draft edit instead of carrying values.
DRAFT_EDIT_KEY = "restore_edit"
#: M8's draft fields an ``updateWorkflowDraft`` writes.
_WORKFLOW_FIELDS = frozenset({"name", "description", "graph", "settings"})

#: Reversing calls that delete what the forward call created: refused once the target has a
#: published version (M15 rule 7). Made in process with ``If-Match`` on the checked revision, under
#: the user's edit lock, so the owning module refuses a draft that moved or was published since.
DELETES = frozenset({"deleteAgent", "deleteWorkflow"})

#: The lock a draft write needs, per target kind, as the operation that takes it.
LOCK_OPERATIONS = {"agent": "acquireAgentLock", "workflow": "acquireWorkflowLock"}


def _changed(side: dict[str, Any] | None) -> list[str] | None:
    """The ``changed`` list of one side of M8's draft-update entry, or ``None`` when it is not a
    list of M8's draft fields."""
    if side is None:
        return None
    changed = side.get("changed")
    if (
        not isinstance(changed, list)
        or not changed
        or not all(isinstance(f, str) for f in changed)
        or not set(changed) <= _WORKFLOW_FIELDS
        or len(set(changed)) != len(changed)
    ):
        return None
    return sorted(changed)


def derive_draft_edit_reversal(entry: AuditEntry, change: ChangeIn) -> ReversingCall | None:
    """The reversal of an ``updateWorkflowDraft`` as a reference to M8's draft edit (module
    docstring), or ``None`` when ``entry`` does not describe exactly that call: another action,
    source, request or target, a revision other than the claimed one, values in the entry (an
    entry of the older shape is the kernel's to derive), or a ``changed`` list that disagrees
    between the two sides."""
    if change.operation_id != _DRAFT_EDIT_OPERATION:
        return None
    if (
        entry.source != "assistant"
        or entry.request_id != change.request_id
        or entry.action != _DRAFT_EDIT_ACTION
        or entry.target_kind != "workflow"
        or change.target_kind != "workflow"
        or entry.target_id != change.target_id
        or audited_revision(entry) != change.revision_after
    ):
        return None
    before, after = entry.before or {}, entry.after or {}
    if set(before) != {REVISION_KEY, "changed"} or set(after) != {REVISION_KEY, "changed"}:
        return None
    fields = _changed(before)
    if fields is None or fields != _changed(after):
        return None
    revision_before = before.get(REVISION_KEY)
    if (
        isinstance(revision_before, bool)
        or not isinstance(revision_before, int)
        or revision_before != change.revision_after - 1
    ):
        return None
    return ReversingCall(
        operation_id=_DRAFT_EDIT_OPERATION,
        target_kind="workflow",
        target_id=change.target_id,
        body={DRAFT_EDIT_KEY: {"revision_before": revision_before, "fields": fields}},
        if_match=change.revision_after,
    )


def derive(entry: AuditEntry, change: ChangeIn) -> ReversingCall | None:
    """The one reversal of ``change``: the kernel's undo table first, then the draft edit
    reference; ``None`` when neither derives one (recorded as not undoable)."""
    return derive_reversal(entry, change) or derive_draft_edit_reversal(entry, change)


def draft_edit_reference(call: ReversingCall) -> tuple[int, tuple[str, ...]] | None:
    """The draft edit a stored reversal names, as ``(revision_before, fields)``; ``None`` for a
    reversal that carries its values (the kernel's)."""
    reference = call.body.get(DRAFT_EDIT_KEY)
    if call.operation_id != _DRAFT_EDIT_OPERATION or not isinstance(reference, dict):
        return None
    revision_before, fields = reference.get("revision_before"), reference.get("fields")
    if (
        isinstance(revision_before, bool)
        or not isinstance(revision_before, int)
        or not isinstance(fields, list)
        or not all(isinstance(f, str) for f in fields)
    ):
        return None
    return revision_before, tuple(fields)


def audited_robot(entry: AuditEntry) -> str | None:
    """The robot (``avatar_seed``) a forward call's audit entry says it left: a create's whole
    agent, or a draft edit that carried ``avatar_seed``. ``None`` when the entry names none."""
    after = entry.after
    seed = after.get("avatar_seed") if isinstance(after, dict) else None
    return seed if isinstance(seed, str) and seed else None
