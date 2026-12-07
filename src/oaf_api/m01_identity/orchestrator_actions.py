# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The actions M9 (``oaf-orchestrator``) declares and asks M1 to decide.

M9 is served by another image, so its actions are not in any module this image serves; but every
permission check M9 makes is M1's ``authorize``, answered by this image's internal listener, and an
action the registry does not know is refused whoever asks. So M9's actions are listed here, beside
the served ones (``served_actions``), with the spec contract M9 gives them.

* ``run.start_diagnostic`` (contract M9 *The diagnostic task*): a person's start of the built-in
  diagnostic definition needs minimum role **admin**. A diagnostic run's own ``start_child`` is
  admitted only by its scope's ``child_refs {"diagnostic:1"}``: ``run_scope="pinned_child"`` with
  the target ``diagnostic:1``. Not shareable (an admin action), and no ``job``: a triggered
  diagnostic start is checked by M11 at the trigger's create, update and enable (P2-G2).
* ``pending_action.answer`` (M9's ``ANSWER_ACTION``, R16): what M9 asks M1 about an
  ``approval_link`` reading or answering its own action (``getPendingAction``,
  ``approvePendingAction``, ``rejectPendingAction``). Without it here the listener refuses every
  link, so an approval sent to chat or email could never be answered (oaf-api#63).
"""

from oaf_kernel.contracts.m01_identity import ActionSpec
from oaf_kernel.contracts.m09_orchestrator import ANSWER_ACTION

__all__ = ["DIAGNOSTIC_REF", "ORCHESTRATOR_ACTIONS", "PINNED_TARGETS", "START_DIAGNOSTIC"]

START_DIAGNOSTIC = "run.start_diagnostic"
#: The one child reference ``run.start_diagnostic`` admits a run for (contract M9: the scope's
#: ``child_refs {"diagnostic:1"}``).
DIAGNOSTIC_REF = "diagnostic:1"

#: Actions whose ``pinned_child`` rule admits exactly one target ``(kind, id)``: a run whose scope
#: also pins other children (an agent's) is still refused this action for any of those.
PINNED_TARGETS: dict[str, tuple[str, str]] = {START_DIAGNOSTIC: ("diagnostic", DIAGNOSTIC_REF)}

ORCHESTRATOR_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name=START_DIAGNOSTIC, min_role="admin", run_scope="pinned_child"),
    ANSWER_ACTION,
)
