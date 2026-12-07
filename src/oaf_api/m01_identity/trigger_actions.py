# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The actions M11 (``oaf-triggers``) declares and asks M1 to decide.

M11 is served by another image, so its actions are not in any module this image serves; but every
permission check M11 makes is M1's ``authorize``, answered by this image's internal listener, and an
action the registry does not know is refused whoever asks. So M11's actions are listed here, beside
M9's (``orchestrator_actions``), with the spec contract M11 section 3 gives them (design 6.1's role
table):

* ``trigger.read`` -- ``getTrigger``, ``listTriggers``, ``listTriggerFirings``: viewer, and allowed
  in a suspended tenant (6.2).
* ``trigger.edit`` -- create, update, delete, enable, disable and rotate a secret: builder, the role
  that edits what a trigger starts.
* ``trigger.test`` -- the test button starts a run: operator, the role that runs a published
  version.

None is shareable and none admits a ``job``: a firing's own steps run under its bound credential
through M11's and M1's definers, never through these actions. A diagnostic target's admin-only rule
(P2-G2) is M9's ``run.start_diagnostic``, already in ``orchestrator_actions``.
"""

from oaf_kernel.contracts.m01_identity import ActionSpec

__all__ = ["TRIGGER_ACTIONS", "TRIGGER_EDIT", "TRIGGER_READ", "TRIGGER_TEST"]

TRIGGER_READ = "trigger.read"
TRIGGER_EDIT = "trigger.edit"
TRIGGER_TEST = "trigger.test"

TRIGGER_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name=TRIGGER_READ, min_role="viewer", reads_only=True),
    ActionSpec(name=TRIGGER_EDIT, min_role="builder"),
    ActionSpec(name=TRIGGER_TEST, min_role="operator"),
)
