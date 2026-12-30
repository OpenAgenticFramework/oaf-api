# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15: a change of an agent records the agent's robot it left (oaf-api#209).

An agent's robot (M6's ``avatar_seed``) is metadata: a person's change of it alone no
longer moves the draft revision. The undo's check that the target is still as the change left it
compared the revision only, so after such a change an undo still ran and put back the robot from
before the assistant's change, or deleted a created agent whose only later edit was its robot.

``changes.robot_after`` is the agent's ``avatar_seed`` when the change was recorded (the audited
one when the forward call wrote it), and the undo treats a different robot now as a later edit
(``assistant.change_superseded``). ``NULL`` for a workflow, for a change with no reversal, and for
every change recorded before this revision, whose undo keeps comparing the revision alone.

A column only: ``oaf_app`` holds ``SELECT, INSERT`` on the whole table (``0001_assistant``), which
covers it, and ``oaf_purge`` reads ``tenant_id`` alone (``0011_narrow_bypass_reads``). No row
changes. Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0012_change_robot"
down_revision = "0011_narrow_bypass_reads"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (f"ALTER TABLE {SCHEMA}.changes ADD COLUMN robot_after text",)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
