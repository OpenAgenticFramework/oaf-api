# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The id of an invitation's mail, so the admin can be told when it never left.

``invitations.email_id``: the ``SendResult.email_id`` M13 answers for the invitation mail, written
by ``createInvitation`` once the send returns. NULL when nothing was queued (email delivery off,
where the admin already holds the link and the code). ``listInvitations`` asks M13 which of these
failed for good (``undelivered_emails``) and shows the reason beside the invitation.

No grant changes: ``oaf_app`` already holds ``INSERT`` and ``UPDATE`` on the table, and no definer
reads the column.
"""

from alembic import op

revision = "0052_invitation_email_id"
down_revision = "0051_operator_user_directory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE m01_identity.invitations ADD COLUMN email_id uuid")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
