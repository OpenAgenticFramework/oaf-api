# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Where the installation's mail goes: the SMTP server beside the credential (oaf-api#349).

Contract M13 section 1 lists the delivery setting's fields as host, port, TLS and sender address
beside the M3 secret. ``0001`` kept only the secret and the sender, because phase 1 had no sender
to read the rest; ``SmtpMailbox`` now sends, so the row carries what it needs.

**``configured`` now implies a complete setting.** A ``CHECK`` refuses a configured row missing the
host, the port, the TLS mode or the sender, so ``email_delivery_configured`` can never answer true
for an installation that could not send -- sign-up would queue a verification mail nobody delivers,
where the honest answer is ``not_configured``. A row configured before this revision named no host
and so could never have delivered anything (the sender refused every message); it is set back to
unconfigured first, which is the state it was really in.

``tls`` is ``starttls``, ``implicit`` or ``none``; ``none`` never carries the credential (see
``smtp.py``). Application roles already hold ``SELECT, UPDATE`` on the table, which covers the new
columns.
"""

from alembic import op

revision = "0003_smtp_settings"
down_revision = "0002_event_cursors"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.email_delivery ADD COLUMN host text",
    f"ALTER TABLE {SCHEMA}.email_delivery ADD COLUMN port integer CHECK (port BETWEEN 1 AND 65535)",
    f"ALTER TABLE {SCHEMA}.email_delivery ADD COLUMN tls text "
    "CHECK (tls IN ('starttls', 'implicit', 'none'))",
    f"UPDATE {SCHEMA}.email_delivery SET configured = false, last_test_ok = NULL "
    "WHERE configured AND host IS NULL",
    f"ALTER TABLE {SCHEMA}.email_delivery ADD CONSTRAINT email_delivery_configured_is_complete "
    "CHECK (NOT configured OR (host IS NOT NULL AND port IS NOT NULL AND tls IS NOT NULL "
    "AND from_address IS NOT NULL))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
