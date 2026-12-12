# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An ``imap_smtp`` connection may only send (oaf-api#99).

The kind gains the setting ``sender``, and ``optional_settings`` says which settings a connection
may leave out: ``imap_host`` and ``sender`` here, ``header_name`` for ``http_api_key``, which was
always optional. This writes both rows as the shipped ``kinds.json`` now names them, and
``tests/db/test_m05_schema.py`` holds the table equal to the file. No connection row changes.
"""

import json

import sqlalchemy as sa
from alembic import op

revision = "0028_send_only_mail"
down_revision = "0027_generation_collecting"
branch_labels = None
depends_on = None

#: What each kind's definition gains, written out rather than read from the file, so the revision
#: is fixed.
CHANGES = {
    "http_api_key": {"optional_settings": ["header_name"]},
    "imap_smtp": {
        "settings": ["imap_host", "smtp_host", "sender"],
        "optional_settings": ["imap_host", "sender"],
    },
}

UPDATE = (
    "UPDATE m05_tools.connection_kinds "
    "SET definition = definition || CAST(:change AS jsonb) WHERE kind = :kind"
)


def upgrade() -> None:
    for kind, change in CHANGES.items():
        op.get_bind().execute(sa.text(UPDATE), {"kind": kind, "change": json.dumps(change)})


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
