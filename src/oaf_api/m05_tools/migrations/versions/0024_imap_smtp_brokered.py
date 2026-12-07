# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``imap_smtp`` is brokered: its routes are the broker's mail routes (OpenAgenticFramework#668).

M05 and M10 *Amendments (2026-11-20, OpenAgenticFramework#382)* superseded ruling P3S-4: the kind is
``brokered``, cannot enter the box, and its two routes, ``mail_read`` and ``mail_send``, are the
broker's mail routes. ``0011_connections_phase3`` seeded it ``injected`` with ``can_enter_box``.
This writes the row the shipped ``kinds.json`` now names, whole, and
``tests/db/test_m05_schema.py`` holds the table equal to the file.

No stored secret and no connection row changes. A connection marked ``enters_box`` before this keeps
the mark, which no longer means anything for this kind: ``route_specs`` answers brokered mail routes
for it, and nothing writes its secret into a box.
"""

import json

import sqlalchemy as sa
from alembic import op

revision = "0024_imap_smtp_brokered"
down_revision = "0023_connection_assignments"
branch_labels = None
depends_on = None

#: The ``kinds.json`` entry, written out rather than read from the file, so the revision is fixed.
DEFINITION = {
    "kind": "imap_smtp",
    "auth_method": "basic",
    "secret_kind": "username_password",
    "secret_fields": ["username", "password"],
    "settings": ["imap_host", "smtp_host"],
    "secret_hosts": [],
    "hosts_from": ["imap_host", "smtp_host"],
    "delivery": "brokered",
    "mintable": False,
    "can_enter_box": False,
    "route_templates": [],
    "mail_routes": True,
}

UPDATE = (
    "UPDATE m05_tools.connection_kinds "
    "SET delivery = 'brokered', can_enter_box = false, definition = CAST(:definition AS jsonb) "
    "WHERE kind = 'imap_smtp'"
)


def upgrade() -> None:
    op.get_bind().execute(sa.text(UPDATE), {"definition": json.dumps(DEFINITION)})


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
