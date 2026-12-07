# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``http_bearer``'s secret is ``key_value``, as ``github_token``'s is (oaf-api#687).

``0011_connections_phase3`` gave the kind the one field ``token`` and the M3 kind ``api_key``, whose
one field is ``api_key``, so every ``createConnection`` of it was ``vault.invalid_secret_value``.
This writes the ``secret_kind`` the shipped ``kinds.json`` now names;
``tests/db/test_m05_schema.py`` holds the table equal to the file.

No stored secret changes. M3 reads a secret under the kind it was stored with and M5 names only the
field, so nothing here touches a secret or a connection row.
"""

from alembic import op

revision = "0022_http_bearer_secret_kind"
down_revision = "0021_api_catalogue"
branch_labels = None
depends_on = None

UPDATE = (
    "UPDATE m05_tools.connection_kinds "
    "SET definition = jsonb_set(definition, '{secret_kind}', '\"key_value\"'::jsonb) "
    "WHERE kind = 'http_bearer'"
)


def upgrade() -> None:
    op.execute(UPDATE)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
