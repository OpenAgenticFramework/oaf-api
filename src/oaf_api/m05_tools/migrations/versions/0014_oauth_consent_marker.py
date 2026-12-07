# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which consent a connection's token set belongs to (oaf-api#43 follow-up to oaf-api#474).

A refresh reads the token set and the OAuth app, asks the provider, and only then locks the
connection to store. A consent that completes while the provider call is in flight would be
overwritten by tokens refreshed from the consent before it, through the app before it.
``connections.oauth_consent_id`` names the flow whose consent the current token set came from: the
callback sets it in the transaction that stores that consent, and the refresh compares it, with the
app, under the row lock before it writes anything. ``oauth_token_version`` moves on every token
write (each consent and each refresh store), so two refreshes that read the same set are told apart:
only the first stores. The application login gains ``UPDATE`` of those two columns.
"""

from alembic import op

revision = "0014_oauth_consent_marker"
down_revision = "0013_oauth_connections"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.connections ADD COLUMN oauth_consent_id uuid",
    f"ALTER TABLE {SCHEMA}.connections ADD COLUMN oauth_token_version bigint NOT NULL DEFAULT 0",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT UPDATE (oauth_consent_id, oauth_token_version) ON {SCHEMA}.connections TO oaf_app",
)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
