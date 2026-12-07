# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's delegation-readable tables split into a wall and a read policy (oaf-api#235).

``m04_providers/0002_no_delegation_walls`` left ``providers``, ``models``, ``model_defaults`` and
``usage_records`` on the plain tenant wall, deliberately: contract M04 section 2b admits a
publisher's ``delegation`` to ``get_provider``, ``list_provider_models``, ``get_model_defaults``,
``get_model``, ``list_models``, ``get_defaults``, ``query_usage`` and ``get_run_spend``. But a
policy is one expression for reads **and** writes, and ``oaf_app`` holds ``UPDATE`` and ``DELETE``
on the first three and ``INSERT`` on the fourth -- so at the database level a delegation could
rewrite the buyer's rows, and only the service refused it. ``providers.base_url`` and
``providers.secret_id`` decide where the buyer's provider key is sent, so that write is the
buyer's key going to a host the publisher chose.

Section 2b admits a delegation to **eight reads of this module and to no write**, so each of the
four tables gets two policies instead of one:

* ``tenant_wall``, ``FOR ALL`` in both directions, on the tenant wall **and** a presented
  credential that is not a ``delegation``. ``FOR ALL`` is what decides every ``INSERT``,
  ``UPDATE`` and ``DELETE``; Postgres has no one policy for "insert, update and delete".
* ``tenant_read``, ``FOR SELECT`` on the plain tenant wall -- the reach each table already had.
  A ``FOR SELECT`` policy has no ``WITH CHECK``, so it cannot widen a write; and because
  permissive policies are OR-ed, a credential that is not a delegation reads under either.

So no credential loses a read and a delegation loses every write. ``spend_limits`` and
``spend_limit_notices`` keep 0002's single refusing wall (a delegation neither reads nor writes
them).

``outbox`` moves onto that same refusing wall here. 0002 left it on the plain wall because no
application role reads it -- but ``oaf_app`` holds ``INSERT`` on it, so under the plain wall a
delegation could write an M4 event into the buyer's outbox with no change behind it, and only the
service declining to emit one stood in the way. The service is not the wall: the database now
refuses that ``INSERT`` itself. The event readers (A76, A77) and the purge read it under their own
bypassing owners, so nothing that reads an outbox row loses one.

The clauses are the manifest's own, not copies: the guard pins the deparse of each, and three
earlier revisions each wrote their own copy of the refusing clause.
"""

from alembic import op

from oaf_api.db.guard.manifest import NO_DELEGATION_CLAUSE, TENANT_WALL_CLAUSE

revision = "0003_delegation_read_only"
down_revision = "0002_no_delegation_walls"
branch_labels = None
depends_on = None

SCHEMA = "m04_providers"
# Contract M04 section 2b's delegation reads, and nothing else in this module.
TABLES = ("providers", "models", "model_defaults", "usage_records")
# Written by ``oaf_app`` in the transaction of a change, read by no application role, and no
# delegation's to write.
NO_DELEGATION_TABLES = ("outbox",)


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY tenant_wall ON {SCHEMA}.{table}")
        op.execute(
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION_CLAUSE}) WITH CHECK ({NO_DELEGATION_CLAUSE})"
        )
        op.execute(
            f"CREATE POLICY tenant_read ON {SCHEMA}.{table} FOR SELECT USING ({TENANT_WALL_CLAUSE})"
        )
    for table in NO_DELEGATION_TABLES:
        op.execute(f"DROP POLICY tenant_wall ON {SCHEMA}.{table}")
        op.execute(
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION_CLAUSE}) WITH CHECK ({NO_DELEGATION_CLAUSE})"
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
