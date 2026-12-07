# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's tenant tables refuse a file_link (oaf-api#391).

A ``file_link`` credential reaches one file and one method (ruling R27). Contract M18 section 1
and ADR 0014 amendment 1 admit it at the database on exactly two tables, M18's ``files`` (its one
row) and ``outbox`` (rows about that file), and say every other tenant table is invisible to it
"whatever the application does". The walls written before that kind existed decide on the tenant
alone -- and the delegation-refusing wall refuses a delegation alone -- so every one of them showed
a link its tenant's rows (measured on oaf-api#391: 34 tables).

The ruling there: **the refusal is a clause of each wall**, the same one everywhere,
``(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'``, AND-ed onto the wall and
onto any ``FOR SELECT`` read policy that admits the kind. Each policy keeps its name and its other
terms; nothing it admitted for any other kind changes. ``oaf.current_tenant()`` is left as it is,
because M18's walls, M3's and M13's link definers and the storage adapter all read the tenant
through it under a link (contract M18 section 3; ADR 0014 *Storage*). The definers of the link flow
that touch these tables (M3's ``file_key_for_link``, M13's ``record_link_audit``) are owned by
roles that bypass the wall and are unaffected.

The four tables a delegation reads (``0003_delegation_read_only``) carry the plain wall as their
``FOR SELECT`` read policy, which admits a link as well; both of their policies get the clause.
"""

from alembic import op

revision = "0004_no_file_link_walls"
down_revision = "0003_delegation_read_only"
branch_labels = None
depends_on = None


#: The refusal every wall here gains, and each wall as it now reads.
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_DELEGATION_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_FILE_LINK}"
)
TENANT_WALL_NO_LINK = f"tenant_id = (SELECT oaf.current_tenant()) AND {NO_FILE_LINK}"

#: The name of each table's wall policy.
WALL_POLICY = "tenant_wall"
#: (table, its wall, its read policy or None). Every policy keeps its name.
WALLS = (
    ("m04_providers.providers", NO_DELEGATION_NO_LINK, TENANT_WALL_NO_LINK),
    ("m04_providers.models", NO_DELEGATION_NO_LINK, TENANT_WALL_NO_LINK),
    ("m04_providers.model_defaults", NO_DELEGATION_NO_LINK, TENANT_WALL_NO_LINK),
    ("m04_providers.usage_records", NO_DELEGATION_NO_LINK, TENANT_WALL_NO_LINK),
    ("m04_providers.outbox", NO_DELEGATION_NO_LINK, None),
    ("m04_providers.spend_limits", NO_DELEGATION_NO_LINK, None),
    ("m04_providers.spend_limit_notices", NO_DELEGATION_NO_LINK, None),
)


def upgrade() -> None:
    for table, wall, read in WALLS:
        op.execute(f"ALTER POLICY {WALL_POLICY} ON {table} USING ({wall}) WITH CHECK ({wall})")
        if read is not None:
            op.execute(f"ALTER POLICY tenant_read ON {table} USING ({read})")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
