# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's tenant tables refuse a file_link (oaf-api#391).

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

``file_keys`` is not here: its wall is already a positive list of kinds without ``file_link``
(``0017_file_keys``).

**One exception, and it is narrower than what it replaces.** An upload through a link creates the
file's key under the link's own credential (contract M18 section 3 (a)): M3's code reads the
tenant's current key version from ``tenant_key_state`` (``FOR SHARE``, against a rotation's
version move), unwraps that version's data key from ``tenant_keys`` in this process, counts the
encryption on that row, and hands the wrapped file key to A103. Those statements run as the
application login under the link. So on these two tables the wall refuses every link like every
other wall here, and two further policies admit a ``PUT`` link (``oaf.current_file_link()``
names method ``PUT``), and no ``GET`` link, to exactly those statements:

* ``tenant_read`` (``FOR SELECT``): the tenant's rows of both tables -- every key version's
  wrapped data key and the key state, which nothing opens without the master key M3 holds;
* ``link_update`` (``FOR UPDATE``): on ``tenant_keys`` the row update the counter needs, which
  the application login's grant confines to ``encryptions``; on ``tenant_key_state`` ``USING``
  only, which is what ``FOR SHARE`` asks, with ``WITH CHECK (false)``, so the lock is taken and
  every update refused.

No policy admits the link to an ``INSERT`` or a ``DELETE`` on either table. An M3 definer that
reads the current key and counts the encryption for a ``PUT`` link would let both refuse it
outright; that is a change to M3's definer list, not to a wall.
"""

from alembic import op

revision = "0019_no_file_link_walls"
down_revision = "0018_outbox_secret_ids"
branch_labels = None
depends_on = None


#: The refusal every wall here gains, and each wall as it now reads.
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_DELEGATION_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_FILE_LINK}"
)
# The tenant's rows, under a PUT link and nothing else.
PUT_LINK_ONLY = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND EXISTS (SELECT 1 FROM oaf.current_file_link() l WHERE l.method = 'PUT')"
)

#: The name of each table's wall policy.
WALL_POLICY = "tenant_wall"
#: (table, its wall, its read policy or None). Every policy keeps its name.
WALLS = (
    ("m03_vault.tenant_keys", NO_DELEGATION_NO_LINK, PUT_LINK_ONLY),
    ("m03_vault.tenant_key_state", NO_DELEGATION_NO_LINK, PUT_LINK_ONLY),
    ("m03_vault.secrets", NO_DELEGATION_NO_LINK, None),
    ("m03_vault.secret_access_log", NO_DELEGATION_NO_LINK, None),
    ("m03_vault.outbox", NO_DELEGATION_NO_LINK, None),
)


# The FOR UPDATE policy of the two key tables: (table, USING, WITH CHECK).
LINK_UPDATES = (
    ("m03_vault.tenant_keys", PUT_LINK_ONLY, PUT_LINK_ONLY),
    ("m03_vault.tenant_key_state", PUT_LINK_ONLY, "false"),
)


def upgrade() -> None:
    for table, wall, read in WALLS:
        op.execute(f"ALTER POLICY {WALL_POLICY} ON {table} USING ({wall}) WITH CHECK ({wall})")
        if read is not None:
            # Neither table had a read policy before this revision.
            op.execute(f"CREATE POLICY tenant_read ON {table} FOR SELECT USING ({read})")
    for table, using, check in LINK_UPDATES:
        op.execute(
            f"CREATE POLICY link_update ON {table} FOR UPDATE USING ({using}) WITH CHECK ({check})"
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
