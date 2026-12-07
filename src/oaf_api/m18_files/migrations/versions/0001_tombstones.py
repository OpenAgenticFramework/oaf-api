# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18 phase 1: the tenant tombstones and the three purge definers (ADR 0006 A3, A6; A28, A43).

A deleted tenant's bytes are purged by installation-scoped maintenance, long after the deletion
transaction has committed, so the record of what is owed cannot live in the tenant's own rows and
cannot live in ``oaf.jobs``:

* ``tenant_tombstones`` has **no foreign key to M2's tenants table** and **no privilege for any
  application role**, so it outlives the tenant row and is reachable only through the definers
  below (ADR 0014). The guard therefore holds no policy pin for it: a table no application role
  can touch is not behind the tenant wall, it is behind having no grant at all. (M2's schema is
  not named in this file: the data-access lint reads any module schema but this one's as a
  foreign schema, in prose as much as in SQL.)
* **Ids are never reused.** Tenant creation refuses an id that has a tombstone, which is what A28
  ``oaf.tenant_id_tombstoned(uuid)`` answers. It is the one function here an application role may
  call, and it returns a boolean and nothing else.

The two enqueues are the two ways a tenant is deleted, and **neither takes the tenant from its
caller**:

* ``oaf.enqueue_tenant_purge()`` — a tenant deleting itself. The tenant is
  ``oaf.current_tenant()``, the deleting credential's derived tenant.
* A43 ``oaf.enqueue_tenant_purge_for(uuid)`` — a buyer deleted by its publisher (ruling R21). The
  tenant is read from the ``oaf.lifecycle_ops`` row of the current transaction, the same verified
  row M3's and M1's ``…_for`` definers read.

Both are idempotent: a second call for a tenant already tombstoned keeps the first ``deleted_at``,
because a retried deletion must not restart the grace period.

All three are owned by the purge owner ``oaf_purge`` (ADR 0006 A3), which already exists in the
roster and already holds this module's grants from nothing — this migration gives it the tombstone
table. ``attempts`` and ``last_error`` are written by the purge worker of a later phase; nothing
here updates them.

Each definer is written out whole in one string so the coverage guard reads its expected body from
this file. Errors a caller maps to a code are raised with that code as the message and SQLSTATE
``P0001``.
"""

from alembic import op

revision = "0001_tombstones"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m18_files"

# The module schema itself is created by ``oaf-migrate`` before it applies these revisions, as it
# is for every other module; nothing here creates it.
TABLES = (
    # ADR 0006 A6: tenant_id PK, deleted_at, attempts, last_error. No foreign key to the tenants
    # table: this row is what remains after that row is gone.
    f"""
    CREATE TABLE {SCHEMA}.tenant_tombstones (
        tenant_id uuid PRIMARY KEY,
        deleted_at timestamptz NOT NULL DEFAULT now(),
        attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        last_error text
    )
    """,
    # The purge claims rows by age, so the claim of a later phase reads this order.
    f"CREATE INDEX tenant_tombstones_deleted_at_idx ON {SCHEMA}.tenant_tombstones (deleted_at)",
)

DEFINERS: tuple[str, ...] = (
    # ADR 0006 A6: a tenant deleting itself. The tenant comes from the deleting credential, never
    # from an argument, so a caller cannot tombstone a tenant that is not its own. A repeat keeps
    # the first deleted_at: the grace is measured from the deletion, and a retried deletion
    # transaction must not move it.
    """CREATE FUNCTION oaf.enqueue_tenant_purge() RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  target := oaf.current_tenant();
  IF target IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m18_files.tenant_tombstones (tenant_id) VALUES (target)
  ON CONFLICT (tenant_id) DO NOTHING;
  RETURN target;
END
$$""",
    # A43 (ruling R21): a buyer deleted by its publisher. The target comes from M2's delete
    # lifecycle row of this transaction -- the same verified row M3 reads -- and never from the
    # caller's own scope, which here is the publisher's.
    """CREATE FUNCTION oaf.enqueue_tenant_purge_for(p_lifecycle uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT o.target_tenant_id INTO target
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'delete' AND o.txid = pg_current_xact_id();
  IF target IS NULL THEN
    RAISE EXCEPTION 'tenant.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m18_files.tenant_tombstones (tenant_id) VALUES (target)
  ON CONFLICT (tenant_id) DO NOTHING;
  RETURN target;
END
$$""",
    # A28 (ADR 0006 A6): whether an id has been used and deleted. Tenant creation asks this so an
    # id is never reused; it answers a boolean about an id the caller already holds and reveals
    # nothing else about the deleted tenant.
    """CREATE FUNCTION oaf.tenant_id_tombstoned(p_tenant uuid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM m18_files.tenant_tombstones t WHERE t.tenant_id = p_tenant
  );
END
$$""",
)

SIGNATURES = (
    "oaf.enqueue_tenant_purge()",
    "oaf.enqueue_tenant_purge_for(uuid)",
    "oaf.tenant_id_tombstoned(uuid)",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    # The purge owner, and nothing else: no application role holds any privilege on this table, so
    # it is reached only through the three definers above.
    # EXECUTE on oaf.current_tenant() is granted by oaf/0005_purge_current_tenant_grant, in the
    # oaf chain, because the guard's pass after that module already checks that pin's grantees.
    f"GRANT USAGE ON SCHEMA {SCHEMA}, oaf TO oaf_purge",
    f"GRANT SELECT, INSERT ON {SCHEMA}.tenant_tombstones TO oaf_purge",
    "GRANT SELECT ON oaf.lifecycle_ops TO oaf_purge",
    # Who may call them: M2's definers delete, and the application roles only ask A28.
    "GRANT EXECUTE ON FUNCTION oaf.enqueue_tenant_purge() TO oaf_tenancy",
    "GRANT EXECUTE ON FUNCTION oaf.enqueue_tenant_purge_for(uuid) TO oaf_tenancy",
    "GRANT EXECUTE ON FUNCTION oaf.tenant_id_tombstoned(uuid) TO oaf_app, oaf_auth, oaf_tenancy",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on the owner role, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
OWNERS = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_purge",
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_purge" for sig in SIGNATURES),
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
