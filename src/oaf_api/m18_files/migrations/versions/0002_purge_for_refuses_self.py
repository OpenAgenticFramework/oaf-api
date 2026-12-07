# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A43 refuses a lifecycle row naming the caller's own tenant (oaf-api#125).

Contract M02 *The deletion transaction*, second form: "each ``…_for`` definer also refuses a target
equal to the caller's derived tenant". M1's ``oaf.revoke_tenant_credentials_for`` and M3's
``oaf.destroy_tenant_keys_for`` do; ``0001_tombstones`` shipped ``oaf.enqueue_tenant_purge_for``
without that check. It was unreachable through the application -- its one grantee is
``oaf_tenancy``, and A61 refuses a buyer id equal to its caller before it writes the row -- but the
contract states the property of the definer itself, and the suite's
``test_publisher_cannot_destroy_own_keys_through_buyer_operation`` calls each ``…_for`` definer
directly with a row naming the caller. Measured against ``0001``: it ran and tombstoned the
publisher.

The function is replaced in place (``CREATE OR REPLACE``), so its owner ``oaf_purge``, its
``EXECUTE`` grant to ``oaf_tenancy`` and its configuration are unchanged. Only the owner may
replace a function, so ``oaf_owner`` acts as ``oaf_purge`` for this one statement under the
momentary grant (oaf-api#21) and gives it back at once. ``oaf_purge`` already holds ``EXECUTE`` on
``oaf.current_tenant()`` (``oaf/0005``), which ``enqueue_tenant_purge()`` has always asked.

The guard pins the body to this file; between ``0001`` and this revision it accepts ``0001``'s body
(``DefinerPin.replaces``), which is what a database upgraded from v0.1.0 holds at the passes before
this chain runs.
"""

from alembic import op

revision = "0002_purge_for_refuses_self"
down_revision = "0001_tombstones"
branch_labels = None
depends_on = None

# A43 (ruling R21): a buyer deleted by its publisher. The target comes from M2's delete lifecycle
# row of this transaction -- the same verified row M3 reads -- and never from the caller's own
# scope, which here is the publisher's; a row naming that scope's own tenant is refused.
ENQUEUE_FOR = """CREATE OR REPLACE FUNCTION oaf.enqueue_tenant_purge_for(p_lifecycle uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT o.target_tenant_id INTO target
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'delete' AND o.txid = pg_current_xact_id();
  IF target IS NULL OR target IS NOT DISTINCT FROM oaf.current_tenant() THEN
    RAISE EXCEPTION 'tenant.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m18_files.tenant_tombstones (tenant_id) VALUES (target)
  ON CONFLICT (tenant_id) DO NOTHING;
  RETURN target;
END
$$"""

STATEMENTS = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_purge",
    "SET ROLE oaf_purge",
    ENQUEUE_FOR,
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
