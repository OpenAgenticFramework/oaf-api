# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A72, the cross-tenant key destruction, moves to the ``oaf`` schema (oaf-api#124).

Contract M03 section 2, *Another tenant's key*, ruled 2026-11-03 on oaf-api#124: M2's
``delete_buyer_tenant`` (A61) has to call the destruction inside its own definer, and a module's
migration text may not name another module's schema (ADR 0010 point 2; ``oaf-lint`` and the guard's
module-edge check). Calling an ``oaf`` definer is the one cross-module edge both allow, so this
module's chain now builds the destruction there, in the shape ``oaf.write_installation_secret`` and
``oaf.enqueue_signup_key_job`` already have: an ``oaf`` definer whose semantic owner is M3.

* ``oaf.destroy_tenant_keys_for(uuid)``: the body, the checks and ``search_path`` of the one
  ``0001_vault`` created, owned by ``oaf_vault_lifecycle``, ``EXECUTE`` revoked from ``PUBLIC`` and
  granted to ``oaf_tenancy`` alone. The target is still read from the ``delete`` lifecycle row of
  the current transaction, and a target equal to the caller's derived tenant is still refused.
* the ``m03_vault`` copy v0.1.0 shipped is dropped, so there is one destruction and not two;
* ``oaf_tenancy`` loses ``USAGE`` on this schema, which only that call needed. ``oaf_worker`` and
  the other roles keep theirs.

The owner role makes all three changes to its own functions under ``SET ROLE``: it is the only
role that may drop the old function, and creating the new one as that role makes the owner and the
grantor of its ``EXECUTE`` the same on a fresh install and on an upgrade. ``CREATE`` on ``oaf`` is
lent to it for those statements alone, the momentary grant of oaf-api#21.

The definer is one plain string literal, because the guard reads its expected body from this
file's own text.
"""

from alembic import op

revision = "0007_destroy_keys_in_oaf"
down_revision = "0006_provider_key_purpose"
branch_labels = None
depends_on = None

DEFINER = """CREATE FUNCTION oaf.destroy_tenant_keys_for(p_lifecycle uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT o.target_tenant_id INTO target
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'delete' AND o.txid = pg_current_xact_id();
  IF target IS NULL OR target IS NOT DISTINCT FROM oaf.current_tenant() THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  DELETE FROM m03_vault.secrets WHERE tenant_id = target;
  DELETE FROM m03_vault.tenant_key_state WHERE tenant_id = target;
  DELETE FROM m03_vault.tenant_keys WHERE tenant_id = target;
  RETURN target;
END
$$"""

STATEMENTS = (
    "GRANT oaf_vault_lifecycle TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_vault_lifecycle",
    "SET ROLE oaf_vault_lifecycle",
    DEFINER,
    "REVOKE EXECUTE ON FUNCTION oaf.destroy_tenant_keys_for(uuid) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.destroy_tenant_keys_for(uuid) TO oaf_tenancy",
    "DROP FUNCTION m03_vault.destroy_tenant_keys_for(uuid)",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_vault_lifecycle",
    "REVOKE oaf_vault_lifecycle FROM oaf_owner",
    "REVOKE USAGE ON SCHEMA m03_vault FROM oaf_tenancy",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
