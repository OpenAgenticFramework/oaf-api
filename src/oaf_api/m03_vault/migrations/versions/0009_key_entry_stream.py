# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A71 answers who created the tenant, so M3 can file the key's entry where the ruling says.

Contract M03 section 2, *Where another tenant's key change is audited* (ruled 2026-11-04 on
oaf-api#211's open question, oaf-api#212): the entry for a new tenant's first key follows the
``create`` lifecycle row's ``by``, never whether a credential happens to be present. ``by =
'publisher'`` goes to the publisher's own log under the publisher's credential; ``by = 'setup'``
goes to the installation stream. M3's code can only follow ``by`` if it reads it from the row, and
the one M3 statement that reads that row is this definer, which ``0001_vault`` made answer the
target tenant alone. ``oaf_app`` has no grant on ``oaf.lifecycle_ops`` and gets none here.

So A71 now answers ``(target_tenant, created_by)``. Everything it checked it still checks, in the
same order, and two refusals are added, both ``vault.lifecycle_row_invalid`` and both before
anything is stored:

* a ``create`` row whose ``by`` is neither ``publisher`` nor ``setup``. Those are the two creators
  that reach this definer (``createBuyerTenant``, and M17's first admin in ``oaf-api``); a signed-up
  tenant's key goes through A107, and no stream is ruled for any other creator here, so its key is
  refused rather than filed somewhere the contract does not name;
* a ``by = 'publisher'`` row in a transaction that holds no credential (``oaf.current_tenant()`` is
  NULL). The ruling refuses that case outright; refusing it at the wall as well means a caller that
  forgot to hand its credential to M3 cannot store a buyer key with nobody to record it against.

A changed result type cannot be made with ``CREATE OR REPLACE``, so the function is dropped and
created again in this one transaction, by its owner under ``SET ROLE`` (the momentary grant of
oaf-api#21, as ``0007`` and ``0008`` do), and its ``EXECUTE`` is revoked from ``PUBLIC`` and granted
to ``oaf_app`` alone, exactly as ``0001_vault`` left it. The signature, owner, ``search_path`` and
volatility are unchanged.

The definer is one plain string literal, because the guard reads its expected body from this
file's own text. On a database upgraded from a release with ``0001``'s body, ``DefinerPin.replaces``
accepts that body until this revision has run.
"""

from alembic import op

revision = "0009_key_entry_stream"
down_revision = "0008_signup_key_lock"
branch_labels = None
depends_on = None

SIGNATURE = "m03_vault.create_tenant_key_for(uuid, bytea, text)"

# A71 (rulings R21, T12; oaf-api#212): version 1 for the tenant the create row of this transaction
# names, and who that row says created it. The verify-only call (NULL key) stores nothing.
DEFINER = """CREATE FUNCTION m03_vault.create_tenant_key_for(p_lifecycle uuid, p_wrapped bytea,
                                                p_master_key text)
RETURNS TABLE (target_tenant uuid, created_by text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  creator text;
  active text;
BEGIN
  SELECT o.target_tenant_id, o."by" INTO target, creator
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'create' AND o.txid = pg_current_xact_id();
  IF target IS NULL
     OR EXISTS (SELECT 1 FROM m03_vault.tenant_keys k WHERE k.tenant_id = target) THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  -- The key's audit entry follows this row's creator (contract M03 section 2, oaf-api#212): only
  -- the two creators with a ruled stream are keyed here, and a publisher's row only while the
  -- publisher's credential is bound, since the entry is written under it.
  IF creator NOT IN ('publisher', 'setup')
     OR (creator = 'publisher' AND oaf.current_tenant() IS NULL) THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF p_wrapped IS NULL THEN
    RETURN QUERY SELECT target, creator;
    RETURN;
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF active IS NULL THEN
    RAISE EXCEPTION 'vault.unavailable' USING ERRCODE = 'P0001';
  END IF;
  IF p_master_key IS DISTINCT FROM active THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek)
  VALUES (target, 1, p_master_key, p_wrapped);
  INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) VALUES (target, 1);
  RETURN QUERY SELECT target, creator;
END
$$"""

STATEMENTS = (
    "GRANT oaf_vault_lifecycle TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_lifecycle",
    "SET ROLE oaf_vault_lifecycle",
    f"DROP FUNCTION {SIGNATURE}",
    DEFINER,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_lifecycle",
    "REVOKE oaf_vault_lifecycle FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
