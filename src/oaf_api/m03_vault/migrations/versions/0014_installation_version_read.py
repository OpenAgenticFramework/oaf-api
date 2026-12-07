# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A122 also returns the active installation-key version (oaf-api#119).

``rotate_installation_key`` wraps the new installation data key with an AAD that binds its version
(ADR 0006 rule 7), **before** A117 runs, so the caller has to know the version it is creating. A117
refuses unless ``p_version`` is exactly ``active_installation_key_version + 1``. That column lives
in ``m03_vault.vault_state``, and the grants on it are:

* ``0001_vault.py:341`` — ``GRANT SELECT, UPDATE (id) ON m03_vault.vault_state TO oaf_app``
* ``0001_vault.py:349`` — ``GRANT SELECT, UPDATE ON m03_vault.vault_state TO oaf_vault_lifecycle``

``oaf_vault_service`` is granted nothing there, correctly for class V, so the scheduled path could
not read the number it has to bind. This adds it to ``rotation_counts`` (A122), which both the
operator and the service login may already execute and which already reads it: one more column,
returned to the same two callers, and no table grant to anyone.

**Why not let A117 derive the version from a NULL** (the first version of this migration did): two
callers could each wrap a key bound to version N+1; the first commits N+1, the second's NULL derives
N+2 under the lock and stores an N+1-bound wrap as N+2 — the active installation key, which then
opens for nobody. With the version passed explicitly A117's own check refuses the second caller
(``request.validation``), which re-reads and retries. A117 is not touched here; its ``0003`` body
stands.

The body is ``0002``'s, statement for statement, with the version added to the ``RETURNS TABLE``
and to the final ``SELECT``. A changed result type cannot be ``CREATE OR REPLACE``d, so the function
is dropped and created again by its owner under ``SET ROLE``, as ``0013`` does with A111 and A112:
the owner and the grantor stay the same on a fresh install and on an upgrade, and the owner holds
``CREATE`` on the schema only for that moment.

Parented on ``0015_tenant_key_rotation`` (oaf-api#348), which landed first off the same
``0013_master_key_check``; the numbers are the order they were announced in, not the chain's.

The definer is a plain string literal, because the guard reads its expected body from this file's
own text. ``m03_vault.alembic_version.version_num`` is ``varchar(32)``: a revision id of 33
characters or more fails the stamp after every statement has run, so the id is kept short.
"""

from alembic import op

revision = "0014_installation_version_read"
down_revision = "0015_tenant_key_rotation"
branch_labels = None
depends_on = None

OWNER = "oaf_vault_installation"

A122 = """CREATE FUNCTION m03_vault.rotation_counts()
RETURNS TABLE (active_key_id text, tenant_keys_off_active bigint,
               installation_keys_off_active bigint, installation_secrets_off_active bigint,
               active_installation_key_version integer)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  active text;
  active_version integer;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    admitted := true;
  ELSIF session_user = 'oaf_app' THEN
    admitted := COALESCE(oaf.current_credential_is_operator(), false);
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'rotation_counts: caller not admitted' USING ERRCODE = '42501';
  END IF;
  SELECT s.active_key_id, s.active_installation_key_version INTO active, active_version
    FROM m03_vault.vault_state s WHERE s.id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  RETURN QUERY
    SELECT active,
           (SELECT count(*) FROM m03_vault.tenant_keys t WHERE t.master_key_id <> active),
           (SELECT count(*) FROM m03_vault.installation_keys i WHERE i.master_key_id <> active),
           (SELECT count(*) FROM m03_vault.installation_secrets x
             WHERE x.key_version <> active_version),
           active_version;
END
$$"""

SIGNATURE = "m03_vault.rotation_counts()"

STATEMENTS = (
    f"GRANT {OWNER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA m03_vault TO {OWNER}",
    f"SET ROLE {OWNER}",
    f"DROP FUNCTION {SIGNATURE}",
    A122,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app, oaf_vault_service",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA m03_vault FROM {OWNER}",
    f"REVOKE {OWNER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
