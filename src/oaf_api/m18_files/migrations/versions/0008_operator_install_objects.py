# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An installation object's row written on the operator's request (contract M18 section 2
``InstallationObjects``, ADR 0006 rule 8; oaf-api#41).

``put_installation_object`` ran on the maintenance login only, and the API's login holds ``SELECT``
on ``installation_objects`` and nothing else. M5's ``installExtensionPackage`` (phase 3 Task 1)
stores an archive, its signatures and its certificates here **from an operator's request served by
the API**, so the row needs a path the API can take that a tenant credential cannot:

``m18_files.record_installation_object(uuid, text, text, bigint, text)``, owned by the table's
owner and executable by the API login alone, **refuses unless the credential in scope is the
installation operator's** (M1's A46). It inserts the row for an object the caller has already
written at ``installation/<kind>/<id>`` and answers the row that holds the digest -- the new one,
or the one already there (``inserted`` false), exactly as the maintenance path's ``ON CONFLICT``
does. The key is still never the caller's: it is the row's random id, and the digest is data.
"""

from alembic import op

revision = "0008_operator_install_objects"
down_revision = "0007_outbox_api_reach"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"

RECORD = """CREATE FUNCTION m18_files.record_installation_object(
  p_id uuid, p_kind text, p_digest text, p_size bigint, p_content_digest text)
RETURNS TABLE (object_id uuid, inserted boolean, size bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  fresh uuid;
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m18_files.installation_objects (id, kind, identity_digest, size, content_digest)
  VALUES (p_id, p_kind, p_digest, p_size, p_content_digest)
  ON CONFLICT (kind, identity_digest) DO NOTHING
  RETURNING id INTO fresh;
  RETURN QUERY
    SELECT o.id, fresh IS NOT NULL, o.size
      FROM m18_files.installation_objects o
     WHERE o.kind = p_kind AND o.identity_digest = p_digest;
END
$$"""

RECORD_SIG = f"{SCHEMA}.record_installation_object(uuid, text, text, bigint, text)"

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"REVOKE EXECUTE ON FUNCTION {RECORD_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {RECORD_SIG} TO oaf_app",
)


def upgrade() -> None:
    for statement in (RECORD, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
