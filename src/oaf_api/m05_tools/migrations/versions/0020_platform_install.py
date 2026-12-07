# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The migrate step's route to a platform package (oaf-api#556; M05 amendment of 2026-11-20).

After the migrations, ``oaf-platform-install`` (run by the migrate one-shot, as the migrate login)
installs the platform packages the api image carries: ``oaf/builtin`` and ``oaf/assistant``, each
verified with ``verify_package`` against the pinned **platform root** before anything is stored
(``m05_tools/platform_install.py``). This revision is its one write path into M5's installation
tables:

* ``install_platform_package`` registers one such package and the tool versions its manifest
  declares, with the same serialisation, version-conflict, collision and immutability rules as
  ``install_package`` (``0009_trust_and_install``).
* **Only the migrate login can call it.** ``EXECUTE`` is taken from ``PUBLIC`` and granted to no
  role, so only its owner -- the migrate login -- holds it; its body refuses any other session
  login as well (``auth.forbidden``), in case a later grant ever widens it. The API login
  (``oaf_app``) gains nothing: a compromised API process cannot register a platform-named package.
* **Only a platform package.** Publisher ``oaf`` and the name ``builtin`` or ``assistant``;
  anything else is ``package.manifest_invalid``.

``install_package`` and its operator-session refusal are unchanged: the operator's
``installExtensionPackage`` still goes through it.
"""

from alembic import op

revision = "0020_platform_install"
down_revision = "0019_connection_last_refresh_run"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

INSTALL_PLATFORM_PACKAGE = """CREATE FUNCTION m05_tools.install_platform_package(
  p_publisher text, p_name text, p_version text, p_identity text, p_manifest jsonb,
  p_archive text, p_signatures text[], p_certificates text[], p_signer jsonb, p_tools jsonb,
  p_by text)
RETURNS TABLE (package_id uuid, created boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  existing record;
  tool jsonb;
  fresh uuid;
BEGIN
  -- The migrate login only: the function's owner, which no other login can act as.
  IF session_user IS DISTINCT FROM 'oaf_owner'::name THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  IF p_publisher IS DISTINCT FROM 'oaf' OR p_name IS NULL
     OR p_name NOT IN ('builtin', 'assistant') THEN
    RAISE EXCEPTION 'package.manifest_invalid' USING ERRCODE = 'P0001';
  END IF;
  -- The trust policy's lock (TRUST_LOCK in m05_tools/trust.py), as install_package takes it.
  PERFORM pg_advisory_xact_lock(5, 1);
  IF p_tools IS NULL OR jsonb_typeof(p_tools) <> 'array' OR jsonb_array_length(p_tools) = 0 THEN
    RAISE EXCEPTION 'package.manifest_invalid' USING ERRCODE = 'P0001';
  END IF;
  LOCK TABLE m05_tools.installation_tool_versions IN SHARE ROW EXCLUSIVE MODE;
  SELECT p.id, p.identity_digest INTO existing
    FROM m05_tools.installation_packages p
   WHERE p.publisher = p_publisher AND p.name = p_name AND p.version = p_version;
  IF FOUND THEN
    IF existing.identity_digest IS DISTINCT FROM p_identity THEN
      RAISE EXCEPTION 'package.version_conflict' USING ERRCODE = 'P0001';
    END IF;
    RETURN QUERY SELECT existing.id, false;
    RETURN;
  END IF;
  FOR tool IN SELECT t FROM jsonb_array_elements(p_tools) AS t LOOP
    IF jsonb_typeof(tool -> 'descriptor') IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'package.manifest_invalid' USING ERRCODE = 'P0001';
    END IF;
    IF EXISTS (SELECT 1 FROM m05_tools.installation_tool_versions v
                WHERE v.tool_id = tool ->> 'tool_id'
                  AND v.publisher IS DISTINCT FROM p_publisher) THEN
      RAISE EXCEPTION 'package.manifest_invalid' USING ERRCODE = 'P0001';
    END IF;
    IF EXISTS (SELECT 1 FROM m05_tools.installation_tool_versions v
                WHERE v.tool_id = tool ->> 'tool_id'
                  AND v.schema_version = (tool ->> 'schema_version')::integer
                  AND v.descriptor IS DISTINCT FROM tool -> 'descriptor') THEN
      RAISE EXCEPTION 'package.manifest_invalid' USING ERRCODE = 'P0001';
    END IF;
  END LOOP;
  INSERT INTO m05_tools.installation_packages
    (publisher, name, version, identity_digest, manifest, archive_object, signature_objects,
     certificate_objects, signer, installed_by)
  VALUES (p_publisher, p_name, p_version, p_identity, p_manifest, p_archive, p_signatures,
          p_certificates, p_signer, p_by)
  RETURNING id INTO fresh;
  INSERT INTO m05_tools.installation_tool_versions
    (tool_id, schema_version, package_id, publisher, descriptor)
  SELECT t ->> 'tool_id', (t ->> 'schema_version')::integer, fresh, p_publisher, t -> 'descriptor'
    FROM jsonb_array_elements(p_tools) AS t
   WHERE NOT EXISTS (SELECT 1 FROM m05_tools.installation_tool_versions v
                      WHERE v.tool_id = t ->> 'tool_id'
                        AND v.schema_version = (t ->> 'schema_version')::integer);
  RETURN QUERY SELECT fresh, true;
END
$$"""

INSTALL_PLATFORM_SIG = (
    f"{SCHEMA}.install_platform_package(text, text, text, text, jsonb, text, text[], text[], "
    "jsonb, jsonb, text)"
)

# At module level, so the guard's attribution test can read them. No GRANT: the owner only.
GRANTS: tuple[str, ...] = (f"REVOKE EXECUTE ON FUNCTION {INSTALL_PLATFORM_SIG} FROM PUBLIC",)


def upgrade() -> None:
    for statement in (INSTALL_PLATFORM_PACKAGE, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
