# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's operator-authorised writes of installation scope (contract M05 section 3, *Extension
packages* and *Trust policy*; oaf-api#41, phase 3 Task 1).

``0005_tools`` left the six installation tables written by no application role: "only through
operator-authorised paths". These definers are those paths. Each is owned by the tables' owner,
executable by the API login alone, and **refuses before anything else unless the credential in
scope is the installation operator's** (M1's A46, ``oaf.current_credential_is_operator()``, read
inside the body under the caller's own scoped transaction). So a tenant credential -- whatever the
service in front does -- cannot pin a root, approve a publisher, file a revocation list or
register a tool version: the database itself answers ``auth.forbidden``. The route in front asks
``require_operator`` with a recent second factor first; this is the second wall, not the only one.

* ``install_package``: one installation package and the tool versions its manifest declares, after
  the service extracted, verified and parsed it (it runs no package code; the database never sees
  the archive). Installs are serialised (a ``SHARE ROW EXCLUSIVE`` lock on the tool versions, which
  conflicts with itself), so the collision checks read what the inserts rely on. Same name and
  version with the same identity answers the existing package (``created`` false); with another
  identity ``package.version_conflict``. A tool id held by a built-in row or by another publisher,
  and a registered schema version with other contents, are ``package.manifest_invalid``
  (oaf-kernel#167 ruling 8); an unchanged tool in a newer package version keeps its first
  registration, so its pins never move.
* ``ensure_trust_root``: the installation's own root (and the platform root) as rows, so an
  approval or a revocation list can name them; idempotent.
* ``pin_trust_root`` / ``unpin_trust_root``: an operator's root, obtained out of band (ADR 0018).
  The own root is never unpinned here.
* ``approve_publisher`` / ``revoke_publisher_approval``: an approval binds one root
  (oaf-kernel#167 ruling 2).
* **The trust policy's lock.** ``unpin_trust_root``, ``revoke_publisher_approval`` and
  ``store_revocation_list`` -- every change that withdraws trust -- and ``install_package`` each
  take the transaction-scoped advisory lock ``(5, 1)`` after the operator check. The install's
  service takes it first, re-reads the policy and verifies again in the same transaction it
  registers in, so a revocation either commits before that read (and refuses the install) or
  waits until the install has committed (oaf-api#466 review).
* ``store_revocation_list``: a pinned root's list -- the own root's re-issued by
  ``revokePublisherKey``, or a partner root's filed by the operator after the service verified it
  against that root (oaf-api#466 round 2) -- the envelope's text exactly as its root signed it, by
  compare-and-swap on the text it replaces, so two concurrent revocations cannot lose one another's
  key (the loser is retried by the service).

``installation_packages`` gains ``certificate_objects``: install takes the publisher key
certificates beside the signatures and stores them with them (M05 *Amendments (2026-11-18,
oaf-kernel#167 and oaf-box#24)* item 4), for ``PackageMount.certificate_objects``; and
``signer``, who vouched for the identity (publisher, key id, root), which ``getExtensionPackage``
answers. No row exists yet (nothing could write the table before this revision), so both are
``NOT NULL`` with no default.

A refusal is ``RAISE`` with SQLSTATE ``P0001`` and the section 5 code as its message; the service
maps it back (``m05_tools/errors.py``).
"""

from alembic import op

revision = "0009_trust_and_install"
down_revision = "0008_outbox_api_reach"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

COLUMN = (
    f"ALTER TABLE {SCHEMA}.installation_packages "
    "ADD COLUMN certificate_objects text[] NOT NULL CHECK (cardinality(certificate_objects) > 0), "
    "ADD COLUMN signer jsonb NOT NULL CHECK (jsonb_typeof(signer) = 'object')"
)

# Every body opens with the same refusal, written out in each so each body reads alone (the
# guard reads a definer from one plain string literal).

INSTALL_PACKAGE = """CREATE FUNCTION m05_tools.install_package(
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
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  -- The trust policy's lock (TRUST_LOCK in m05_tools/trust.py): a withdrawal of trust waits for
  -- an install holding it, and an install waits for this withdrawal to commit.
  PERFORM pg_advisory_xact_lock(5, 1);
  IF p_tools IS NULL OR jsonb_typeof(p_tools) <> 'array' OR jsonb_array_length(p_tools) = 0 THEN
    RAISE EXCEPTION 'package.manifest_invalid' USING ERRCODE = 'P0001';
  END IF;
  -- One install at a time: the checks below read what the inserts then rely on.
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
    -- Held by a built-in row or by another publisher's package.
    IF EXISTS (SELECT 1 FROM m05_tools.installation_tool_versions v
                WHERE v.tool_id = tool ->> 'tool_id'
                  AND v.publisher IS DISTINCT FROM p_publisher) THEN
      RAISE EXCEPTION 'package.manifest_invalid' USING ERRCODE = 'P0001';
    END IF;
    -- A registered schema version is immutable: the same contents or nothing.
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

ENSURE_TRUST_ROOT = """CREATE FUNCTION m05_tools.ensure_trust_root(
  p_fingerprint text, p_name text, p_own boolean, p_by text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m05_tools.trust_roots (fingerprint, name, own, pinned_by)
  VALUES (p_fingerprint, p_name, COALESCE(p_own, false), p_by)
  ON CONFLICT (fingerprint) DO NOTHING;
END
$$"""

PIN_TRUST_ROOT = """CREATE FUNCTION m05_tools.pin_trust_root(
  p_fingerprint text, p_name text, p_by text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m05_tools.trust_roots (fingerprint, name, own, pinned_by)
  VALUES (p_fingerprint, p_name, false, p_by)
  ON CONFLICT (fingerprint) DO NOTHING;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trust.root_already_pinned' USING ERRCODE = 'P0001';
  END IF;
END
$$"""

UNPIN_TRUST_ROOT = """CREATE FUNCTION m05_tools.unpin_trust_root(p_fingerprint text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  -- The trust policy's lock (TRUST_LOCK in m05_tools/trust.py): a withdrawal of trust waits for
  -- an install holding it, and an install waits for this withdrawal to commit.
  PERFORM pg_advisory_xact_lock(5, 1);
  -- The installation's own root is never unpinned: its list and its certificates are the policy.
  DELETE FROM m05_tools.trust_roots r WHERE r.fingerprint = p_fingerprint AND NOT r.own;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trust.root_not_found' USING ERRCODE = 'P0001';
  END IF;
END
$$"""

APPROVE_PUBLISHER = """CREATE FUNCTION m05_tools.approve_publisher(
  p_publisher text, p_fingerprint text, p_by text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM m05_tools.trust_roots r WHERE r.fingerprint = p_fingerprint) THEN
    RAISE EXCEPTION 'trust.root_not_found' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m05_tools.approved_publishers (publisher, root_fingerprint, approved_by)
  VALUES (p_publisher, p_fingerprint, p_by)
  ON CONFLICT (publisher, root_fingerprint) DO NOTHING;
END
$$"""

REVOKE_PUBLISHER_APPROVAL = """CREATE FUNCTION m05_tools.revoke_publisher_approval(
  p_publisher text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  -- The trust policy's lock (TRUST_LOCK in m05_tools/trust.py): a withdrawal of trust waits for
  -- an install holding it, and an install waits for this withdrawal to commit.
  PERFORM pg_advisory_xact_lock(5, 1);
  DELETE FROM m05_tools.approved_publishers a WHERE a.publisher = p_publisher;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trust.publisher_not_found' USING ERRCODE = 'P0001';
  END IF;
END
$$"""

STORE_REVOCATION_LIST = """CREATE FUNCTION m05_tools.store_revocation_list(
  p_fingerprint text, p_expected text, p_envelope text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  current_list text;
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  -- The trust policy's lock (TRUST_LOCK in m05_tools/trust.py): a withdrawal of trust waits for
  -- an install holding it, and an install waits for this withdrawal to commit.
  PERFORM pg_advisory_xact_lock(5, 1);
  -- Any pinned root's list: the own root's as M3 signed it, a partner root's as the operator
  -- filed it after the service verified it against that root (oaf-api#466 round 2).
  PERFORM 1 FROM m05_tools.trust_roots r WHERE r.fingerprint = p_fingerprint FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trust.root_not_found' USING ERRCODE = 'P0001';
  END IF;
  SELECT l.envelope INTO current_list
    FROM m05_tools.revocation_lists l WHERE l.root_fingerprint = p_fingerprint;
  IF current_list IS DISTINCT FROM p_expected THEN
    -- Another revocation landed since the caller read the list: it re-reads and signs again.
    RAISE EXCEPTION 'revocation list changed' USING ERRCODE = '40001';
  END IF;
  INSERT INTO m05_tools.revocation_lists (root_fingerprint, envelope)
  VALUES (p_fingerprint, p_envelope)
  ON CONFLICT (root_fingerprint) DO UPDATE SET envelope = EXCLUDED.envelope, updated_at = now();
END
$$"""

INSTALL_SIG = (
    f"{SCHEMA}.install_package(text, text, text, text, jsonb, text, text[], text[], jsonb, jsonb, "
    "text)"
)
ENSURE_SIG = f"{SCHEMA}.ensure_trust_root(text, text, boolean, text)"
PIN_SIG = f"{SCHEMA}.pin_trust_root(text, text, text)"
UNPIN_SIG = f"{SCHEMA}.unpin_trust_root(text)"
APPROVE_SIG = f"{SCHEMA}.approve_publisher(text, text, text)"
REVOKE_APPROVAL_SIG = f"{SCHEMA}.revoke_publisher_approval(text)"
STORE_LIST_SIG = f"{SCHEMA}.store_revocation_list(text, text, text)"
SIGNATURES = (
    INSTALL_SIG,
    ENSURE_SIG,
    PIN_SIG,
    UNPIN_SIG,
    APPROVE_SIG,
    REVOKE_APPROVAL_SIG,
    STORE_LIST_SIG,
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_app" for sig in SIGNATURES),
)


def upgrade() -> None:
    for statement in (
        COLUMN,
        INSTALL_PACKAGE,
        ENSURE_TRUST_ROOT,
        PIN_TRUST_ROOT,
        UNPIN_TRUST_ROOT,
        APPROVE_PUBLISHER,
        REVOKE_PUBLISHER_APPROVAL,
        STORE_REVOCATION_LIST,
        *GRANTS,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
