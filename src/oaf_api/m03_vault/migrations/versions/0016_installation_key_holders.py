# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 OQ 7: sealed-value reports and the retired installation-key destroy, A123 and A124 (contract
M03 section 1 ``installation_key_holders``, section 2 *OQ 7 writes*; oaf-api#137).

After an installation-key rotation the old version stays ``retired``: M1's TOTP seeds and M13's
queued email links may still be sealed under it, and M3 cannot see their tables. So each owner
reports how many sealed values it still holds per version, and a retired version is destroyed only
once both owners have reported, after the rotation that retired it, that they hold none on it.

* ``installation_key_holders``: one row per ``(owner, key_version)``, no ``tenant_id``, outside the
  tenant wall, no application-role privilege (like ``installation_keys``). The foreign key cascades
  when A124 deletes the version, so a destroyed version leaves no report behind; the cascade runs
  as the table's owner, so the definer owner needs no ``DELETE`` here.
* **A123** ``report_sealed_values(text, jsonb, integer)``: executable by ``oaf_app`` only, no
  credential check (the internal listener admits only ``oaf-auth`` for owner ``m01`` before the
  call). The third argument is the **scan version**: the active installation-key version the owner
  read before it started counting. It replaces that owner's previous report for every version that
  was already retired when the scan started (``key_version`` below the scan version): each gets a
  row stamped now, with the reported count, or 0 for a version left out.
* **A124** ``destroy_retired_installation_key(int)``: operator (``oaf_app`` with
  ``oaf.current_credential_is_operator()``) or M3's service login (the maintenance job). Under
  ``vault_state`` ``FOR UPDATE`` it refuses unless the version is retired and not the active one,
  no installation secret uses it, and both owners' reports for it are 0 and later than its
  ``retired_at``; then it deletes the version.

**Why a report carries its scan version** (ruling on this issue, review round 1). A report counts
towards a destroy only when the owner's *scan* started after the rotation that retired the version.
When the report arrives says nothing about that: an owner may count 0 while version 1 is active,
the rotation retires version 1, and the delayed report of 0 lands afterwards -- while values sealed
under version 1 between the count and the rotation are still held. Neither the arrival time nor
``reported_at`` against ``retired_at`` can tell that report from a fresh one. So the owner reads the
active version before it counts (``PostgresVault.installation_scan_version``) and passes it, and
A123 writes rows only for versions **below** it: versions advance one at a time (A117 admits only
the active one + 1, and retires the previous), so a version below the scan version was already
retired when the scan began. A version at or above the scan version gets no row from that report,
and A124 reads a missing row as "not reported since the rotation". A scan version above the active
one is ``request.validation``: nobody can have scanned against a version that does not exist yet.

A123 also takes ``vault_state`` ``FOR SHARE`` (waiting for A117's ``FOR UPDATE``) and stamps
``reported_at`` with ``clock_timestamp()`` after it, so every stored row is later than its version's
``retired_at``, which A124 checks as well.

**Refusals.** Domain refusals are SQLSTATE ``P0001`` with the M03 code as the message; malformed
arguments are ``request.validation``. A124's detail is a JSON object with only what failed:
``active`` (true), ``installation_secrets`` (a count) and ``pending`` (owner -> count, or null for
an owner that has not reported since the rotation). It carries no key, wrap or ciphertext. No
outbox event: contract M03 section 4 defines none for this destroy.

Each definer is written out whole in one plain string so the coverage guard reads its expected
body from this file.
"""

from alembic import op

revision = "0016_installation_key_holders"
# The m03_vault head on origin/main, walked by down_revision (the chain is not in numeric order):
# 0001 -> 0004 -> 0002 -> 0005 -> ... -> 0011 -> 0003 -> 0012 -> 0013 -> 0015 -> 0014.
down_revision = "0014_installation_version_read"
branch_labels = None
depends_on = None

OWNER = "oaf_vault_installation"

SCHEMA_CHANGES = (
    """
    CREATE TABLE m03_vault.installation_key_holders (
        owner text NOT NULL CHECK (owner IN ('m01', 'm13')),
        key_version integer NOT NULL
            REFERENCES m03_vault.installation_keys (key_version) ON DELETE CASCADE,
        count bigint NOT NULL CHECK (count >= 0),
        reported_at timestamptz NOT NULL,
        PRIMARY KEY (owner, key_version)
    )
    """,
)

DEFINERS: tuple[str, ...] = (
    # A123: one owner's report replaces its last one, for the versions already retired when its
    # scan started (below the scan version). Every argument is checked before anything is written;
    # a version that does not exist, or a scan version above the active one, is request.validation.
    """CREATE FUNCTION m03_vault.report_sealed_values(p_owner text, p_counts jsonb,
                                               p_scanned_version integer)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  entry record;
  stamp timestamptz;
  active_version integer;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'report_sealed_values: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_owner IS NULL OR p_owner NOT IN ('m01', 'm13')
     OR p_counts IS NULL OR jsonb_typeof(p_counts) <> 'object'
     OR p_scanned_version IS NULL OR p_scanned_version < 1 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  FOR entry IN SELECT e.key, e.value FROM jsonb_each(p_counts) e LOOP
    IF entry.key !~ '^[1-9][0-9]{0,8}$'
       OR jsonb_typeof(entry.value) <> 'number'
       OR entry.value::text !~ '^[0-9]{1,15}$' THEN
      RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
    END IF;
  END LOOP;
  SELECT s.active_installation_key_version INTO active_version
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF NOT FOUND OR p_scanned_version > active_version THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_object_keys(p_counts) AS k(version)
              WHERE NOT EXISTS (SELECT 1 FROM m03_vault.installation_keys i
                                 WHERE i.key_version = k.version::integer)) THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  stamp := clock_timestamp();
  INSERT INTO m03_vault.installation_key_holders AS h (owner, key_version, count, reported_at)
  SELECT p_owner, i.key_version, COALESCE((p_counts ->> i.key_version::text)::bigint, 0), stamp
    FROM m03_vault.installation_keys i
   WHERE i.state = 'retired' AND i.key_version < p_scanned_version
  ON CONFLICT (owner, key_version)
  DO UPDATE SET count = EXCLUDED.count, reported_at = EXCLUDED.reported_at;
END
$$""",
    # A124: a retired installation-key version deleted once nothing can still need it. Every
    # failing condition is collected before refusing, so the detail names all of them; the active
    # version is refused the same way, with the owners it would be waiting for.
    """CREATE FUNCTION m03_vault.destroy_retired_installation_key(p_version integer)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  active_version integer;
  key_state text;
  retired timestamptz;
  in_use bigint;
  holder record;
  owner_name text;
  pending jsonb := '{}'::jsonb;
  failing jsonb := '{}'::jsonb;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    admitted := true;
  ELSIF session_user = 'oaf_app' THEN
    admitted := COALESCE(oaf.current_credential_is_operator(), false);
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'destroy_retired_installation_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_version IS NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_installation_key_version INTO active_version
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  SELECT i.state, i.retired_at INTO key_state, retired
    FROM m03_vault.installation_keys i WHERE i.key_version = p_version FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF p_version = active_version OR key_state IS DISTINCT FROM 'retired' THEN
    failing := failing || jsonb_build_object('active', true);
  END IF;
  SELECT count(*) INTO in_use FROM m03_vault.installation_secrets x
   WHERE x.key_version = p_version;
  IF in_use > 0 THEN
    failing := failing || jsonb_build_object('installation_secrets', in_use);
  END IF;
  FOREACH owner_name IN ARRAY ARRAY['m01', 'm13'] LOOP
    SELECT h.count, h.reported_at INTO holder
      FROM m03_vault.installation_key_holders h
     WHERE h.owner = owner_name AND h.key_version = p_version;
    IF NOT FOUND OR retired IS NULL OR holder.reported_at <= retired THEN
      pending := pending || jsonb_build_object(owner_name, NULL);
    ELSIF holder.count <> 0 THEN
      pending := pending || jsonb_build_object(owner_name, holder.count);
    END IF;
  END LOOP;
  IF pending <> '{}'::jsonb THEN
    failing := failing || jsonb_build_object('pending', pending);
  END IF;
  IF failing <> '{}'::jsonb THEN
    RAISE EXCEPTION 'vault.destroy_condition_not_met' USING ERRCODE = 'P0001',
      DETAIL = failing::text;
  END IF;
  DELETE FROM m03_vault.installation_keys i WHERE i.key_version = p_version;
END
$$""",
)

SIGNATURES = (
    "m03_vault.report_sealed_values(text, jsonb, integer)",
    "m03_vault.destroy_retired_installation_key(integer)",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # The owner's additions (contract M03, *OQ 7 writes*): these and nothing else.
    f"GRANT SELECT, INSERT, UPDATE ON m03_vault.installation_key_holders TO {OWNER}",
    f"GRANT DELETE ON m03_vault.installation_keys TO {OWNER}",
    # Who may run what (README list A rows 123 and 124).
    "GRANT EXECUTE ON FUNCTION m03_vault.report_sealed_values(text, jsonb, integer) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION m03_vault.destroy_retired_installation_key(integer) "
    "TO oaf_app, oaf_vault_service",
)

# The momentary grant (oaf-api#21), as 0002: SET on the owner role and CREATE on the schema for the
# ownership change alone.
OWNERS = (
    f"GRANT {OWNER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA m03_vault TO {OWNER}",
    *(f"ALTER FUNCTION {sig} OWNER TO {OWNER}" for sig in SIGNATURES),
    f"REVOKE CREATE ON SCHEMA m03_vault FROM {OWNER}",
    f"REVOKE {OWNER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*SCHEMA_CHANGES, *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
