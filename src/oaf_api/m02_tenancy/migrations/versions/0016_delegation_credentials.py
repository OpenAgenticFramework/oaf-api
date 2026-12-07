# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Delegation metadata tied to its credential, and the two narrow reads oaf-api#138 needs.

Coordinator rulings on oaf-api#138, 2026-11-04:

* **S1, ``delegation_actions``.** ``delegations`` gains ``credential_id``: the
  ``oaf.credentials.credential_id`` of the delegation the row describes. A70 is replaced so that it
  records it: the caller names the hash of the value it has just minted, and A70 asks
  ``oaf.minted_delegation`` (``oaf/0012_delegation_credentials``) for the one live delegation this
  transaction minted from the caller's own credential for exactly that installation or grant. The
  row's expiry is that credential's own (S3: "the returned and recorded expiry equal the
  credential's"), not a value the caller states, and A70 returns it.

  ``oaf.current_delegation_actions()`` is the only read path: the actions of the live delegation
  row whose credential is the presented one, and ``{}`` for any other credential. The table keeps
  ``NO_DELEGATION_WALL``. **Its owner is ``oaf_tenancy``, not ``oaf_owner`` as the ruling named**,
  and that is forced rather than chosen: ``delegations`` is ``FORCE ROW LEVEL SECURITY`` and owned
  by ``oaf_owner``, which is not ``BYPASSRLS``, so a definer owned by it is held to the very wall
  that refuses a delegation and reads nothing for exactly the credential it exists to answer.
  ``oaf_tenancy`` (``NOLOGIN BYPASSRLS``) already owns every M2 definer and already holds ``SELECT``
  on the table (``0015``). Raised on oaf-api#138.
* **S4, ``publisher_name``.** ``parent_workspace_name()`` answers the name of the caller's own
  parent workspace and nothing else: no argument, so it cannot be pointed at another tenant; a
  workspace with no parent gets ``NULL``.

Worker ruling (oaf-api#138): ``delegation_buyer(installation, grant)`` answers the buyer of the
caller's own installation or support grant, and whether that grant is live; no row otherwise.

**The identity refusal** (coordinator ruling on oaf-api#138, from glue PR #213): a grant that is
unknown, not the caller's, or whose buyer is the caller answers ``tenant.no_access``, one answer
for all three; ``tenant.grant_not_active`` is only for the caller's own grant that is not approved
or has expired. A70 makes that split itself (0015's A70 answered ``grant_not_active`` for all).
A delegation value carries its buyer's id (contracts C73) and is built before it is minted, so the
publisher has to learn the buyer first; ``oaf.installations`` and ``oaf.support_grant_links`` grant
the API login nothing, and the publisher's own listing (A68) pages over every grant it asked for.
It tells the publisher nothing it does not already hold: the buyer is its own child.

Each definer is one plain string literal, because the guard reads the expected body from this
file's own text.
"""

from alembic import op

revision = "0016_delegation_credentials"
down_revision = "0015_support_grant_definers"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

TABLE_CHANGES = (
    # Nullable because a row written by 0015's A70 has none; no such row can be read through the
    # only read path, which matches on this column, so it grants nothing.
    f"ALTER TABLE {SCHEMA}.delegations ADD COLUMN credential_id uuid UNIQUE",
    f"DROP FUNCTION {SCHEMA}.record_delegation(uuid, uuid, uuid, text[], timestamptz)",
)

DEFINERS: tuple[str, ...] = (
    # A70 (R21, C61; oaf-api#138 S1, S3): the metadata row of the delegation the caller has just
    # minted, in the buyer's delegations, tied to that credential. The buyer comes from the grant's
    # or the installation's authority row, whose publisher must be the caller, and must be the
    # minted credential's own buyer; the actions only narrow; the expiry is the credential's.
    """CREATE FUNCTION m02_tenancy.record_delegation(p_delegation uuid, p_installation uuid,
                                            p_grant uuid, p_actions text[],
                                            p_credential text)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  buyer uuid;
  allowed text[];
  grant_end timestamptz;
  grant_state text;
  minted uuid;
  minted_buyer uuid;
  minted_end timestamptz;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'record_delegation: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_delegation IS NULL OR (p_installation IS NULL) = (p_grant IS NULL)
     OR p_actions IS NULL OR cardinality(p_actions) = 0
     OR array_position(p_actions, NULL) IS NOT NULL
     OR p_credential IS NULL OR p_credential !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'record_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'record_delegation: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_grant IS NOT NULL THEN
    -- The identity refusal first (M02, glue PR #213): a grant that is unknown, not the caller's,
    -- or whose buyer is the caller is tenant.no_access, the same answer for each, so a publisher
    -- learns nothing about a grant that is not its own. Only the caller's own grant can be
    -- tenant.grant_not_active: not approved, or past its time.
    SELECT s.buyer_id, s.expires_at, g.actions, s.state INTO buyer, grant_end, allowed, grant_state
      FROM oaf.support_grant_links s
      JOIN m02_tenancy.support_grants g
        ON g.tenant_id = s.buyer_id AND g.id = s.grant_id
       AND g.publisher_tenant_id = s.publisher_id
     WHERE s.grant_id = p_grant AND s.publisher_id = caller AND s.buyer_id <> caller
     FOR SHARE OF s;
    IF buyer IS NULL THEN
      RAISE EXCEPTION 'tenant.no_access' USING ERRCODE = 'P0001';
    END IF;
    IF grant_state IS DISTINCT FROM 'approved' OR grant_end IS NULL OR grant_end <= now() THEN
      RAISE EXCEPTION 'tenant.grant_not_active' USING ERRCODE = 'P0001';
    END IF;
  ELSE
    SELECT i.tenant_id INTO buyer
      FROM oaf.installations i
     WHERE i.installation_id = p_installation AND i.publisher_tenant_id = caller
       AND i.tenant_id <> caller;
    IF buyer IS NULL THEN
      RAISE EXCEPTION 'tenant.no_access' USING ERRCODE = 'P0001';
    END IF;
    allowed := ARRAY['installation.manage', 'installation.settings.publisher_managed',
                     'installation.data.read']::text[];
  END IF;
  IF NOT p_actions <@ allowed THEN
    RAISE EXCEPTION 'tenant.action_not_allowed' USING ERRCODE = 'P0001';
  END IF;
  SELECT m.credential_id, m.buyer_id, m.expires_at INTO minted, minted_buyer, minted_end
    FROM oaf.minted_delegation(p_credential, p_installation, p_grant) m;
  IF minted IS NULL OR minted_buyer IS DISTINCT FROM buyer THEN
    RAISE EXCEPTION 'record_delegation: not a delegation this caller minted here'
      USING ERRCODE = '42501';
  END IF;
  IF minted_end > now() + interval '15 minutes'
     OR minted_end > COALESCE(grant_end, minted_end) THEN
    RAISE EXCEPTION 'record_delegation: expiry out of range' USING ERRCODE = '22023';
  END IF;
  BEGIN
    INSERT INTO m02_tenancy.delegations
           (tenant_id, id, publisher_tenant_id, installation_id, support_grant_id, actions,
            issued_to, expires_at, credential_id)
    VALUES (buyer, p_delegation, caller, p_installation, p_grant,
            ARRAY(SELECT DISTINCT a FROM unnest(p_actions) a ORDER BY a),
            COALESCE(oaf.current_subject()::text, oaf.current_credential_kind()), minted_end,
            minted);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'record_delegation: that delegation is already recorded'
      USING ERRCODE = '23505';
  END;
  RETURN minted_end;
END
$$""",
    # Worker ruling (oaf-api#138): the buyer of the caller's own installation or support grant, and
    # whether the grant is live; no row for anything else, so a publisher learns nothing about a
    # row that is not its own (the identity refusal, glue PR #213).
    """CREATE FUNCTION m02_tenancy.delegation_buyer(p_installation uuid, p_grant uuid)
RETURNS TABLE (buyer_id uuid, active boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'delegation_buyer: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  IF (p_installation IS NULL) = (p_grant IS NULL) THEN
    RAISE EXCEPTION 'delegation_buyer: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'delegation_buyer: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_grant IS NOT NULL THEN
    RETURN QUERY
      SELECT s.buyer_id, (s.state = 'approved' AND s.expires_at > now())
        FROM oaf.support_grant_links s
       WHERE s.grant_id = p_grant AND s.publisher_id = caller AND s.buyer_id <> caller;
  ELSE
    RETURN QUERY
      SELECT i.tenant_id, true
        FROM oaf.installations i
       WHERE i.installation_id = p_installation AND i.publisher_tenant_id = caller
         AND i.tenant_id <> caller;
  END IF;
END
$$""",
    # S4 (oaf-api#138): the name of the caller's own parent workspace, and nothing else.
    """CREATE FUNCTION m02_tenancy.parent_workspace_name()
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  found_name text;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'parent_workspace_name: credential kind not admitted'
      USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'parent_workspace_name: no derived tenant' USING ERRCODE = '42501';
  END IF;
  SELECT t.name INTO found_name
    FROM oaf.tenant_links l
    JOIN m02_tenancy.tenants t ON t.id = l.parent_id
   WHERE l.tenant_id = caller AND l.parent_id IS NOT NULL AND l.parent_id <> caller;
  RETURN found_name;
END
$$""",
    # S1 (oaf-api#138): the actions of the presented delegation, read from its own metadata row,
    # and nothing for any other credential. The only read of delegations a delegation has.
    """CREATE FUNCTION oaf.current_delegation_actions()
RETURNS text[]
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  presented uuid;
  tenant uuid;
  found_actions text[];
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'delegation' THEN
    RETURN '{}'::text[];
  END IF;
  presented := oaf.current_credential_id();
  tenant := oaf.current_tenant();
  IF presented IS NULL OR tenant IS NULL THEN
    RETURN '{}'::text[];
  END IF;
  SELECT d.actions INTO found_actions
    FROM m02_tenancy.delegations d
   WHERE d.credential_id = presented
     AND d.tenant_id = tenant
     AND d.expires_at > now()
     AND (d.support_grant_id IS NULL OR EXISTS (
            SELECT 1 FROM oaf.support_grant_links s
             WHERE s.grant_id = d.support_grant_id AND s.buyer_id = d.tenant_id
               AND s.publisher_id = d.publisher_tenant_id
               AND s.state = 'approved' AND s.expires_at > now()));
  RETURN COALESCE(found_actions, '{}'::text[]);
END
$$""",
)

TENANCY_SIGNATURES = (
    f"{SCHEMA}.record_delegation(uuid, uuid, uuid, text[], text)",
    f"{SCHEMA}.delegation_buyer(uuid, uuid)",
    f"{SCHEMA}.parent_workspace_name()",
)
ACTIONS_READ = "oaf.current_delegation_actions()"

EXECUTE_GRANTS = (
    *(
        f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC"
        for sig in (*TENANCY_SIGNATURES, ACTIONS_READ)
    ),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_app" for sig in (*TENANCY_SIGNATURES, ACTIONS_READ)),
)

# The momentary grant (oaf-api#21), with CREATE on each schema for the ownership change alone.
OWNERS = (
    "GRANT oaf_tenancy TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    "GRANT CREATE ON SCHEMA oaf TO oaf_tenancy",
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_tenancy" for sig in (*TENANCY_SIGNATURES, ACTIONS_READ)),
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_tenancy",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLE_CHANGES, *DEFINERS, *EXECUTE_GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
