# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``approval_link`` credentials (oaf-api#62, phase 4 Task 5c; ruling R16, P4S-37): A23 and the
self-scoped reader ``authorize`` needs for step 1.

Every definer is ``plpgsql`` with ``SET search_path = pg_catalog`` and ``EXECUTE`` revoked from
``PUBLIC``, each written out whole in one string so the coverage guard reads its body from here.
Neither function exists before this revision: the guard's earlier entry for A23 was a phase 4
placeholder pin, and no earlier revision defines it, so neither definition here replaces one.

**The pending action is M9's.** M1 never reads M9's schema. It asks M9's binding
definer ``oaf.pending_action_binding(uuid)`` (oaf-orchestrator#93; the shape of M11's
``oaf.firing_binding`` and M5's ``oaf.oauth_flow_binding``) for the action's tenant, status,
liveness and creator. ``EXECUTE`` on it is M9's grant to ``oaf_minting``, the owner of both
functions here. Until M9 ships it, ``to_regprocedure`` finds nothing and both functions refuse:
no link is minted and none is admitted.

**A23** ``oaf.mint_approval_link(pending_action, recipient, expires_at)`` builds the bearer value
itself and returns it; the value is never an argument. It refuses (``42501``) unless:

* the caller is a live ``session``, ``api_key`` or ``run`` (the context ``notify_pending_action``
  runs under), whose tenant is the link's, never an argument;
* the pending action is in that tenant, ``pending`` and live (no deadline, or one in the future);
* the recipient may answer it: a member of that tenant with an answering role (``builder``,
  ``admin`` or ``owner``), and not its creator (a person never answers their own action, R12).

The expiry is capped at the installation's approval-link lifetime and never beyond 24 hours,
whatever the setting says; an expiry already past is refused. Only M13's in-process handle calls
it (``m01_identity/approval_links.py``); ``oaf_app`` is the grantee because M13 runs in the API
process, and no route or internal operation reaches the handle. The binding above is what keeps
an ``oaf_app`` caller from minting a link for an arbitrary member: whoever calls it gets a link
only for someone who could answer that action anyway, and only while it is pending.

**Usable until answered, never spent at the check** (review round 1 ruling). The link is
admitted while its pending action is still ``pending`` and live, and dies when M9 records the
answer. An answer that fails in M9 after M1 admitted it leaves the link usable; once M9 has
recorded one, every later answer through it is refused here, and M9 refuses it as
``already_answered`` too.

**``oaf.current_approval_link()``**: under an ``approval_link`` credential, its pending action,
whether that action is still pending and live **in the link's tenant**, and the recipient's
membership and role **now** (design 6.13: the role is re-read at answer time). No row under any
other credential, and none when the recipient is no longer a member. ``oaf.member_profiles()``
admits no link, rightly: a link reads no member directory. Not in list A; it takes no argument, so
it answers the credential in scope or nothing, as ``oaf.current_file_link()`` does.

Forward only.
"""

from alembic import op

revision = "0045_approval_link"
down_revision = "0044_m18_job_binding"
branch_labels = None
depends_on = None

DEFINERS = (
    # A23. The bearer value is in the format of every oaf.credentials row (contracts C73): the
    # `oafa` prefix, the caller's tenant boundary id and two random uuids.
    """CREATE FUNCTION oaf.mint_approval_link(p_pending_action uuid, p_recipient uuid,
    p_expires_at timestamptz)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  action record;
  recipient_role text;
  lifetime interval;
  bearer text;
BEGIN
  IF p_pending_action IS NULL OR p_recipient IS NULL OR p_expires_at IS NULL THEN
    RAISE EXCEPTION 'mint_approval_link: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF p_expires_at <= now() THEN
    RAISE EXCEPTION 'mint_approval_link: the expiry has passed' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key', 'run');
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'mint_approval_link: no notifying credential' USING ERRCODE = '42501';
  END IF;
  IF to_regprocedure('oaf.pending_action_binding(uuid)') IS NULL THEN
    RAISE EXCEPTION 'mint_approval_link: no pending action binding' USING ERRCODE = '42501';
  END IF;
  SELECT b.tenant_id, b.status, b.live, b.created_by_subject INTO action
    FROM oaf.pending_action_binding(p_pending_action) b;
  IF NOT FOUND OR action.tenant_id IS DISTINCT FROM caller_tenant
     OR action.status IS DISTINCT FROM 'pending' OR action.live IS NOT TRUE THEN
    RAISE EXCEPTION 'mint_approval_link: not a pending action of this tenant'
      USING ERRCODE = '42501';
  END IF;
  SELECT m.role INTO recipient_role FROM oaf.memberships m
   WHERE m.tenant_id = caller_tenant AND m.user_id = p_recipient;
  IF recipient_role IS NULL OR recipient_role NOT IN ('builder', 'admin', 'owner')
     OR action.created_by_subject IS NOT DISTINCT FROM p_recipient THEN
    RAISE EXCEPTION 'mint_approval_link: the recipient may not answer it' USING ERRCODE = '42501';
  END IF;
  SELECT s.approval_link_lifetime INTO lifetime FROM m01_identity.installation_auth_settings s;
  lifetime := LEAST(COALESCE(lifetime, interval '24 hours'), interval '24 hours');
  bearer := 'oafa_ten_' || replace(caller_tenant::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at, pending_action_id)
  VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), caller_tenant, 'approval_link',
          p_recipient, LEAST(p_expires_at, now() + lifetime), p_pending_action);
  RETURN bearer;
END
$$""",
    # Step 1's read: the link in scope, whether its action still waits for an answer, and its
    # recipient's standing now.
    """CREATE FUNCTION oaf.current_approval_link()
RETURNS TABLE (pending_action_id uuid, pending boolean, membership_id uuid, role text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  link record;
  waiting boolean := false;
BEGIN
  SELECT c.tenant_id, c.pending_action_id, m.id AS membership_id, m.role INTO link
    FROM oaf.credentials c
    JOIN oaf.memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.subject_id
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND c.expires_at IS NOT NULL AND c.expires_at > now()
     AND c.kind = 'approval_link'
     AND c.pending_action_id IS NOT NULL;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF to_regprocedure('oaf.pending_action_binding(uuid)') IS NOT NULL THEN
    SELECT COALESCE(b.tenant_id = link.tenant_id AND b.status = 'pending' AND b.live, false)
      INTO waiting
      FROM oaf.pending_action_binding(link.pending_action_id) b;
  END IF;
  pending_action_id := link.pending_action_id;
  pending := COALESCE(waiting, false);
  membership_id := link.membership_id;
  role := link.role;
  RETURN NEXT;
END
$$""",
)

MINT = "oaf.mint_approval_link(uuid, uuid, timestamptz)"
CURRENT = "oaf.current_approval_link()"
SIGNATURES = (MINT, CURRENT)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"GRANT EXECUTE ON FUNCTION {MINT}, {CURRENT} TO oaf_app",
    # Both are the minting role's (it holds M9's EXECUTE on the binding): the migrate login gives
    # up its owner entry first, so the ownership change carries none across.
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM oaf_owner" for sig in SIGNATURES),
    # A23 reads the lifetime and nothing else of the settings row.
    "GRANT SELECT (approval_link_lifetime) ON m01_identity.installation_auth_settings "
    "TO oaf_minting",
)

# The momentary grant of `0002_authority_definers`, taken back at once.
OWNERS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_minting" for sig in SIGNATURES),
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
