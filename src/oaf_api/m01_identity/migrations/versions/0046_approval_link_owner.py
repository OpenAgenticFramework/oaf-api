# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Approval links follow M9's status word and the run that owns the action (oaf-api#63, second
slice; oaf-kernel#231).

Both of 0045's definers, replaced in place by their owner (the minting role), which keeps owner,
grants and configuration. Two changes, nothing else:

* **M9's status word is ``open``.** 0045 compared the binding's ``status`` with ``pending``, but
  M9's ``oaf.pending_action_binding`` (oaf-orchestrator 0003t) answers the row's own word, unmapped:
  ``open`` while unanswered, then ``approved``, ``rejected``, ``expired`` or ``cancelled``. So every
  real mint was refused and no link was ever admitted. A23 and ``oaf.current_approval_link()`` now
  compare ``open``. A link still dies once the action leaves it, whoever answered (M01 amendment
  of 2026-11-19, item 1).
* **A ``run`` notifies only about the action it holds** (M01 amendment of 2026-11-19, item 2; M13
  section 2). The binding now answers ``run_id`` (oaf-orchestrator 0003x): A23 refuses a ``run``
  caller (``42501``, which M13 reports as ``auth.forbidden``) whose run -- the credential's
  ``subject_id``, which is ``oaf.current_subject()`` for a run -- is not that ``run_id``. An action
  that holds no run is owned by no run. ``session`` and ``api_key`` callers are left as 0045 had
  them: M13 refuses both before it reaches the issuer, and the amendment lets the definer keep
  them until a later change narrows it.

A binding without ``run_id`` (oaf-orchestrator before 0003x) fails the mint's read, which the
issuer answers ``auth.forbidden``: fail closed, for every caller, until M9 is migrated.

Forward only.
"""

from alembic import op

revision = "0046_approval_link_owner"
down_revision = "0045_approval_link"
branch_labels = None
depends_on = None

# A23, 0045's body with the two changes. One plain string literal each: the coverage guard reads a
# definer's expected body by walking this file's string constants.
MINT = """CREATE OR REPLACE FUNCTION oaf.mint_approval_link(p_pending_action uuid, p_recipient uuid,
    p_expires_at timestamptz)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller record;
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
  SELECT c.tenant_id, c.kind, c.subject_id INTO caller
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key', 'run');
  caller_tenant := caller.tenant_id;
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'mint_approval_link: no notifying credential' USING ERRCODE = '42501';
  END IF;
  IF to_regprocedure('oaf.pending_action_binding(uuid)') IS NULL THEN
    RAISE EXCEPTION 'mint_approval_link: no pending action binding' USING ERRCODE = '42501';
  END IF;
  SELECT b.tenant_id, b.status, b.live, b.created_by_subject, b.run_id INTO action
    FROM oaf.pending_action_binding(p_pending_action) b;
  IF NOT FOUND OR action.tenant_id IS DISTINCT FROM caller_tenant
     OR action.status IS DISTINCT FROM 'open' OR action.live IS NOT TRUE THEN
    RAISE EXCEPTION 'mint_approval_link: not a pending action of this tenant'
      USING ERRCODE = '42501';
  END IF;
  -- A run notifies only about the action it holds (oaf-kernel#231): any other run of the tenant,
  -- and every run for an action that holds none, is refused before a link exists.
  IF caller.kind = 'run' AND action.run_id IS DISTINCT FROM caller.subject_id THEN
    RAISE EXCEPTION 'mint_approval_link: the run does not own the action' USING ERRCODE = '42501';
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
$$"""

# Step 1's read, 0045's body with M9's status word.
CURRENT = """CREATE OR REPLACE FUNCTION oaf.current_approval_link()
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
    SELECT COALESCE(b.tenant_id = link.tenant_id AND b.status = 'open' AND b.live, false)
      INTO waiting
      FROM oaf.pending_action_binding(link.pending_action_id) b;
  END IF;
  pending_action_id := link.pending_action_id;
  pending := COALESCE(waiting, false);
  membership_id := link.membership_id;
  role := link.role;
  RETURN NEXT;
END
$$"""

MINT_SIG = "oaf.mint_approval_link(uuid, uuid, timestamptz)"
CURRENT_SIG = "oaf.current_approval_link()"
SIGNATURES = (MINT_SIG, CURRENT_SIG)

STATEMENTS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "SET ROLE oaf_minting",
    # The validator of a replaced plpgsql function checks EXECUTE on it, and the owner gave up its
    # own entry in 0045. Held for the replacement only.
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_minting" for sig in SIGNATURES),
    MINT,
    CURRENT,
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM oaf_minting" for sig in SIGNATURES),
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
