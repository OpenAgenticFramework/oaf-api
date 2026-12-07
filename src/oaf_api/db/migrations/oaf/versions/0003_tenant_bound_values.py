# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Two of the baseline's definers, replaced (oaf-api#12; owner decisions of 2026-11-01).

* ``oaf.dequeue_job()`` builds its ``job`` value in the bearer value format (M01 section 2,
  contracts C73): ``oafj_ten_<the job's tenant hex>_<secret>``. The tenant part is read from the
  job row it takes, never from an argument; the secret is two independent random uuids, lowercase,
  hyphens removed; the stored hash is the sha256 of the whole value.
* ``oaf.mint_delegation(text, uuid)`` records the minting caller's subject as the delegation row's
  subject (M01 section 2, ruled 2026-11-01, G2), so ``oaf.current_subject()`` names the publisher
  actor for audit. Nothing else in either body changes.

``CREATE OR REPLACE`` keeps each function's owner, grants and configuration. Only the owner may
replace a function, so ``oaf_owner`` acts as ``oaf_minting`` for these two statements alone (the
baseline's momentary grant) and gives the membership and the schema privilege back at once. The
guard reads both bodies from this file.

It also grants ``EXECUTE`` on ``oaf.current_subject()`` to M1's membership-events owner (README
A110: M1's ``write_membership_events`` accepts only a membership whose user is the caller's own
subject). The grant is made in this chain so the guard after it already sees the grantee the
pin lists.
"""

from alembic import op

# The role's name comes from the manifest: spelled here, it reads as another module's schema.
from oaf_api.db.guard.manifest import MEMBERSHIP_EVENTS

revision = "0003_tenant_bound_values"
down_revision = "0002_vault_lifecycle_grant"
branch_labels = None
depends_on = None

DEFINERS = (
    # Takes one queued job and mints a job credential in the job's own tenant, valid 15 minutes.
    # Sign-up key jobs are taken only through M3's own dequeue (Ruling (2026-10-29) T15).
    """CREATE OR REPLACE FUNCTION oaf.dequeue_job()
RETURNS TABLE (job_id uuid, job_tenant_id uuid, job_kind text, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
BEGIN
  SELECT q.id, q.tenant_id, q.kind INTO taken
    FROM oaf.jobs q
   WHERE q.state = 'queued' AND q.kind <> 'create_tenant_key'
   ORDER BY q.created_at, q.id
   LIMIT 1
   FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  UPDATE oaf.jobs SET state = 'taken', taken_at = now(), attempts = attempts + 1
   WHERE id = taken.id;
  bearer := 'oafj_ten_' || replace(taken.tenant_id::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job',
            now() + interval '15 minutes');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'dequeue_job: that credential already exists' USING ERRCODE = '23505';
  END;
  job_id := taken.id;
  job_tenant_id := taken.tenant_id;
  job_kind := taken.kind;
  credential := bearer;
  RETURN NEXT;
END
$$""",
    # The buyer comes from the installation row, which must belong to the caller's derived
    # publisher tenant; the publisher is the caller's derived tenant, and the row's subject the
    # caller's own subject.
    """CREATE OR REPLACE FUNCTION oaf.mint_delegation(p_hash text, p_installation uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  publisher_subject uuid;
  buyer uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_installation IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id, c.subject_id INTO publisher, publisher_subject
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF publisher IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: no publisher credential' USING ERRCODE = '42501';
  END IF;
  SELECT i.tenant_id INTO buyer
    FROM oaf.installations i
   WHERE i.installation_id = p_installation AND i.publisher_tenant_id = publisher;
  IF buyer IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: not an installation of this publisher'
      USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, subject_id, expires_at)
    VALUES (p_hash, buyer, 'delegation', publisher, publisher_subject, now() + interval '1 hour');
    INSERT INTO oaf.credential_grants (credential_hash, installation_id)
    VALUES (p_hash, p_installation);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_delegation: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN buyer;
END
$$""",
)

STATEMENTS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "SET ROLE oaf_minting",
    *DEFINERS,
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
    f"GRANT EXECUTE ON FUNCTION oaf.current_subject() TO {MEMBERSHIP_EVENTS}",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
