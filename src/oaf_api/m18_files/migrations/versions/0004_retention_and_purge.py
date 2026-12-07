# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18 Task 1c: retention, the sweep's columns, the tenant byte purge and installation objects
(oaf-api#30; contract M18 sections 1, 2 and 4; ADR 0006 rules 8, 9 and 10, A3).

**Files.** ``purged_at`` marks a tombstone whose bytes and key the sweep has deleted (rule 9), so
the next sweep does not repeat it and reconciliation can tell a tombstone still holding its
object (``purged_at IS NULL``) from one that holds nothing. The row itself stays: rule 4 deletes a
key or an object only when it has no row and no tombstone, and this row is that tombstone. The API
may set the column, behind the files wall, under the sweep's ``job`` credential.

**Outbox.** Two events have no tenant and no file: ``file.tenant.purged`` and
``file.tenant_purge.stalled`` belong to the installation stream (section 4). Both columns become
nullable; the wall still admits a tenant credential only to rows whose ``tenant_id`` is its own,
so a row with none is invisible to every tenant.

**Tenant tombstones** gain what the purge records (ADR 0006 rule 10):

* ``claimed_at`` -- the latest claim. A claim is offered again only fifteen minutes after the last
  one, so two maintenance runs never purge the same tenant at once and a run that died holding a
  claim does not hold it for ever;
* ``first_claimed_at`` -- when the purge first became possible. The stall clock (``deleted_at`` +
  grace + 1 day) runs from here as well as from ``deleted_at``: the byte purge waits for M2's
  grace-end purge to remove the tenant's row, which is thirty days after the deletion, and a clock
  read from ``deleted_at`` alone would call every deleted tenant stalled for a month (ruling in the
  pull request);
* ``purged_at`` -- the bytes are gone. **The row is kept** rather than deleted (ruling in the pull
  request): A28 refuses a tombstoned id at tenant creation (A6), and a deleted row would let the
  id back in;
* ``stalled_at`` -- when ``file.tenant_purge.stalled`` was written for it, so it is written once.

Every claim counts an attempt and sets ``last_error`` to a fixed text that completion clears; a
claim that is never completed is therefore a recorded failure without the worker writing a
storage error (which may name a path) into the database.

**Definers** (list A, ADR 0006 A3), each written out whole so the guard reads its body here:

* ``oaf.enqueue_sweep_jobs()`` -- one ``file_sweep`` job per active tenant that has none queued,
  the tenants read from ``oaf.tenant_links``, never an argument. Owned by ``oaf_minting``, which
  already reads that table and inserts jobs; executable by ``oaf_worker`` (M9's scheduler).
  ``oaf.dequeue_job()`` takes them and mints the ``job`` credential (A2).
* ``oaf.claim_tenant_purge()`` -- one tombstone whose grace has passed, whose tenant has no
  ``oaf.tenant_links`` row left and whose M2 grace-end purge is not mid-claim (A27), ``FOR UPDATE
  SKIP LOCKED``. Owned by ``oaf_purge``, executable by ``oaf_maint``.
* ``oaf.complete_tenant_purge(uuid)`` -- the tenant's whole M18 purge after its bytes are gone:
  every M18 row of the tenant (links, outbox, files) and the tombstone marked purged with
  ``file.tenant.purged``. Admitted inside M2's grace-end purge of that tenant (A27 true; M2's run
  drives this step, review round 1 on oaf-api#398) or for a tombstone this module claimed (the
  claim's predicate again). Refused until the deletion is older than an upload link's longest
  life plus a margin (30 minutes), so a write redeemed before the deletion cannot land after the
  purge's emptiness check (review round 2). Same owner and caller.
* ``m18_files.purge_health()`` -- the counts of section 2's ``purge_health`` (stalled, failed), and
  ``file.tenant_purge.stalled`` for each tombstone that has newly stalled. Counts only: no tenant id
  leaves it. Same owner and caller. Not in list A by name; recorded in the pull request.

**Installation objects** (ADR 0006 rule 8): no ``tenant_id``, outside tenant RLS. The object key
is ``installation/<kind>/<id>`` from the row's own random id, never from the identity digest a
caller passes. The API reads the table (a run's box start, served only if the run's pins name the
digest); it writes nothing here, so no tenant credential can write installation scope. The
maintenance login writes it, as the owner's member, through the operator paths.
"""

from alembic import op

revision = "0004_retention_and_purge"
down_revision = "0003_files"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"

EVENT_TYPES = (
    "'file.file.stored','file.file.pinned','file.file.unpinned','file.file.deleted',"
    "'file.file.purged','file.tenant.purged','file.tenant_purge.stalled'"
)
INSTALLATION_KINDS = "'extension_archive','extension_signature','builtin_package'"

TABLES = (
    f"ALTER TABLE {SCHEMA}.files ADD COLUMN purged_at timestamptz",
    f"ALTER TABLE {SCHEMA}.files ADD CONSTRAINT files_purged_is_tombstone "
    "CHECK (purged_at IS NULL OR state = 'tombstoned')",
    # The sweep's two reads: what has expired, and which tombstones still hold bytes.
    f"CREATE INDEX files_expiry_idx ON {SCHEMA}.files (tenant_id, expires_at) "
    "WHERE state <> 'tombstoned' AND expires_at IS NOT NULL",
    f"CREATE INDEX files_unpurged_idx ON {SCHEMA}.files (tenant_id, deleted_at) "
    "WHERE state = 'tombstoned' AND purged_at IS NULL",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN tenant_id DROP NOT NULL",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN file_id DROP NOT NULL",
    f"ALTER TABLE {SCHEMA}.outbox DROP CONSTRAINT outbox_type_check",
    f"ALTER TABLE {SCHEMA}.outbox ADD CONSTRAINT outbox_type_check CHECK (type IN ({EVENT_TYPES}))",
    # A tenant event names its tenant and its file; an installation event names neither.
    f"ALTER TABLE {SCHEMA}.outbox ADD CONSTRAINT outbox_stream_check CHECK ("
    "(type IN ('file.tenant.purged', 'file.tenant_purge.stalled') "
    "AND tenant_id IS NULL AND file_id IS NULL) OR "
    "(type NOT IN ('file.tenant.purged', 'file.tenant_purge.stalled') "
    "AND tenant_id IS NOT NULL AND file_id IS NOT NULL))",
    f"ALTER TABLE {SCHEMA}.tenant_tombstones ADD COLUMN claimed_at timestamptz",
    f"ALTER TABLE {SCHEMA}.tenant_tombstones ADD COLUMN first_claimed_at timestamptz",
    f"ALTER TABLE {SCHEMA}.tenant_tombstones ADD COLUMN purged_at timestamptz",
    f"ALTER TABLE {SCHEMA}.tenant_tombstones ADD COLUMN stalled_at timestamptz",
    f"""
    CREATE TABLE {SCHEMA}.installation_objects (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        kind text NOT NULL CHECK (kind IN ({INSTALLATION_KINDS})),
        identity_digest text NOT NULL
            CHECK (identity_digest ~ '^[a-z0-9]{{1,16}}:[A-Za-z0-9._-]{{1,128}}$'),
        size bigint NOT NULL CHECK (size >= 0),
        content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{{64}}$'),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (kind, identity_digest)
    )
    """,
)

DEFINERS = (
    # ADR 0006 rule 9, A3: one sweep job per live tenant, the tenant from the authority schema's
    # tenant rows and never an argument. A tenant with a sweep already queued gets no second one;
    # a taken one does not hold the next, so a job whose worker died does not stop the sweeps.
    """CREATE FUNCTION oaf.enqueue_sweep_jobs() RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  queued integer;
BEGIN
  INSERT INTO oaf.jobs (tenant_id, kind)
  SELECT t.tenant_id, 'file_sweep'
    FROM oaf.tenant_links t
   WHERE t.state = 'active'
     AND NOT EXISTS (
       SELECT 1 FROM oaf.jobs j
        WHERE j.tenant_id = t.tenant_id AND j.kind = 'file_sweep' AND j.state = 'queued'
     );
  GET DIAGNOSTICS queued = ROW_COUNT;
  RETURN queued;
END
$$""",
    # ADR 0006 rule 10: one tombstone past its grace whose tenant row is gone, and whose M2
    # grace-end purge is not mid-claim, so a tenant whose rows are still being removed keeps its
    # bytes until that has finished. A claim counts an attempt and records a failure that only the
    # completion clears.
    """CREATE FUNCTION oaf.claim_tenant_purge() RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT t.tenant_id INTO target
    FROM m18_files.tenant_tombstones t
   WHERE t.purged_at IS NULL
     AND t.deleted_at + interval '24 hours' < now()
     AND (t.claimed_at IS NULL OR t.claimed_at < now() - interval '15 minutes')
     AND NOT EXISTS (SELECT 1 FROM oaf.tenant_links l WHERE l.tenant_id = t.tenant_id)
     AND NOT COALESCE(oaf.tenant_purge_claimed(t.tenant_id), false)
   ORDER BY t.deleted_at, t.tenant_id
   LIMIT 1
   FOR UPDATE OF t SKIP LOCKED;
  IF target IS NULL THEN
    RETURN NULL;
  END IF;
  UPDATE m18_files.tenant_tombstones
     SET attempts = attempts + 1,
         claimed_at = now(),
         first_claimed_at = COALESCE(first_claimed_at, now()),
         last_error = 'purge not completed'
   WHERE tenant_id = target;
  RETURN target;
END
$$""",
    # The tenant's whole M18 purge, rows and the tombstone, in one transaction. Admitted in two
    # cases only: inside M2's grace-end purge of that tenant (A27 true: M2 drives this step,
    # after the bytes are gone, before its own A26), or for a tombstone this module claimed (the
    # claim's predicate again: past the grace, no tenant row left). Every M18 row of the tenant
    # goes; the tombstone row is kept and marked purged (A6: the id is never reused).
    """CREATE FUNCTION oaf.complete_tenant_purge(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  driven boolean;
  tomb record;
  has_tomb boolean;
BEGIN
  IF p_tenant IS NULL THEN
    RAISE EXCEPTION 'complete_tenant_purge: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  driven := COALESCE(oaf.tenant_purge_claimed(p_tenant), false);
  SELECT t.purged_at, t.claimed_at, t.deleted_at INTO tomb
    FROM m18_files.tenant_tombstones t
   WHERE t.tenant_id = p_tenant
   FOR UPDATE OF t;
  has_tomb := FOUND;
  IF NOT driven AND NOT (
       has_tomb AND tomb.purged_at IS NULL AND tomb.claimed_at IS NOT NULL
       AND tomb.deleted_at + interval '24 hours' < now()
       AND NOT EXISTS (SELECT 1 FROM oaf.tenant_links l WHERE l.tenant_id = p_tenant)) THEN
    RAISE EXCEPTION 'complete_tenant_purge: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  -- An upload redeemed before the deletion may still write its object until its link expires
  -- (15 minutes at most). Not before the deletion is older than that and a margin: until then
  -- the tombstone stays unpurged and claimable, and the step that called this tries again.
  IF has_tomb AND tomb.purged_at IS NULL AND tomb.deleted_at + interval '30 minutes' >= now() THEN
    RAISE EXCEPTION 'complete_tenant_purge: an upload may still write' USING ERRCODE = '55000';
  END IF;
  DELETE FROM m18_files.file_links l WHERE l.tenant_id = p_tenant;
  DELETE FROM m18_files.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m18_files.files f WHERE f.tenant_id = p_tenant;
  IF has_tomb AND tomb.purged_at IS NULL THEN
    UPDATE m18_files.tenant_tombstones
       SET purged_at = now(), claimed_at = NULL, last_error = NULL
     WHERE tenant_id = p_tenant;
    INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload)
    VALUES (NULL, NULL, 'file.tenant.purged',
            jsonb_build_object('tenant_tombstone_id', p_tenant::text));
  END IF;
END
$$""",
    # Section 2's purge_health, counts only. A tombstone is stalled once both deleted_at and its
    # first claim are more than the grace plus a day behind; each newly stalled one is reported
    # once, on the installation stream, with its attempts and the fixed failure text.
    """CREATE FUNCTION m18_files.purge_health()
RETURNS TABLE (stalled bigint, failed_attempts bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  WITH newly AS (
    UPDATE m18_files.tenant_tombstones t
       SET stalled_at = now()
     WHERE t.purged_at IS NULL
       AND t.stalled_at IS NULL
       AND t.first_claimed_at IS NOT NULL
       AND t.deleted_at + interval '48 hours' < now()
       AND t.first_claimed_at + interval '24 hours' < now()
    RETURNING t.attempts, t.last_error
  )
  INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload)
  SELECT NULL, NULL, 'file.tenant_purge.stalled',
         jsonb_build_object('attempts', n.attempts, 'last_error', n.last_error)
    FROM newly n;
  RETURN QUERY
  SELECT count(*) FILTER (WHERE t.stalled_at IS NOT NULL),
         count(*) FILTER (WHERE t.last_error IS NOT NULL)
    FROM m18_files.tenant_tombstones t
   WHERE t.purged_at IS NULL;
END
$$""",
)

ENQUEUE_SIG = "oaf.enqueue_sweep_jobs()"
CLAIM_SIG = "oaf.claim_tenant_purge()"
COMPLETE_SIG = "oaf.complete_tenant_purge(uuid)"
HEALTH_SIG = f"{SCHEMA}.purge_health()"
PURGE_SIGNATURES = (CLAIM_SIG, COMPLETE_SIG, HEALTH_SIG)

GRANTS = (
    # The sweep marks a tombstone purged, behind the files wall, under its job credential.
    f"GRANT UPDATE (purged_at) ON {SCHEMA}.files TO oaf_app",
    # Box start reads an installation object's row; nothing in a tenant's reach writes one.
    f"GRANT SELECT ON {SCHEMA}.installation_objects TO oaf_app",
    # The purge owner: what the claim, the completion and the health count write, the tenant rows
    # the claim asks about, and the installation-stream events.
    f"GRANT UPDATE (attempts, last_error, claimed_at, first_claimed_at, purged_at, stalled_at) "
    f"ON {SCHEMA}.tenant_tombstones TO oaf_purge",
    "GRANT SELECT (tenant_id) ON oaf.tenant_links TO oaf_purge",
    f"GRANT INSERT (tenant_id, file_id, type, payload) ON {SCHEMA}.outbox TO oaf_purge",
)

# The momentary grants (oaf-api#21), once per owner, taken back at once.
OWNERS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "SET ROLE oaf_minting",
    DEFINERS[0],
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {ENQUEUE_SIG} TO oaf_worker",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf, {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    *DEFINERS[1:],
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in PURGE_SIGNATURES),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_maint" for sig in PURGE_SIGNATURES),
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf, {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
