# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18 lands at phase 2: files, links, the outbox, A84, A102, A76 and the purge (oaf-api#29).

This is the module's landing revision (``PHASE_HEADS``, rules.md 15): from here every phase 2 pin
of this module whose revision is this one is owed, and the ones still named ``m18_files/phase2``
(the sweep and tenant-purge definers of Task 1c, ``enqueue_event_job``) stay refused until the
revision that writes them.

**Three tenant tables, each ``ENABLE`` + ``FORCE`` row-level security with its own walls**
(contract M18 section 1):

* ``files`` -- one row per file. The wall admits the full-scope kinds and ``job`` (the sweep job
  and the email-intake job, C5), and a ``PUT`` link's ``file_link`` credential for its one row; a
  second, ``FOR SELECT`` policy adds a ``GET`` link's one row for reading. So a ``GET`` link reads
  its file and updates nothing, a ``PUT`` link reads and updates its file, and neither sees any
  other row of any table.
* ``file_links`` -- one row per issued link: a **random** id (``gen_random_uuid()``, version 4,
  unguessable), the file, the method, the maximum size, the expiry (the database's ``now()`` plus
  fifteen minutes, never a caller's value, and a check that it is never later than that), the
  issuing credential's non-secret id (a column default of ``oaf.current_credential_id()``, which no
  application role may insert or update), and the sha256 of the link secret. No job and no
  ``file_link`` reaches it.
* ``outbox`` -- this module's events (ruling R10), commit-safe as M1's and M2's are since
  oaf-api#185: ``xact`` is stamped by a trigger and ``read_outbox`` returns whole finished
  transactions only. A ``PUT`` link may insert rows about its own file and no other.

**A84** ``oaf.redeem_file_link(uuid, text)`` -- owned by the link-lookup owner (``BYPASSRLS``,
``SELECT`` on ``file_links`` only, ``EXECUTE`` on A93; Ruling T9). It finds the row, compares the
sha256 of the presented secret with the stored one **before anything else**, refuses an expired
row, and asks M1 for the ``file_link`` credential with the row's own tenant, id, issuer, file,
method and expiry. Unknown link, wrong secret, expired link, dead issuer and a second redemption of
a ``PUT`` link all answer the one ``file.link_invalid``: no existence oracle. It writes nothing and
returns no tenant (the credential's own format carries the tenant part, as every bearer does).

**A102** ``oaf.complete_link_upload(uuid, bigint, text)`` -- owned by this module's table-owner
role, ``NOBYPASSRLS``, so every statement in it passes the walls above as the link's own credential.
It refuses unless the credential in scope is a live ``file_link`` naming **this link**, its
method is ``PUT``, the file is ``pending`` and the size is the declared one; then marks the file
stored, writes ``file.file.stored`` and records the audit entry through M13's ``record_link_audit``
(A104), whose ``oaf`` entry point it calls (M13's ``0004_link_audit`` has why). Each
step may be its own transaction while the credential is live: nothing here asks when redemption
happened, only which credential is presenting (fix round 5).

The module's other two definers are the per-module ones every emitting, purging module has: A76
``read_outbox`` (as M2's ``0020_commit_safe_outbox`` wrote it) and ``purge_tenant_rows`` (owned
by the purge owner, refused unless M2 has claimed the tenant's purge).

Owner role names come from the manifest: written out, two of them read as foreign schema names to
the database-access lint.
"""

from alembic import op

from oaf_api.db.guard.manifest import LINK_LOOKUP, M18_OWNER

revision = "0003_files"
down_revision = "0002_purge_for_refuses_self"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"
READER = SCHEMA + "_outbox_reader"

# The kinds that reach a tenant's files with their whole scope (section 2's Kinds columns), and the
# job credential that C5 admits on ``files`` and ``outbox``. A delegation is a full-scope caller
# here (createFile, getFile, listFiles and both link operations admit it) and a job is not on
# ``file_links``: a job never issues a link.
FILES_WALL_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND ((SELECT oaf.current_credential_kind()) "
    "IN ('session','api_key','run','delegation','job') "
    "OR id = (SELECT l.file_id FROM oaf.current_file_link() l WHERE l.method = 'PUT'))"
)
FILES_READ_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND id = (SELECT l.file_id FROM oaf.current_file_link() l)"
)
LINKS_WALL_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND (SELECT oaf.current_credential_kind()) "
    "IN ('session','api_key','run','delegation')"
)
OUTBOX_WALL_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND ((SELECT oaf.current_credential_kind()) "
    "IN ('session','api_key','run','delegation','job') "
    "OR file_id = (SELECT l.file_id FROM oaf.current_file_link() l WHERE l.method = 'PUT'))"
)

OWNER_KINDS = (
    "'run','agent','workflow','trigger','installation','template','tenant_export',"
    "'extension_package','openapi_import'"
)
EVENT_TYPES = (
    "'file.file.stored','file.file.pinned','file.file.unpinned','file.file.deleted',"
    "'file.file.purged'"
)

TABLES = (
    f"""
    CREATE TABLE {SCHEMA}.files (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        owner_kind text NOT NULL CHECK (owner_kind IN ({OWNER_KINDS})),
        owner_id text NOT NULL CHECK (char_length(owner_id) BETWEEN 1 AND 120),
        name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255),
        content_type text NOT NULL CHECK (char_length(content_type) BETWEEN 1 AND 255),
        max_size bigint NOT NULL CHECK (max_size >= 0),
        size bigint CHECK (size >= 0),
        digest text CHECK (digest ~ '^[0-9a-f]{{64}}$'),
        state text NOT NULL DEFAULT 'pending'
            CHECK (state IN ('pending', 'stored', 'tombstoned')),
        pinned boolean NOT NULL DEFAULT false,
        pinned_by text,
        expires_at timestamptz,
        deleted_at timestamptz,
        installation_id uuid,
        created_at timestamptz NOT NULL DEFAULT now(),
        stored_at timestamptz,
        -- One write, one salt: the object is sealed under a key derived from the file's data key
        -- and this salt, so no two writes reuse a nonce under one key (crypto.object_key).
        object_salt bytea CHECK (octet_length(object_salt) = 16),
        -- The one PUT link whose upload holds the file, claimed before any byte is written.
        upload_link_id uuid,
        CHECK (state <> 'stored' OR (size IS NOT NULL AND digest IS NOT NULL
                                     AND object_salt IS NOT NULL)),
        CHECK (state <> 'tombstoned' OR deleted_at IS NOT NULL)
    )
    """,
    f"CREATE INDEX files_owner_idx ON {SCHEMA}.files (tenant_id, owner_kind, owner_id, id)",
    f"""
    CREATE TABLE {SCHEMA}.file_links (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        file_id uuid NOT NULL REFERENCES {SCHEMA}.files (id),
        method text NOT NULL CHECK (method IN ('GET', 'PUT')),
        max_size bigint CHECK (max_size >= 0),
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL DEFAULT now() + interval '15 minutes',
        issuing_credential_id uuid NOT NULL DEFAULT oaf.current_credential_id(),
        secret_hash text NOT NULL CHECK (secret_hash ~ '^[0-9a-f]{{64}}$'),
        CHECK (expires_at <= created_at + interval '15 minutes')
    )
    """,
    f"CREATE INDEX file_links_file_idx ON {SCHEMA}.file_links (file_id)",
    # The installation's link-signing key (P2-G13), sealed under the installation key by M3
    # (``seal_installation_value``, purpose ``file_link_key``): one row, readable by every API
    # replica, opened only by M3. No tenant column, no row-level security: it holds no tenant data
    # and nothing in it is readable without the installation key.
    f"""
    CREATE TABLE {SCHEMA}.link_signing_key (
        id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
        sealed bytea NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        file_id uuid NOT NULL,
        type text NOT NULL CHECK (type IN ({EVENT_TYPES})),
        payload jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        xact xid8 NOT NULL DEFAULT pg_current_xact_id()
    )
    """,
    f"CREATE INDEX outbox_xact_seq_idx ON {SCHEMA}.outbox (xact, seq)",
)

# As M2's 0020: the inserting transaction's id whatever the writer supplied, never changed after.
STAMP = (
    """CREATE FUNCTION m18_files.outbox_stamp_xact() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.xact IS DISTINCT FROM OLD.xact THEN
      RAISE EXCEPTION 'outbox: xact cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  NEW.xact := pg_current_xact_id();
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.outbox_stamp_xact() FROM PUBLIC",
    f"CREATE TRIGGER outbox_stamp_xact BEFORE INSERT OR UPDATE OF xact ON {SCHEMA}.outbox "
    "FOR EACH ROW EXECUTE FUNCTION m18_files.outbox_stamp_xact()",
)

WALLS = (
    *(
        statement
        for table in ("files", "file_links", "outbox")
        for statement in (
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
        )
    ),
    f"CREATE POLICY tenant_wall ON {SCHEMA}.files "
    f"USING ({FILES_WALL_CLAUSE}) WITH CHECK ({FILES_WALL_CLAUSE})",
    f"CREATE POLICY tenant_read ON {SCHEMA}.files FOR SELECT USING ({FILES_READ_CLAUSE})",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.file_links "
    f"USING ({LINKS_WALL_CLAUSE}) WITH CHECK ({LINKS_WALL_CLAUSE})",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.outbox "
    f"USING ({OUTBOX_WALL_CLAUSE}) WITH CHECK ({OUTBOX_WALL_CLAUSE})",
)

# A84 (Rulings R27, R33, T9). Every refusal is the one code, raised as P0001 so the API can tell it
# from a missing privilege. The secret is compared by its sha256, so what a timing difference could
# reveal is a prefix of a hash of a 256-bit random value, not of the secret.
REDEEM = """CREATE FUNCTION oaf.redeem_file_link(p_link uuid, p_secret text)
RETURNS TABLE (credential text, file_id uuid, method text, max_size bigint,
               created_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  link record;
  bearer text;
BEGIN
  IF p_link IS NULL OR p_secret IS NULL OR p_secret = '' THEN
    RAISE EXCEPTION 'file.link_invalid' USING ERRCODE = 'P0001';
  END IF;
  SELECT l.id, l.tenant_id, l.file_id, l.method, l.max_size, l.created_at, l.expires_at,
         l.issuing_credential_id, l.secret_hash
    INTO link
    FROM m18_files.file_links l
   WHERE l.id = p_link;
  IF NOT FOUND
     OR link.secret_hash IS DISTINCT FROM encode(sha256(convert_to(p_secret, 'UTF8')), 'hex')
     OR link.expires_at <= now() THEN
    RAISE EXCEPTION 'file.link_invalid' USING ERRCODE = 'P0001';
  END IF;
  BEGIN
    SELECT m.credential INTO bearer
      FROM oaf.mint_file_link_credential(link.tenant_id, link.id, link.issuing_credential_id,
                                         link.file_id, link.method, link.expires_at) m;
  EXCEPTION WHEN insufficient_privilege OR unique_violation THEN
    -- A dead or foreign issuer, an expiry M1 saw pass, or a second PUT redemption.
    RAISE EXCEPTION 'file.link_invalid' USING ERRCODE = 'P0001';
  END;
  credential := bearer;
  file_id := link.file_id;
  method := link.method;
  max_size := link.max_size;
  created_at := link.created_at;
  RETURN NEXT;
END
$$"""

# A102 (fix rounds 4 and 5; Rulings on m4-6 and T9). NOBYPASSRLS: the row reads and writes below
# are admitted by the walls for this credential's one file and nothing else. The audit actor and
# target come from the credential inside A104; nothing here passes them.
COMPLETE = """CREATE FUNCTION oaf.complete_link_upload(p_link uuid, p_size bigint, p_digest text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  link record;
  target record;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'file_link' THEN
    RAISE EXCEPTION 'file.link_invalid' USING ERRCODE = 'P0001';
  END IF;
  SELECT l.link_id, l.file_id, l.method INTO link FROM oaf.current_file_link() l;
  IF NOT FOUND OR p_link IS NULL OR link.link_id IS DISTINCT FROM p_link
     OR link.method IS DISTINCT FROM 'PUT' THEN
    RAISE EXCEPTION 'file.link_invalid' USING ERRCODE = 'P0001';
  END IF;
  SELECT f.id, f.tenant_id, f.state, f.max_size, f.owner_kind, f.owner_id, f.content_type,
         f.upload_link_id, f.object_salt
    INTO target
    FROM m18_files.files f
   WHERE f.id = link.file_id
     FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'file.link_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF target.state <> 'pending' THEN
    RAISE EXCEPTION 'file.already_uploaded' USING ERRCODE = 'P0001';
  END IF;
  -- The upload this completes is the one this link claimed before writing (one live upload per
  -- file); a file another link holds, or that nobody claimed, is not this link's to complete.
  IF target.upload_link_id IS DISTINCT FROM link.link_id OR target.object_salt IS NULL THEN
    RAISE EXCEPTION 'file.link_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF p_size IS NULL OR p_size > target.max_size THEN
    RAISE EXCEPTION 'file.too_large' USING ERRCODE = 'P0001';
  END IF;
  IF p_size <> target.max_size THEN
    RAISE EXCEPTION 'file.size_mismatch' USING ERRCODE = 'P0001';
  END IF;
  IF p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'complete_link_upload: invalid digest' USING ERRCODE = '22023';
  END IF;
  UPDATE m18_files.files f
     SET state = 'stored', size = p_size, digest = p_digest, stored_at = now()
   WHERE f.id = target.id;
  INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload)
  VALUES (target.tenant_id, target.id, 'file.file.stored',
          jsonb_build_object(
            'file_id', 'fil_' || replace(target.id::text, '-', ''),
            'owner', jsonb_build_object('kind', target.owner_kind, 'id', target.owner_id),
            'size', p_size,
            'content_type', target.content_type));
  PERFORM oaf.record_link_audit('file.uploaded');
END
$$"""

# A76 (R10, R33, R38), the commit-safe form of M2's 0020: whole finished transactions only.
READ_OUTBOX = """CREATE FUNCTION m18_files.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m18_files.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type, o.xact::text::bigint
      FROM m18_files.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$$"""

# The grace-end purge of this module's tenant rows (ruling R16): maintenance only, refused unless
# M2 has claimed the tenant's purge. Links first, for their foreign key; the tombstone row is kept
# on purpose (ADR 0006 A6) and is not this module's tenant row to delete.
PURGE = """CREATE FUNCTION m18_files.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m18_files.file_links l WHERE l.tenant_id = p_tenant;
  DELETE FROM m18_files.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m18_files.files f WHERE f.tenant_id = p_tenant;
END
$$"""

REDEEM_SIG = "oaf.redeem_file_link(uuid, text)"
COMPLETE_SIG = "oaf.complete_link_upload(uuid, bigint, text)"
READ_SIG = f"{SCHEMA}.read_outbox(bigint, integer)"
PURGE_SIG = f"{SCHEMA}.purge_tenant_rows(uuid)"
SIGNATURES = (REDEEM_SIG, COMPLETE_SIG, READ_SIG, PURGE_SIG)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app, oaf_worker, {LINK_LOOKUP}, {M18_OWNER}, {READER}",
    # The API. A file's row is read, created and changed behind the walls; the columns it may
    # change are listed, and a link row is inserted without its id, its times or its issuer, which
    # the database fills. The issuer column is neither insertable nor updatable by any application
    # role (section 1), and no role holds UPDATE or DELETE on file_links at all.
    f"GRANT SELECT, INSERT ON {SCHEMA}.files TO oaf_app",
    f"GRANT UPDATE (name, state, size, digest, pinned, pinned_by, expires_at, deleted_at, "
    f"stored_at, object_salt, upload_link_id) ON {SCHEMA}.files TO oaf_app",
    # The sealed link-signing key: read, written once, replaced only if it stops opening.
    f"GRANT SELECT, INSERT, UPDATE (sealed) ON {SCHEMA}.link_signing_key TO oaf_app",
    f"GRANT INSERT (tenant_id, file_id, method, max_size, secret_hash) ON {SCHEMA}.file_links "
    "TO oaf_app",
    f"GRANT SELECT (id, tenant_id, file_id, method, max_size, created_at, expires_at) "
    f"ON {SCHEMA}.file_links TO oaf_app",
    f"GRANT INSERT (tenant_id, file_id, type, payload) ON {SCHEMA}.outbox TO oaf_app",
    # The worker reads files, the table C5 lists for this module's jobs (the sweep of Task 1c),
    # and nothing else here: a job never issues a link, so file_links refuses it by privilege as
    # well as by its wall. It reads no outbox table at all (R38): only through A76.
    f"GRANT SELECT ON {SCHEMA}.files TO oaf_worker",
    # A84's owner: SELECT on file_links and nothing else (Ruling T9).
    f"GRANT SELECT ON {SCHEMA}.file_links TO {LINK_LOOKUP}",
    # A102's owner: the file row it completes and the event it writes, behind the walls.
    f"GRANT SELECT (id, tenant_id, state, max_size, owner_kind, owner_id, content_type, "
    f"upload_link_id, object_salt) ON {SCHEMA}.files TO {M18_OWNER}",
    f"GRANT UPDATE (state, size, digest, stored_at) ON {SCHEMA}.files TO {M18_OWNER}",
    f"GRANT INSERT (tenant_id, file_id, type, payload) ON {SCHEMA}.outbox TO {M18_OWNER}",
    # A76's owner: this one outbox.
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}",
    # The purge owner, for purge_tenant_rows alone (it already enters the schema, 0001).
    f"GRANT SELECT, DELETE ON {SCHEMA}.files, {SCHEMA}.file_links, {SCHEMA}.outbox TO oaf_purge",
    f"GRANT EXECUTE ON FUNCTION {REDEEM_SIG}, {COMPLETE_SIG} TO oaf_app",
    f"GRANT EXECUTE ON FUNCTION {READ_SIG} TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {PURGE_SIG} TO oaf_maint",
)

# The momentary grant (oaf-api#21), once per owner, taken back at once.
OWNERS = (
    f"GRANT {LINK_LOOKUP}, {M18_OWNER}, {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {LINK_LOOKUP}, {M18_OWNER}",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}, oaf_purge",
    f"ALTER FUNCTION {REDEEM_SIG} OWNER TO {LINK_LOOKUP}",
    f"ALTER FUNCTION {COMPLETE_SIG} OWNER TO {M18_OWNER}",
    f"ALTER FUNCTION {READ_SIG} OWNER TO {READER}",
    f"ALTER FUNCTION {PURGE_SIG} OWNER TO oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}, oaf_purge",
    f"REVOKE CREATE ON SCHEMA oaf FROM {LINK_LOOKUP}, {M18_OWNER}",
    "REVOKE oaf_purge FROM oaf_owner",
    f"REVOKE {LINK_LOOKUP}, {M18_OWNER}, {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *STAMP, *WALLS, REDEEM, COMPLETE, READ_OUTBOX, PURGE):
        op.execute(statement)
    for statement in (*GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
