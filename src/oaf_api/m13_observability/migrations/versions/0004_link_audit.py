# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A104: the audit entry of an upload completed through a link (oaf-api#29; M13 lands at phase 2).

This is M13's landing revision at phase 2 (``PHASE_HEADS``), the M13 half of M18's file pair.

``m13_observability.record_link_audit(text)`` takes the **action only** (Rulings T14, T16). The
tenant is ``oaf.current_tenant()``, and the file and the actor both come from M1's
``oaf.current_file_link()`` under the link's own credential, so a caller cannot name another file,
another tenant or another actor. It refuses unless that credential is a live ``file_link``; the
entry's actor is the **issuing** credential's actor, which M1 copied onto the link credential at
mint, and its source is ``file_link``. Its owner is a minimal M13 role, ``NOLOGIN BYPASSRLS``,
holding ``INSERT`` on ``audit_entries`` and nothing else here (list A104; the guard bounds it).
It is executable by one role: the owner of M18's ``oaf.complete_link_upload`` (A102).

**Why there is also ``oaf.record_link_audit(text)``.** A102 is written by M18's own migration, and
the database-access lint (ADR 0010 point 2) refuses the name of any other module's schema in that
file -- even inside a function body -- so A102 cannot spell the call to A104. Calls across modules
go through the authority schema, which is exactly what this second function is: an ``oaf``
definer, owned by A104's owner, whose whole body is the call to A104 with the same one argument,
executable by A102's owner alone. It adds no reach: it can do nothing A104 does not do, for nobody
A104 does not already admit (the same shape M1's ``0026`` used for the binding definers). Recorded
on the pull request as a ruling; A104 itself stays where list A and the M13 suite put it.

The issuer's actor as M1's resolver writes it: a user for a session or an approval link, the run
for a run credential, the publisher for a delegation, the job for a job. An API key's actor is its
own credential id in M1, and ``oaf.current_file_link()`` does not return that id, so an upload
through a link an API key issued records the key's subject when it has one and ``system``
otherwise (a follow-up on M1's A98 to return the issuing credential id).

Role names come from the manifest: written out, they read as foreign schema names to the lint.
"""

from alembic import op

from oaf_api.db.guard.manifest import LINK_AUDIT, M18_OWNER

revision = "0004_link_audit"
down_revision = "0003_smtp_settings"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

RECORD = """CREATE FUNCTION m13_observability.record_link_audit(p_action text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  link record;
  scope_tenant uuid;
  actor_kind text;
  actor_id text;
BEGIN
  IF p_action IS NULL OR p_action !~ '^[a-z_]+(\\.[a-z_]+)+$' OR char_length(p_action) > 120 THEN
    RAISE EXCEPTION 'record_link_audit: invalid action' USING ERRCODE = '22023';
  END IF;
  SELECT l.file_id, l.issuer_kind, l.issuer_subject_id INTO link FROM oaf.current_file_link() l;
  IF NOT FOUND OR link.file_id IS NULL THEN
    RAISE EXCEPTION 'record_link_audit: no file_link credential in scope' USING ERRCODE = '42501';
  END IF;
  scope_tenant := oaf.current_tenant();
  IF scope_tenant IS NULL THEN
    RAISE EXCEPTION 'record_link_audit: no tenant in scope' USING ERRCODE = '42501';
  END IF;
  IF link.issuer_subject_id IS NULL THEN
    actor_kind := 'system';
    actor_id := 'system';
  ELSIF link.issuer_kind IN ('session', 'approval_link') THEN
    actor_kind := 'user';
    actor_id := 'usr_' || replace(link.issuer_subject_id::text, '-', '');
  ELSIF link.issuer_kind = 'run' THEN
    actor_kind := 'run';
    actor_id := 'run_' || replace(link.issuer_subject_id::text, '-', '');
  ELSIF link.issuer_kind = 'delegation' THEN
    actor_kind := 'publisher';
    actor_id := 'usr_' || replace(link.issuer_subject_id::text, '-', '');
  ELSIF link.issuer_kind = 'job' THEN
    actor_kind := 'job';
    actor_id := 'job_' || replace(link.issuer_subject_id::text, '-', '');
  ELSE
    actor_kind := 'api_key';
    actor_id := 'key_' || replace(link.issuer_subject_id::text, '-', '');
  END IF;
  INSERT INTO m13_observability.audit_entries
    (tenant_id, actor_kind, actor_id, source, action, target_kind, target_id, before, after, at,
     request_id)
  VALUES (scope_tenant, actor_kind, actor_id, 'file_link', p_action, 'file',
          'fil_' || replace(link.file_id::text, '-', ''), NULL, NULL, now(),
          'req_' || replace(gen_random_uuid()::text, '-', ''));
END
$$"""

# The entry point in the authority schema (module docstring): the call and nothing else.
ENTRY = """CREATE FUNCTION oaf.record_link_audit(p_action text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM m13_observability.record_link_audit(p_action);
END
$$"""

RECORD_SIG = f"{SCHEMA}.record_link_audit(text)"
ENTRY_SIG = "oaf.record_link_audit(text)"

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {RECORD_SIG} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {ENTRY_SIG} FROM PUBLIC",
    # A104's owner: the tenant stream, insert only. It already enters the authority schema and
    # holds EXECUTE on oaf.current_file_link() (M1's 0026) and on oaf.current_tenant() (oaf/0022).
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {LINK_AUDIT}",
    f"GRANT INSERT ON {SCHEMA}.audit_entries TO {LINK_AUDIT}",
    # A102's owner, the one caller: A104 directly (the suite calls it so) and its entry point.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {M18_OWNER}",
    f"GRANT EXECUTE ON FUNCTION {RECORD_SIG}, {ENTRY_SIG} TO {M18_OWNER}",
)

# The momentary grant (oaf-api#21): the migrate login hands both functions to A104's owner and
# gives the grant back at once; the owner holds CREATE on each schema for that moment only.
OWNERS = (
    f"GRANT {LINK_AUDIT} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA}, oaf TO {LINK_AUDIT}",
    f"ALTER FUNCTION {RECORD_SIG} OWNER TO {LINK_AUDIT}",
    f"ALTER FUNCTION {ENTRY_SIG} OWNER TO {LINK_AUDIT}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA}, oaf FROM {LINK_AUDIT}",
    f"REVOKE {LINK_AUDIT} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (RECORD, ENTRY, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
