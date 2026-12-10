# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.operator_user_directory(uuid, integer, text, uuid[])``: every user of the installation,
for the operator's ``listUserDirectory`` (M01 section 3).

**Who may read it.** The installation operator's own session and nothing else: the body asks
``oaf.current_credential_is_operator()`` (A46), which is true only for a live, non-restore session
whose subject is in ``operators``, and refuses everyone else with 42501. The route asks
``require_operator`` first, which is what also demands a recent second factor; this check is the
second fence, so a caller that skips the route still reads nothing.

**What a row says.** The user's id, name, email, created time, a state (``disabled`` when
``disabled_at`` is set, ``unverified`` while the email is not verified, otherwise ``active``),
whether two-factor is enrolled, the newest sign-in time any refresh token still records (NULL when
none does), and the user's memberships as ``[{workspace_id, role}]``. Never a password hash, a
sealed seed, a token or a credential. The workspace names are M02's to answer, from its own
operator directory definer; the route joins the two.

**Paging and search.** Ordered by user id, after ``p_after``. ``p_limit`` is clamped to 1..201 (the
route asks for one row more than a page of at most 200). ``p_search`` matches a substring of the
name or the email, case-insensitive; ``p_ids`` narrows to those users, which is how the workspace
list reads its owners' names.

**The owner, ``oaf_operator_check``** (``NOLOGIN``, not ``BYPASSRLS``), the owner of A46 already.
Every table read here is global or in the authority schema and carries no row-level security, so
nothing needs a wall crossed. It gains column grants only: ``users`` (id, name, email,
email_verified_at, created_at, disabled_at), ``two_factor`` (user_id, enrolled_at),
``refresh_tokens`` (user_id, auth_time) and ``oaf.memberships`` (user_id, tenant_id, role).

The definer is one plain string literal, not an f-string, because the guard reads its expected body
out of this file's text.
"""

from alembic import op

from oaf_api.db.guard.manifest import OPERATOR_CHECK

SCHEMA = "m01_identity"
SIGNATURE = "oaf.operator_user_directory(uuid, integer, text, uuid[])"

revision = "0051_operator_user_directory"
down_revision = "0050_workspace_creation"
branch_labels = None
depends_on = None

DEFINER = """CREATE FUNCTION oaf.operator_user_directory(p_after uuid, p_limit integer,
                                                p_search text, p_ids uuid[])
RETURNS TABLE (user_id uuid, name text, email text, state text, created_at timestamptz,
               two_factor_enrolled boolean, last_sign_in_at timestamptz, memberships jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  needle text := lower(NULLIF(btrim(p_search), ''));
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'operator_user_directory: an operator session is required'
      USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT u.id, u.name, u.email,
           CASE
             WHEN u.disabled_at IS NOT NULL THEN 'disabled'
             WHEN u.email_verified_at IS NULL THEN 'unverified'
             ELSE 'active'
           END,
           u.created_at,
           EXISTS (SELECT 1 FROM m01_identity.two_factor f
                    WHERE f.user_id = u.id AND f.enrolled_at IS NOT NULL),
           (SELECT max(r.auth_time) FROM m01_identity.refresh_tokens r WHERE r.user_id = u.id),
           COALESCE((SELECT jsonb_agg(jsonb_build_object('workspace_id', m.tenant_id,
                                                         'role', m.role)
                                      ORDER BY m.tenant_id)
                       FROM oaf.memberships m WHERE m.user_id = u.id), '[]'::jsonb)
      FROM m01_identity.users u
     WHERE (p_after IS NULL OR u.id > p_after)
       AND (p_ids IS NULL OR u.id = ANY (p_ids))
       AND (needle IS NULL
            OR strpos(lower(u.name), needle) > 0
            OR strpos(lower(u.email), needle) > 0)
     ORDER BY u.id
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 201);
END
$$"""

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    "GRANT SELECT (id, name, email, email_verified_at, created_at, disabled_at) "
    f"ON {SCHEMA}.users TO {OPERATOR_CHECK}",
    f"GRANT SELECT (user_id, enrolled_at) ON {SCHEMA}.two_factor TO {OPERATOR_CHECK}",
    f"GRANT SELECT (user_id, auth_time) ON {SCHEMA}.refresh_tokens TO {OPERATOR_CHECK}",
    f"GRANT SELECT (user_id, tenant_id, role) ON oaf.memberships TO {OPERATOR_CHECK}",
)

# Hand the definer to its owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {OPERATOR_CHECK} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {OPERATOR_CHECK}",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO {OPERATOR_CHECK}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {OPERATOR_CHECK}",
    f"REVOKE {OPERATOR_CHECK} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (DEFINER, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
