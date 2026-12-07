# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What ``oaf_reset_link`` needs of the authority schema (oaf-api#232).

``oaf_reset_link`` owns ``issue_member_reset_token`` in M1's schema, the one definer behind
``createPasswordResetLink`` (M01 section 2, coordinator design ruling 2026-11-04). Its body asks
the credential in scope three questions before it decides anything -- which kind it is, which
tenant it derives and which user it belongs to -- and then reads ``oaf.memberships`` three times,
each with its own bound: the caller's own role in that tenant, the target's membership **in that
same tenant**, and whether the target user holds a membership in any **other** tenant. The third is
the one no other read can answer and the reason the function exists. A definer runs its body as its
owner, so the owner is what needs all four grants.

**Why the membership read is here and not in M1's chain.** ``oaf.memberships`` is this chain's
table, and a module migration may not grant on a schema it does not own. The read that matters is
the cross-tenant one: ``m.tenant_id <> caller_tenant``. The table carries no row-level security --
no application role holds any privilege on it, which is why ``oaf_app`` cannot answer the question
at all and why this definer exists -- so a plain ``SELECT`` is enough and the owner stays
``NOBYPASSRLS``.

**Each ``EXECUTE`` is granted in the chain that creates its function**, for the reason
``oaf/0009_egress_writer_grants`` gives: a pin's ``executable_by`` is compared exactly at every
module's pass of the guard, and all three context functions are pinned to this chain's baseline, so
a grant made from M1's chain would fail this chain's own pass on the way. The schema's ``USAGE``
goes with them, because ``EXECUTE`` in a schema a role cannot enter is dead letter (oaf-api#186).

None of this widens a role's reach. ``oaf_reset_link`` is ``NOLOGIN``, so nothing can connect as
it; the three context functions answer only about the caller's own credential; and its ``SELECT`` on
``oaf.memberships`` reads the role column of a table that holds no secret and is readable through
``oaf.member_profiles()`` for the caller's own tenant already.
"""

from alembic import op

from oaf_api.db.guard.manifest import RESET_LINK

revision = "0014_reset_link_grants"
down_revision = "0013_key_revoker_grants"
branch_labels = None
depends_on = None

# At module level, as every migration here keeps its statements: the guard's attribution test reads
# the SQL constants of the module, and a statement built inside ``upgrade`` is one it cannot see.
GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {RESET_LINK}",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_kind(), oaf.current_tenant(), "
    f"oaf.current_subject() TO {RESET_LINK}",
    f"GRANT SELECT ON oaf.memberships TO {RESET_LINK}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
