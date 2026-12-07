# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_subject()`` and ``oaf.current_credential_id()`` for the worker
login (oaf-api#275, for oaf-runner#18).

``oaf-runner`` logs in as ``oaf_worker`` (oaf-runner#18, its PR #25), and every one of its
requests asks the authority schema who is calling: ``proxy_fetch`` and ``updateEgressAllowlist``
both read the subject and the credential of the credential in scope. ``oaf/0001`` granted both
readers to ``oaf_app`` alone, so as that login the two calls are ``permission denied`` and the
route answers 500 -- measured on oaf-runner's PR #25 against the ``v0.2.0`` image as 9 failed /
87 passed of 96, and 96 passed with these two grants made by hand. Setup step 4's provider key
test goes through ``proxy_fetch``, so the first full end-to-end run cannot pass that step until
these ship.

**Both grants are this chain's to make.** Each ``EXECUTE`` goes in the chain that creates its
function, because a pin's ``executable_by`` is compared **exactly** at every module's pass of the
guard: a grantee added to a function pinned to ``oaf/0001`` and granted in a later chain makes the
``oaf`` pass fail before that chain has run. ``oaf/0009`` sets that out, and the conditional branch
it carries is what getting the split wrong costs. Both functions are ``oaf/0001``'s, so both
grants are here, and no ``granted_later`` is needed on either pin: the grant is inside the ``oaf``
chain itself, so the pass that guards those pins has already run it -- the same reason
``oaf/0013``'s key-revoker grants need none.

**No ``USAGE`` is granted here.** ``oaf_worker`` has held ``USAGE`` on ``oaf`` since ``0001``, so
the derived EXECUTE-implies-USAGE check oaf-api#186 added is satisfied without it, and granting it
again would be a second claim on the same privilege for a later revision to have to reason about.

**The egress writer needs nothing here.** ``oaf_egress_writer`` owns A143 and A144, whose bodies
call ``oaf.current_subject()`` and ``oaf.current_credential_is_operator()`` -- and it already holds
``EXECUTE`` on both: ``oaf.current_subject()`` from ``oaf/0009`` and A46 from
M1's ``0008_egress_writer_grants``, each pinned, with the schema's ``USAGE`` beside them. So this
revision adds nothing for that role; read the two pins rather than taking that from here.

That revision is named as M1's rather than by its module schema because no file in this chain may
name a module schema at all, prose included: ``test_migration_text_never_names_a_module_schema``
reads every file here and matches on the name, not on the SQL.

It widens nothing else. Both functions answer only about the credential in the caller's own scope
and read no row that credential may not already reach, and ``oaf_worker`` is ``NOBYPASSRLS``.
"""

from alembic import op

from oaf_api.db.guard.manifest import WORKER

revision = "0016_worker_subject_grants"
down_revision = "0015_sign_in_check_usage"
branch_labels = None
depends_on = None

# At module level, as every migration in this chain keeps its statements: the guard's attribution
# test imports this module and reads its SQL constants, so a statement built inside ``upgrade`` is
# one that test cannot see.
GRANTS = (
    f"GRANT EXECUTE ON FUNCTION oaf.current_subject() TO {WORKER}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_credential_id() TO {WORKER}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
