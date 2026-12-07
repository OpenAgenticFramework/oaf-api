# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``USAGE`` on the authority schema for the event-job owners that hold ``EXECUTE`` without it
(oaf-api#186).

Each emitting module's ``enqueue_event_job(uuid, text)`` is a definer owned by that module's
event-job role, and its body's last line calls ``oaf.enqueue_event_job_row`` (A92). Those owners
were granted ``EXECUTE`` on A92; three of the five were never granted ``USAGE`` on the schema it
lives in, and **EXECUTE on a function in a schema a role cannot enter is dead letter.** Both of
the three whose module is built raised ``permission denied for schema oaf`` on every call they had
ever received. Nothing calls them yet — the event worker is oaf-api#14 — which is why it was
latent. Which three, and the measurement, are in the issue and in
``EVENT_JOB_ROLES_NEEDING_OAF_USAGE``; naming another module's roles in prose here is what
``oaf-lint`` rule 4 refuses, and the set is imported below so the grant and the guard's pin cannot
drift apart.

**This is not a loosening.** Schema ``USAGE`` only permits looking objects up inside the schema;
every actual capability still needs its own privilege. ``USAGE`` plus the ``EXECUTE`` these roles
already hold is exactly the intended capability and nothing more, and without it that ``EXECUTE``
is dead letter. None of them can log in.

As with ``0002_vault_lifecycle_grant``, ``0005_purge_current_tenant_grant`` and
``0006_tenancy_current_grants``, a grant on an ``oaf`` object is made here, in the ``oaf`` chain,
so the guard that runs after this chain's upgrade already sees what its pin lists. One module
fixed this fault for itself from its own definer migration, which works only because nothing
pinned it; the pin added with this revision expects the grant where this revision makes it.

**The role of a module that is not built is granted here too.** The phase 1 roster creates every
emitting module's event-job role at bootstrap, so the grant can be made now, and that module's
task then inherits a schema it can already enter rather than the fault.
"""

from alembic import op

from oaf_api.db.guard.manifest import EVENT_JOB_ROLES_NEEDING_OAF_USAGE, IDEMPOTENCY_SCHEMA

revision = "0008_event_job_schema_usage"
down_revision = "0007_register_service_identity"
branch_labels = None
depends_on = None

# At module level, as every other migration here keeps its statements: the guard's attribution
# test imports this module and reads its SQL constants, so a statement built inside ``upgrade``
# is one the test cannot see and therefore cannot check the pin against.
GRANTS = (
    f"GRANT USAGE ON SCHEMA {IDEMPOTENCY_SCHEMA} TO "
    + ", ".join(sorted(EVENT_JOB_ROLES_NEEDING_OAF_USAGE)),
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
