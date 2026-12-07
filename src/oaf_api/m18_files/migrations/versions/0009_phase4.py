# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18 at phase 4: the email-intake job stores attachments for its own trigger (oaf-api#65).

Contract M18 section 2 admits ``job`` on ``store_file`` for M11's email-intake job (ruling R6),
and section 1 lists ``files`` among the tables whose wall admits a job (C5). Until this revision
that wall admitted **every** ``job`` of the tenant on every row, which was right while the only
job that reached it was M18's own sweep. A firing's job is different: it is bound to one trigger
(``oaf.dequeue_firing_job`` mints it with ``bound_scope`` ``{trigger_id, firing_key}``), and a
credential bound to one trigger has no business reading or writing the files of any other owner.

**The wall now admits a job in exactly two shapes:**

* the **sweep** job on every row of its tenant: a plain job (no bound source) whose credential
  ``oaf.dequeue_job()`` minted for a ``file_sweep`` row (``bound_scope`` ``job_kind``, written by
  that definer from the job row since ``oaf/0030_job_kind_marker``). ``sweep_tenant`` needs the
  whole tenant. No other plain job -- an event job, a sign-up key job -- passes;
* an **``email_firing``** job on the rows whose owner is ``trigger`` **and** whose owner id is
  the trigger its binding names (``trg_`` and the binding's uuid without dashes, the boundary form
  ``store_file`` writes).

Every other job -- bound (webhook, schedule, watcher and test firings, the OAuth flow and
refresh) or plain (event jobs and the rest) -- no longer passes the wall at all: no M18 operation
admits one, so nothing loses a path it used.
The full-scope kinds and the ``PUT`` link's one row are unchanged, and so is the ``FOR SELECT``
policy (a ``GET`` link's one row).

The binding is read through ``oaf.current_job_binding()`` (M1's self-scoped definer: the job
credential the scope names, its source kind, its scope and whether it is live). Each arm reads it
in an uncorrelated sub-select, so it is evaluated once per statement, not once per row, and only
when the arm is reached. Postgres checks ``EXECUTE`` on every function in a policy when the
statement starts, whichever arm decides, so every login that reads ``files`` behind this wall
needs it: the API (``oaf_app``, granted by M1's ``0026``), the worker (the sweep reads ``files``)
and M18's table owner (A102 runs behind the wall as a ``file_link``). The last two are granted by
M1's ``0044_m18_job_binding``, which runs before this chain. The function answers only the
credential in scope, so under any other kind it returns no row and the job arms are false.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0009_phase4"
down_revision = "0008_operator_install_objects"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"

FILES_WALL_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND ("
    "(SELECT oaf.current_credential_kind()) IN ('session','api_key','run','delegation') "
    "OR ((SELECT oaf.current_credential_kind()) = 'job' "
    "AND (SELECT b.source_kind IS NULL AND b.scope ->> 'job_kind' = 'file_sweep' "
    "FROM oaf.current_job_binding() b WHERE b.live)) "
    "OR (owner_kind = 'trigger' AND owner_id = ("
    "SELECT 'trg_' || replace(b.scope ->> 'trigger_id', '-', '') "
    "FROM oaf.current_job_binding() b WHERE b.live AND b.source_kind = 'email_firing')) "
    "OR id = (SELECT l.file_id FROM oaf.current_file_link() l WHERE l.method = 'PUT'))"
)

WALLS: tuple[str, ...] = (
    f"ALTER POLICY tenant_wall ON {SCHEMA}.files "
    f"USING ({FILES_WALL_CLAUSE}) WITH CHECK ({FILES_WALL_CLAUSE})",
)


def upgrade() -> None:
    for statement in WALLS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
