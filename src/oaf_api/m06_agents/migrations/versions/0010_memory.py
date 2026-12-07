# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Memory: threads per agent and caller, conversation with tool work, notes (oaf-api#50, phase 3
Task 4a; contract M06 sections 1 to 3, *Memory (6.6)*).

Slices 3 and 4 shipped ``threads`` and ``thread_messages`` text-only and user-owned
(``0002_threads``); the phase 3 tables, ``notes`` among them, came with ``0006_agents_phase3``. This
revision widens what is stored and who owns it, and grants the application login what memory
writes.

* **API threads belong to the key that created them** (6.6; plan Gaps 16). ``creator_user_id``
  keeps its name and now holds the thread's owner in boundary form: ``usr_…`` for a person's
  thread, ``key_…`` for a thread an API key's run opened. Existing rows are all ``usr_…`` and read
  as user-owned, which the slice ruling S30-1 already allowed. So each wall's person clause admits
  an API key to the rows its **own key id** owns, beside the rows its minting user owns that the
  slice already admitted. A second key of the same user owns nothing the first key made.
* **Messages in ADR 0001's neutral format.** ``parts`` holds a message's parts as the kernel
  serialises them -- text, tool calls, tool results and opaque provider parts with their
  ``{provider, model}`` tag -- and ``role`` admits ``tool``. A slice row has ``parts`` NULL and
  reads as one text part. ``text`` stays NOT NULL: it is the message's text parts joined, which is
  what the slice's text readers show.
* **One run appends many messages.** The slice's unique ``(thread_id, run_id, role)`` made a run's
  pair idempotent; it is kept for slice rows only (a partial unique index on ``parts IS NULL``), so
  a run of the full memory may append an assistant turn, its tool results and the next assistant
  turn.
* **A run reaches only its own thread's turns, in SQL.** ``oaf.current_run_thread()``
  (M1's ``0042_current_run_thread``) answers the thread the run credential's recorded
  scope names (``RunScope.thread_id``). The wall binds a run's every write to its own run id **and**
  its own thread; ``tenant_read`` lets it read every turn of that thread, earlier runs' included,
  and no other thread's. The service makes the same check first.
* **Grants.** ``notes``: ``SELECT``, ``INSERT`` and ``DELETE`` (``saveAgentNote``,
  ``listAgentNotes``, ``deleteAgentNote``); no note is ever rewritten.
"""

from alembic import op

revision = "0010_memory"
down_revision = "0009_test_snapshots_and_pins"
branch_labels = None
# m01_identity upgrades before m06_agents (``MIGRATION_PACKAGES`` order), so its
# ``0042_current_run_thread`` is there when these policies are created.
depends_on = None

SCHEMA = "m06_agents"
TENANT = "tenant_id = (SELECT oaf.current_tenant())"
KIND = "(SELECT oaf.current_credential_kind())"
PERSON = f"{KIND} IN ('session', 'api_key')"
ME = "('usr_' || replace((SELECT oaf.current_subject())::text, '-', ''))"
MY_KEY = "('key_' || replace((SELECT oaf.current_credential_id())::text, '-', ''))"
MY_RUN = "('run_' || replace((SELECT oaf.current_subject())::text, '-', ''))"
# The rows a person's credential owns: its user's, and for an API key the ones its own key made.
OWNS = f"(creator_user_id = {ME} OR ({KIND} = 'api_key' AND creator_user_id = {MY_KEY}))"
OWNS_T = f"(t.creator_user_id = {ME} OR ({KIND} = 'api_key' AND t.creator_user_id = {MY_KEY}))"
# The thread a run's recorded scope names (``RunScope.thread_id``, M1's), in boundary form.
MY_THREAD = "(SELECT oaf.current_run_thread())"
OWN_THREAD = f"('thr_' || replace(thread_id::text, '-', '')) = {MY_THREAD}"
WALLS = {
    "threads": f"{TENANT} AND (({PERSON} AND {OWNS}) OR {KIND} = 'run')",
    "thread_messages": (
        f"{TENANT} AND (({PERSON} AND thread_id IN (SELECT t.id FROM {SCHEMA}.threads t "
        f"WHERE {OWNS_T})) OR ({KIND} = 'run' AND run_id = {MY_RUN} AND {OWN_THREAD}))"
    ),
}
ADMIN = (
    f"{KIND} = 'session' AND EXISTS (SELECT 1 FROM oaf.member_profiles() p "
    "WHERE p.user_id = (SELECT oaf.current_subject()) AND p.role IN ('admin', 'owner'))"
)
# Reads alone: an admin session every turn of the tenant (as before), and a run every turn of the
# thread its own scope names -- earlier runs' included, which is its history.
MESSAGES_READ = f"{TENANT} AND (({ADMIN}) OR ({KIND} = 'run' AND {OWN_THREAD}))"
ROLES = ("user", "assistant", "tool")

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.thread_messages ADD COLUMN parts jsonb "
    "CHECK (parts IS NULL OR jsonb_typeof(parts) = 'array')",
    f"ALTER TABLE {SCHEMA}.thread_messages DROP CONSTRAINT thread_messages_role_check",
    f"ALTER TABLE {SCHEMA}.thread_messages ADD CONSTRAINT thread_messages_role_check "
    f"CHECK (role IN ({', '.join(f"'{r}'" for r in ROLES)}))",
    # A slice row is text only and has no tool role.
    f"ALTER TABLE {SCHEMA}.thread_messages ADD CONSTRAINT thread_messages_slice_role_check "
    "CHECK (parts IS NOT NULL OR role IN ('user', 'assistant'))",
    f"ALTER TABLE {SCHEMA}.thread_messages "
    "DROP CONSTRAINT thread_messages_thread_id_run_id_role_key",
    f"CREATE UNIQUE INDEX thread_messages_slice_turn ON {SCHEMA}.thread_messages "
    "(thread_id, run_id, role) WHERE parts IS NULL",
    f"ALTER POLICY tenant_wall ON {SCHEMA}.threads "
    f"USING ({WALLS['threads']}) WITH CHECK ({WALLS['threads']})",
    f"ALTER POLICY tenant_wall ON {SCHEMA}.thread_messages "
    f"USING ({WALLS['thread_messages']}) WITH CHECK ({WALLS['thread_messages']})",
    f"ALTER POLICY tenant_read ON {SCHEMA}.thread_messages USING ({MESSAGES_READ})",
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.notes TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
