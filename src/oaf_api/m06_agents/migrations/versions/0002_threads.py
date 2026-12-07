# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's threads, as slices 3 and 4 need them (contract M06 *Threads in slices 3 and 4*, S30-1).

Two tables, both behind the tenant wall:

* ``threads`` — one conversation of one agent with one user under one client key. Unique on
  ``(tenant_id, agent_id, creator_user_id, thread_key)``: **a thread belongs to its creator**, so
  two users who send the same key get two threads, and so does one user on two agents.
  ``last_seq`` is the last ``seq`` handed out in the thread; ``append_turns`` takes this row's lock
  to read and raise it, which is what keeps one run's user and assistant turns contiguous while
  another run's append races it.
* ``thread_messages`` — the stored turns, text only. Unique on ``(thread_id, run_id, role)``, which
  is what makes ``append_turns`` idempotent per run, and on ``(thread_id, seq)``. History is read by
  ``seq``, never by ``created_at``.

**Append-only for the application login.** ``oaf_app`` holds ``SELECT`` and ``INSERT`` on both and
``UPDATE`` on ``threads.last_seq`` alone: no stored turn is ever rewritten or deleted by a route,
and no thread changes its owner, agent or key. That is a statement about the database and not only
about the service. A thread goes with its agent (``ON DELETE CASCADE``), which the referential
action does as the table owner.

**Ownership holds in the database, not only in the service.** The credential in scope is the
database's own fact (``oaf.current_subject()``: a session's user, an API key's minting user, a
run's run), so each table's ``tenant_wall`` admits a person's credential to **its own rows only**,
in both directions:

* ``threads`` — ``creator_user_id`` is the caller's user;
* ``thread_messages`` — the turn's thread is one whose ``creator_user_id`` is the caller's user.

A ``run`` credential (``append_turns`` by the worker) passes the ``threads`` wall, since the row a
run's append locks is named by its scope (``RunScope.thread_id``), which M1 holds and this schema
cannot read: that binding is the service's check. Its turns are bound in SQL to **its own run id**,
and it reads no other run's turns. A delegation, a job and any other kind reach nothing.

``tenant_read`` (``FOR SELECT``) widens **reads alone** to every thread of the tenant for a
**session** whose user is a workspace admin or owner (``oaf.member_profiles()``); a ``FOR SELECT``
policy has no ``WITH CHECK``, so an admin still writes nothing into a thread that is not its own.
An API key never widens: its own role is M1's row, which this schema cannot read, and the user who
minted it may hold more authority than the key was given.

**No foreign key leaves this schema** (rules 4). ``creator_user_id`` names a user of M1 and
``run_id`` a run of M9, each as plain text in its boundary form; both foreign keys here are to this
module's own tables and name the tenant as well as the id.
"""

from alembic import op

revision = "0002_threads"
down_revision = "0001_agents"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
TENANT = "tenant_id = (SELECT oaf.current_tenant())"
KIND = "(SELECT oaf.current_credential_kind())"
PERSON = f"{KIND} IN ('session', 'api_key')"
# The caller's user and run in their boundary forms, ``usr_`` / ``run_`` and 32 hex.
ME = "('usr_' || replace((SELECT oaf.current_subject())::text, '-', ''))"
MY_RUN = "('run_' || replace((SELECT oaf.current_subject())::text, '-', ''))"
WALLS = {
    "threads": f"{TENANT} AND (({PERSON} AND creator_user_id = {ME}) OR {KIND} = 'run')",
    "thread_messages": (
        f"{TENANT} AND (({PERSON} AND thread_id IN (SELECT t.id FROM {SCHEMA}.threads t "
        f"WHERE t.creator_user_id = {ME})) OR ({KIND} = 'run' AND run_id = {MY_RUN}))"
    ),
}
# Sessions only: an API key's own role lives in M1's schema, which a policy here may not read,
# so a key never widens to another user's threads, whatever its minting user's role.
ADMIN_READ = (
    f"{TENANT} AND {KIND} = 'session' AND EXISTS (SELECT 1 FROM oaf.member_profiles() p "
    "WHERE p.user_id = (SELECT oaf.current_subject()) AND p.role IN ('admin', 'owner'))"
)

# S30-1: a client's thread key is 1 to 120 characters of [A-Za-z0-9._:-]. Postgres' ``$`` in an
# advanced regular expression is the end of the string, so a trailing newline is refused as the
# kernel's ``fullmatch`` refuses it.
THREAD_KEY = "^[A-Za-z0-9._:-]{1,120}$"
ROLES = ("user", "assistant")

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.threads (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        -- The user the thread belongs to (a user of M1): the session's user, or the user who
        -- minted the API key that opened it. The wall compares it with the credential's.
        creator_user_id text NOT NULL CHECK (length(creator_user_id) BETWEEN 1 AND 80),
        thread_key text NOT NULL CHECK (thread_key ~ '{THREAD_KEY}'),
        -- The last seq handed out; the next append takes the two after it.
        last_seq integer NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, agent_id, creator_user_id, thread_key),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE
    )
    """,
    # listThreads: one agent's threads, newest first.
    f"CREATE INDEX threads_by_agent ON {SCHEMA}.threads (tenant_id, agent_id, created_at, id)",
    f"""
    CREATE TABLE {SCHEMA}.thread_messages (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        thread_id uuid NOT NULL,
        seq integer NOT NULL CHECK (seq >= 1),
        -- The run whose turns these are (a run of M9, ``run_`` and 32 hex at the boundary).
        run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 80),
        role text NOT NULL CHECK (role IN ({", ".join(f"'{r}'" for r in ROLES)})),
        text text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (thread_id, run_id, role),
        UNIQUE (thread_id, seq),
        FOREIGN KEY (tenant_id, thread_id)
            REFERENCES {SCHEMA}.threads (tenant_id, id) ON DELETE CASCADE
    )
    """,
)

GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT ON {SCHEMA}.threads, {SCHEMA}.thread_messages TO oaf_app",
    # The seq counter, and the row lock an append takes to move it (``FOR UPDATE`` needs an
    # UPDATE privilege on some column of the row).
    f"GRANT UPDATE (last_seq) ON {SCHEMA}.threads TO oaf_app",
)


def _walls() -> list[str]:
    out: list[str] = []
    for table in ("threads", "thread_messages"):
        out += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({WALLS[table]}) WITH CHECK ({WALLS[table]})",
            f"CREATE POLICY tenant_read ON {SCHEMA}.{table} FOR SELECT USING ({ADMIN_READ})",
        ]
    return out


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
