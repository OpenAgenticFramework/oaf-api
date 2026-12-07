# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's section 1 tables (oaf-api#52, phase 3 Task 8).

Contract M15 section 1, every table behind the tenant wall:

* ``onboarding_profiles`` -- per (tenant, user): the answers, ``completed``/``skipped`` and the
  number of questions asked, never more than five (rule 3, Gaps 7). The check constraint is the
  database's half of ``assistant.onboarding_question_limit``.
* ``conversations`` -- per user: the mode, its target, the conversation's long-lived assistant run
  and its state. ``last_turn_seq`` is the counter ``appendAssistantTurns`` takes the next turn
  number from under the row's lock.
* ``turns`` -- the conversation memory in ADR 0001's neutral format, tool calls and their results
  included, numbered by ``seq`` inside the conversation.
* ``changes`` -- the undo log: the forward call's reference and the reversing call **derived
  server-side** from its audit entry (ruling R19), null when not undoable. One row per
  (conversation, request): recording the same forward call twice answers the first row.
* ``outbox`` -- this module's events (section 4), commit-safe as M5's and M6's are: ``xact`` is
  stamped by a trigger, and A76 (``0002_assistant_definers``) returns whole finished transactions.

**The job credential** (section 1, the ruling of 2026-10-29; C5) is admitted on ``conversations``
(the ``run.run.*`` event job closes a conversation whose run ended) and ``outbox``, and on no other
M15 table. No section 3 operation admits a delegation, and no table admits a ``file_link``.

**Who owns a row is the service's rule, over ``user_id``**: the wall is the tenant's, as M6's
drafts are, and ``PostgresAssistant`` admits a conversation's owner (or an admin, for reading) and
that conversation's own run.

**No foreign key leaves this schema** (rules 4): a user of M1, a run of M9 and an agent of M6 are
plain columns in their boundary form. Inside the schema every key names the tenant as well as the
id, so a child row never points at another tenant's parent.

**Grants.** The application login reads and writes what the service does; the outbox is insert
only, and only the columns an event is written with (R38: no application role reads an outbox).
The event worker's login, under the job's credential, reads a conversation's run and state and
moves its state, and writes the event that records it.
"""

from alembic import op

revision = "0001_assistant"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_JOB = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job'"
TENANT = "tenant_id = (SELECT oaf.current_tenant())"
NO_DELEGATION_NO_LINK = (
    f"{TENANT} AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_FILE_LINK}"
)
NO_DELEGATION_NO_JOB_NO_LINK = (
    f"{TENANT} AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_JOB} AND {NO_FILE_LINK}"
)

# Section 1: the tables whose wall admits the job credential, and those that refuse it.
JOB_TABLES = ("conversations", "outbox")
NO_JOB_TABLES = ("onboarding_profiles", "turns", "changes")
TENANT_TABLES = (*NO_JOB_TABLES, *JOB_TABLES)

MODES = (
    "onboarding",
    "build_agent",
    "change_agent",
    "explain",
    "build_workflow",
    "change_workflow",
)
CONVERSATION_STATES = ("open", "closed")
CLOSED_REASONS = ("run_ended", "start_failed")
CHANGE_STATES = ("applied", "undone", "superseded")
# Section 4's event types, exactly.
EVENT_TYPES = (
    "assistant.conversation.started",
    "assistant.change.recorded",
    "assistant.change.undone",
    "assistant.onboarding.completed",
)


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3).
    f"""
    CREATE TABLE {SCHEMA}.onboarding_profiles (
        tenant_id uuid NOT NULL,
        user_id text NOT NULL CHECK (user_id ~ '^usr_[0-9a-f]{{32}}$'),
        user_type text CHECK (char_length(user_type) <= 200),
        technical_level text CHECK (char_length(technical_level) <= 200),
        goals text CHECK (char_length(goals) <= 2000),
        completed boolean NOT NULL DEFAULT false,
        skipped boolean NOT NULL DEFAULT false,
        -- Rule 3: the wizard never asks more than five questions.
        questions_asked integer NOT NULL DEFAULT 0
            CHECK (questions_asked BETWEEN 0 AND 5),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, user_id)
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.conversations (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        user_id text NOT NULL CHECK (user_id ~ '^usr_[0-9a-f]{{32}}$'),
        mode text NOT NULL CHECK (mode IN ({_in(MODES)})),
        target_id text,
        -- Null while the run is being started: the row is committed first, so the run never finds
        -- no conversation, and a start M9 refused leaves it closed with ``start_failed``.
        run_id text CHECK (run_id ~ '^run_[0-9a-f]{{32}}$'),
        state text NOT NULL DEFAULT 'open' CHECK (state IN ({_in(CONVERSATION_STATES)})),
        closed_reason text CHECK (closed_reason IN ({_in(CLOSED_REASONS)})),
        last_turn_seq bigint NOT NULL DEFAULT 0 CHECK (last_turn_seq >= 0),
        created_at timestamptz NOT NULL DEFAULT now(),
        closed_at timestamptz,
        CHECK ((state = 'closed') = (closed_at IS NOT NULL)),
        CHECK ((state = 'closed') = (closed_reason IS NOT NULL)),
        -- A run id is never taken away, and only a failed start closes a row that has none.
        CHECK (run_id IS NOT NULL OR state = 'open' OR closed_reason = 'start_failed'),
        UNIQUE (tenant_id, id),
        -- One conversation per assistant run: a run credential names exactly one conversation.
        UNIQUE (tenant_id, run_id)
    )
    """,
    f"CREATE INDEX conversations_user_idx ON {SCHEMA}.conversations "
    "(tenant_id, user_id, created_at DESC, id DESC)",
    f"""
    CREATE TABLE {SCHEMA}.turns (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        conversation_id uuid NOT NULL,
        seq bigint NOT NULL CHECK (seq >= 1),
        run_id text NOT NULL CHECK (run_id ~ '^run_[0-9a-f]{{32}}$'),
        message jsonb NOT NULL CHECK (jsonb_typeof(message) = 'object'),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, conversation_id, seq),
        FOREIGN KEY (tenant_id, conversation_id)
            REFERENCES {SCHEMA}.conversations (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.changes (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        conversation_id uuid NOT NULL,
        request_id text NOT NULL CHECK (char_length(request_id) BETWEEN 1 AND 200),
        operation_id text NOT NULL CHECK (char_length(operation_id) BETWEEN 1 AND 200),
        target_kind text NOT NULL CHECK (char_length(target_kind) BETWEEN 1 AND 100),
        target_id text NOT NULL CHECK (char_length(target_id) BETWEEN 1 AND 200),
        revision_after bigint NOT NULL CHECK (revision_after >= 1),
        -- Derived server-side from the audited forward call (R19); null when not undoable.
        reversing_call jsonb CHECK (
            reversing_call IS NULL OR jsonb_typeof(reversing_call) = 'object'
        ),
        state text NOT NULL DEFAULT 'applied' CHECK (state IN ({_in(CHANGE_STATES)})),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        UNIQUE (tenant_id, conversation_id, request_id),
        FOREIGN KEY (tenant_id, conversation_id)
            REFERENCES {SCHEMA}.conversations (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX changes_target_idx ON {SCHEMA}.changes (tenant_id, target_id)",
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type IN ({_in(EVENT_TYPES)})),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
        created_at timestamptz NOT NULL DEFAULT now(),
        xact xid8 NOT NULL DEFAULT pg_current_xact_id()
    )
    """,
    f"CREATE INDEX outbox_xact_seq_idx ON {SCHEMA}.outbox (xact, seq)",
)

# A trigger function, not a definer: it runs as whoever writes the row and is owned by the
# migration owner. As M5's and M6's: the inserting transaction's id whatever the writer supplied,
# never changed.
TRIGGERS: tuple[str, ...] = (
    """CREATE FUNCTION m15_assistant.outbox_stamp_xact() RETURNS trigger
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
    "FOR EACH ROW EXECUTE FUNCTION m15_assistant.outbox_stamp_xact()",
)


def _walls() -> list[str]:
    statements: list[str] = []
    for table in TENANT_TABLES:
        wall = NO_DELEGATION_NO_LINK if table in JOB_TABLES else NO_DELEGATION_NO_JOB_NO_LINK
        statements += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} USING ({wall}) WITH CHECK ({wall})",
        ]
    return statements


# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app, oaf_worker",
    f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.onboarding_profiles TO oaf_app",
    # A conversation's user, mode and target never change after its insert: the API login may move
    # only the turn counter, and the start's own two outcomes -- the run id M9 gave, or the failed
    # start's close.
    f"GRANT SELECT, INSERT ON {SCHEMA}.conversations TO oaf_app",
    f"GRANT UPDATE (last_turn_seq, run_id, state, closed_at, closed_reason) "
    f"ON {SCHEMA}.conversations TO oaf_app",
    f"GRANT SELECT, INSERT ON {SCHEMA}.turns TO oaf_app",
    # A change record is written once; its state moves with undo (oaf-api#53), which grants it.
    f"GRANT SELECT, INSERT ON {SCHEMA}.changes TO oaf_app",
    f"GRANT INSERT (tenant_id, type, actor_kind, actor_id, payload) ON {SCHEMA}.outbox TO oaf_app",
    # The ``run.run.*`` job (the worker's login, under the job's credential): find the
    # conversation of the run that ended and close it. Nothing else of M15.
    f"GRANT SELECT (tenant_id, id, run_id, state), UPDATE (state, closed_at, closed_reason) "
    f"ON {SCHEMA}.conversations TO oaf_worker",
)


def upgrade() -> None:
    for statement in (*TABLES, *TRIGGERS, *_walls(), *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
