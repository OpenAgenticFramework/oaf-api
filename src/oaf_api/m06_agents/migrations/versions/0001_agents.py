# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's agents, their frozen versions and the draft edit lock.

Contract M06 section 1. Three tables, every one behind the tenant wall:

* ``agents`` — the draft. **Every column of the full section 1 table from the start**, nullable
  where the thin slice does not write it yet (2026-11-08 slice plan, S3): a later task fills a
  column in, and never has to widen a row the slice shipped narrow. What the slice writes is the
  configuration's ``name``, ``prompt`` and ``guidelines``, the model pair, the engine pair and
  ``max_run_time_s``; the rest is here, defaulted empty, waiting for its task.
* ``agent_versions`` — immutable frozen definitions (section 2, ``FrozenAgent``), one row per
  published version under its agent. Never edited: the application login holds ``SELECT`` and
  ``INSERT`` and no ``UPDATE`` or ``DELETE``, so "a published version never changes" is the
  database's rule and not only the service's.
* ``edit_locks`` — one row per locked draft. Until the kernel lock rule exists (slice amendment
  S0-5) the creator holds it with no expiry, so the row carries ``acquired_at`` and
  ``last_renewed_at`` and nothing reads them yet.

**No foreign key leaves this schema** (rules 4, ``test_module_edges``). ``model_provider_id``
names a provider of M4, ``avatar_file_id`` a file of M18 and ``knowledge_set_id`` a set this
module will own: each is a plain ``uuid`` and the lookup is the owning module's contract call, not
a constraint here. The prose names other modules by number for the same reason M4's migration
does: the database-access lint reads every name in the file and would take another module's
schema name for a reference to it.

**Why ``agents``, ``agent_versions`` and ``edit_locks`` each carry two policies.** Section 3 admits
a ``delegation`` to ``listAgents``, ``getAgent``, ``listAgentVersions`` and ``getAgentVersion`` and
to **no write at all**. One policy is one expression for reads and writes, so the wall refuses a
delegation in both directions and a ``FOR SELECT`` policy gives back exactly the reads the
contract names (the shape oaf-api#235 built for M4's ``providers``). Without the split, a
publisher's delegation in a buyer workspace could rewrite the buyer's draft or insert a version of
its own — and ``agent_versions`` is the sharper half, because a row inserted there is what a run
executes.

**No definer, and that is not an omission.** A definer exists to cross the wall for a credential
or a job (rules 3, 9); every read and write here happens in the caller's own tenant scope through
the kernel's ``scoped_transaction``. This module's outbox, its event plumbing and its
``purge_tenant_rows`` arrive with its own phase-3 task, which is where the manifest pins them.
"""

from alembic import op

revision = "0001_agents"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
# The wall, and the two halves of it this module's tables carry. Written as the manifest's
# ``NO_DELEGATION_CLAUSE`` and ``TENANT_WALL_CLAUSE`` write them; the guard pins the Postgres 16
# deparse of each.
TENANT_WALL = "tenant_id = (SELECT oaf.current_tenant())"
NO_DELEGATION = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
)

NOTES_SCOPES = ("agent", "thread")
KNOWLEDGE_MODES = ("prompt", "indexed")
STATES = ("draft", "published")


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


# Every walled table of this module.
TENANT_TABLES = ("agents", "agent_versions", "edit_locks")
# What the application login may read and write. ``agent_versions`` is append-only on purpose:
# see the module docstring.
APP_FULL = ("agents", "edit_locks")

TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3), so the first
    # statement here is a table and never a CREATE SCHEMA.
    f"""
    CREATE TABLE {SCHEMA}.agents (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        -- Set only when the agent is template-owned (ADR 0014, installation-scoped delegation).
        installation_id uuid,

        -- Configuration (section 1, "configuration").
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
        specialisation text CHECK (specialisation IS NULL OR length(specialisation) <= 60),
        role text,
        purpose text,
        -- A file of M18; no foreign key leaves this schema.
        avatar_file_id uuid,
        prompt text NOT NULL DEFAULT '',
        background_knowledge text,
        guidelines text,
        -- The input/output examples: an array of {{input, output}} strings. The shape is the
        -- database's rule rather than the reader's trust, the same way M4's fallback order is:
        -- a row of another shape would reach a published definition and fail at the engine.
        examples jsonb NOT NULL DEFAULT '[]'::jsonb
            CHECK (
                jsonb_typeof(examples) = 'array'
                AND NOT examples @? '$[*] ? (@.type() != "object"
                    || !exists(@.input) || !exists(@.output)
                    || @.input.type() != "string" || @.output.type() != "string")'
            ),

        -- AI & Tools (section 1). The model pair names a provider of M4 and one of its models.
        model_provider_id uuid,
        model_name text CHECK (model_name IS NULL OR length(model_name) BETWEEN 1 AND 200),
        reasoning_strategy text CHECK (reasoning_strategy IS NULL OR length(reasoning_strategy)
            BETWEEN 1 AND 60),
        creativity numeric CHECK (creativity IS NULL OR creativity BETWEEN 0 AND 1),
        max_tokens integer CHECK (max_tokens IS NULL OR max_tokens >= 1),
        -- The resolved fallback list, or the string "use_tenant" meaning "the tenant's order at
        -- publish" (6.4). Two shapes in one column because the contract's field is one field.
        fallback jsonb NOT NULL DEFAULT '"use_tenant"'::jsonb
            CHECK (
                fallback = '"use_tenant"'::jsonb
                OR (
                    jsonb_typeof(fallback) = 'array'
                    AND NOT fallback @? '$[*] ? (@.type() != "object"
                        || !exists(@.provider_id) || !exists(@.model_name)
                        || @.provider_id.type() != "string" || @.model_name.type() != "string")'
                )
            ),
        engine_id text CHECK (engine_id IS NULL OR length(engine_id) BETWEEN 1 AND 60),
        engine_version text CHECK (engine_version IS NULL OR length(engine_version)
            BETWEEN 1 AND 40),
        engine_settings jsonb NOT NULL DEFAULT '{{}}'::jsonb
            CHECK (jsonb_typeof(engine_settings) = 'object'),
        -- The pinned tools, each with its per-tool configuration, approval_off and
        -- safe_after_untrusted; and the agents used as tools. Empty in the slice, which refuses
        -- a publish that names either (agent.setting_unsupported).
        tools jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(tools) = 'array'),
        child_agents jsonb NOT NULL DEFAULT '[]'::jsonb
            CHECK (jsonb_typeof(child_agents) = 'array'),
        bound_connection_ids jsonb NOT NULL DEFAULT '[]'::jsonb
            CHECK (jsonb_typeof(bound_connection_ids) = 'array'),

        -- Limits (section 1, "limits"). NULL is "no limit of the agent's own": the installation's
        -- and the tenant's caps still apply, and M9 owns max_run_time.
        max_steps integer CHECK (max_steps IS NULL OR max_steps >= 1),
        max_run_time_s integer CHECK (max_run_time_s IS NULL OR max_run_time_s >= 1),
        max_spend numeric CHECK (max_spend IS NULL OR max_spend > 0),

        -- Memory settings (6.6).
        memory_conversation boolean NOT NULL DEFAULT false,
        memory_notes boolean NOT NULL DEFAULT false,
        notes_scope text NOT NULL DEFAULT 'agent' CHECK (notes_scope IN ({_in(NOTES_SCOPES)})),

        output_schema jsonb CHECK (output_schema IS NULL OR jsonb_typeof(output_schema)
            = 'object'),
        runner_labels jsonb NOT NULL DEFAULT '[]'::jsonb
            CHECK (jsonb_typeof(runner_labels) = 'array'),
        allowed_hosts jsonb NOT NULL DEFAULT '[]'::jsonb
            CHECK (jsonb_typeof(allowed_hosts) = 'array'),
        -- The pinned knowledge set and the mode it was decided in (ADR 0005 rule 2). A set names
        -- a mode and a mode names a set, which is the same pairing the frozen type validates.
        knowledge_set_id uuid,
        knowledge_mode text CHECK (knowledge_mode IS NULL OR knowledge_mode
            IN ({_in(KNOWLEDGE_MODES)})),
        summary_only boolean NOT NULL DEFAULT false,

        state text NOT NULL DEFAULT 'draft' CHECK (state IN ({_in(STATES)})),
        -- The live version while the agent is published, and NULL while it is a draft. Stop makes
        -- a published agent a draft again (6.6), which is this column going back to NULL; the
        -- versions it published keep working for whatever pins them.
        current_version integer CHECK (current_version IS NULL OR current_version >= 1),
        -- The draft revision: the ETag getAgent returns and updateAgentDraft takes as If-Match.
        -- Every accepted draft write raises it by one, so a write against a stale revision is
        -- refused rather than silently applied over somebody else's (agent.stale_draft).
        draft_revision bigint NOT NULL DEFAULT 1 CHECK (draft_revision >= 1),
        created_by text NOT NULL,
        -- The team the agent is shared with, when it is; a team of M1.
        team_id uuid,
        -- The digest of the template version this agent came from, when it is template-owned.
        template_digest text,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),

        -- A published agent names its live version and a draft names none: the state and the
        -- column cannot disagree about whether there is something to run.
        CHECK ((state = 'published') = (current_version IS NOT NULL)),
        CHECK ((knowledge_set_id IS NULL) = (knowledge_mode IS NULL)),
        -- A model is a provider and a model name together, or neither.
        CHECK ((model_provider_id IS NULL) = (model_name IS NULL)),
        -- An engine is an id and a version together, or neither.
        CHECK ((engine_id IS NULL) = (engine_version IS NULL)),
        -- The target of this module's own foreign keys, which must name the tenant as well as
        -- the id: a child row may never point at another tenant's agent.
        UNIQUE (tenant_id, id)
    )
    """,
    f"CREATE INDEX agents_by_tenant ON {SCHEMA}.agents (tenant_id, created_at, id)",
    f"""
    CREATE TABLE {SCHEMA}.agent_versions (
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        version integer NOT NULL CHECK (version >= 1),
        installation_id uuid,
        -- The whole frozen definition (section 2, ``FrozenAgent``), as one immutable document.
        -- One column rather than a column per field: nothing queries inside a frozen definition,
        -- and a version that is read back field by field is a version that can be read back
        -- differently from how it was written.
        definition jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object'),
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, agent_id, version),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.edit_locks (
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        -- The user holding the lock (a user of M1). Until the kernel lock rule exists this is the
        -- creator and the lock has no expiry (slice amendment S0-5).
        holder_user_id text NOT NULL CHECK (length(holder_user_id) BETWEEN 1 AND 80),
        acquired_at timestamptz NOT NULL DEFAULT now(),
        last_renewed_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, agent_id),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE
    )
    """,
)

GRANTS: tuple[str, ...] = (
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    # The API login serves every public route of this module. No other login enters this schema:
    # M6 has no event plumbing and no maintenance call in this release.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in APP_FULL)
    + " TO oaf_app",
    # Append-only: a frozen version is a record of what was published, so nothing updates or
    # deletes one. This is what makes test_published_agent_is_read_only a statement about the
    # database and not only about the service.
    f"GRANT SELECT, INSERT ON {SCHEMA}.agent_versions TO oaf_app",
)


def _walls() -> list[str]:
    """``ENABLE`` and ``FORCE`` on every table, the wall that refuses a delegation every write,
    and the ``FOR SELECT`` policy that gives back the reads section 3 admits one to."""
    out: list[str] = []
    for table in TENANT_TABLES:
        out += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION}) WITH CHECK ({NO_DELEGATION})",
            f"CREATE POLICY tenant_read ON {SCHEMA}.{table} FOR SELECT USING ({TENANT_WALL})",
        ]
    return out


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
