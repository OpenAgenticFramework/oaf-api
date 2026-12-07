# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M01 section 1's ``m01_identity`` tables, their row-level security and their grants.

Runs as ``oaf_owner``, which owns every table here. The global tables (user identity, sign-in,
the installation's auth settings) carry no tenant and no row-level security; each is on the guard's
global-table list. Every tenant table has row-level security ``ENABLE`` and ``FORCE`` and exactly
one policy, the tenant wall on ``oaf.current_tenant()``. This file names only ``m01_identity`` and
``oaf``.
"""

from alembic import op

revision = "0001_identity"
down_revision = None
branch_labels = None
depends_on = None

GLOBAL_TABLES = (
    """
    CREATE TABLE m01_identity.users (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        email text NOT NULL,
        email_verified_at timestamptz,
        name text NOT NULL,
        language text NOT NULL DEFAULT 'en' CHECK (language IN ('en', 'es')),
        theme text NOT NULL DEFAULT 'system' CHECK (theme IN ('light', 'dark', 'system')),
        password_hash text,
        created_at timestamptz NOT NULL DEFAULT now(),
        disabled_at timestamptz
    )
    """,
    "CREATE UNIQUE INDEX users_email_idx ON m01_identity.users (lower(email))",
    """
    CREATE TABLE m01_identity.login_methods (
        user_id uuid NOT NULL REFERENCES m01_identity.users (id) ON DELETE CASCADE,
        provider text NOT NULL CHECK (provider IN ('password', 'google', 'microsoft', 'oidc')),
        subject text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, provider, subject),
        UNIQUE (provider, subject)
    )
    """,
    """
    CREATE TABLE m01_identity.refresh_tokens (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        hash text NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$'),
        user_id uuid NOT NULL REFERENCES m01_identity.users (id) ON DELETE CASCADE,
        family_id uuid NOT NULL,
        last_tenant_id uuid,
        issued_at timestamptz NOT NULL DEFAULT now(),
        idle_expires_at timestamptz NOT NULL,
        absolute_expires_at timestamptz NOT NULL,
        revoked boolean NOT NULL DEFAULT false,
        superseded_at timestamptz,
        auth_time timestamptz NOT NULL,
        auth_method text NOT NULL
    )
    """,
    "CREATE INDEX refresh_tokens_family_idx ON m01_identity.refresh_tokens (family_id)",
    """
    CREATE TABLE m01_identity.login_attempts (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        verifier_hash text NOT NULL CHECK (verifier_hash ~ '^[0-9a-f]{64}$'),
        provider text NOT NULL CHECK (provider IN ('password', 'google', 'microsoft', 'oidc')),
        state text NOT NULL,
        handoff_code_hash text UNIQUE CHECK (handoff_code_hash ~ '^[0-9a-f]{64}$'),
        handoff_used_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE m01_identity.email_tokens (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        hash text NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$'),
        user_id uuid NOT NULL REFERENCES m01_identity.users (id) ON DELETE CASCADE,
        purpose text NOT NULL CHECK (purpose IN ('verify_email', 'reset_password')),
        expires_at timestamptz NOT NULL,
        used_at timestamptz
    )
    """,
    """
    CREATE TABLE m01_identity.two_factor (
        user_id uuid PRIMARY KEY REFERENCES m01_identity.users (id) ON DELETE CASCADE,
        sealed_seed bytea NOT NULL,
        installation_key_version integer NOT NULL,
        enrolled_at timestamptz,
        last_used_step bigint
    )
    """,
    """
    CREATE TABLE m01_identity.operators (
        user_id uuid PRIMARY KEY REFERENCES m01_identity.users (id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    # One row, written by the operator endpoints (Task 22). The buyer first-key lifetime is at
    # most one year (ruling R39); a sign-in provider's client secret is an M3 installation secret.
    """
    CREATE TABLE m01_identity.installation_auth_settings (
        id boolean PRIMARY KEY DEFAULT true CHECK (id),
        sign_in_providers jsonb NOT NULL DEFAULT '{}'::jsonb,
        signup_mode text NOT NULL DEFAULT 'invite_only'
            CHECK (signup_mode IN ('invite_only', 'open')),
        signup_email_domains text[] NOT NULL DEFAULT '{}',
        access_token_lifetime interval NOT NULL DEFAULT interval '15 minutes',
        operator_step_up_window interval NOT NULL DEFAULT interval '15 minutes',
        approval_link_lifetime interval NOT NULL DEFAULT interval '24 hours',
        buyer_first_key_lifetime interval NOT NULL DEFAULT interval '90 days'
            CHECK (buyer_first_key_lifetime > interval '0'
                   AND buyer_first_key_lifetime <= interval '1 year')
    )
    """,
    "INSERT INTO m01_identity.installation_auth_settings DEFAULT VALUES",
    """
    CREATE TABLE m01_identity.auth_counters (
        name text NOT NULL,
        window_start timestamptz NOT NULL,
        value bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (name, window_start)
    )
    """,
)

TENANT_TABLES = (
    """
    CREATE TABLE m01_identity.invitations (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL DEFAULT gen_random_uuid(),
        email text NOT NULL,
        role text NOT NULL CHECK (role IN ('viewer', 'operator', 'builder', 'admin', 'owner')),
        team_ids uuid[] NOT NULL DEFAULT '{}',
        token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
        invited_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL DEFAULT now() + interval '7 days',
        accepted_at timestamptz,
        revoked_at timestamptz,
        PRIMARY KEY (tenant_id, id)
    )
    """,
    """
    CREATE TABLE m01_identity.teams (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL DEFAULT gen_random_uuid(),
        name text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id),
        UNIQUE (tenant_id, name)
    )
    """,
    """
    CREATE TABLE m01_identity.team_members (
        tenant_id uuid NOT NULL,
        team_id uuid NOT NULL,
        membership_id uuid NOT NULL,
        PRIMARY KEY (tenant_id, team_id, membership_id),
        FOREIGN KEY (tenant_id, team_id) REFERENCES m01_identity.teams (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE m01_identity.resources (
        tenant_id uuid NOT NULL,
        kind text NOT NULL,
        id text NOT NULL,
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, kind, id)
    )
    """,
    """
    CREATE TABLE m01_identity.shares (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL DEFAULT gen_random_uuid(),
        target_kind text NOT NULL,
        target_id text NOT NULL,
        team_id uuid,
        user_id uuid,
        actions text[] NOT NULL,
        PRIMARY KEY (tenant_id, id),
        CHECK ((team_id IS NULL) <> (user_id IS NULL)),
        FOREIGN KEY (tenant_id, target_kind, target_id)
            REFERENCES m01_identity.resources (tenant_id, kind, id) ON DELETE CASCADE,
        FOREIGN KEY (tenant_id, team_id) REFERENCES m01_identity.teams (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    # ``id`` is the key's ``oaf.credentials.credential_id``; the hash lives only there.
    """
    CREATE TABLE m01_identity.api_keys (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL,
        name text NOT NULL,
        role text NOT NULL CHECK (role IN ('viewer', 'operator', 'builder', 'admin', 'owner')),
        scope jsonb,
        rate_limit integer,
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL,
        created_by text,
        last_used_at timestamptz,
        revoked_at timestamptz,
        self_rotating boolean NOT NULL DEFAULT false,
        rotated_from uuid,
        PRIMARY KEY (tenant_id, id),
        CHECK (expires_at <= created_at + interval '1 year')
    )
    """,
    # A buyer has one first key (rulings R34, R39): its successors carry ``rotated_from``.
    """
    CREATE UNIQUE INDEX api_keys_one_first_key ON m01_identity.api_keys (tenant_id)
        WHERE self_rotating AND rotated_from IS NULL
    """,
    """
    CREATE TABLE m01_identity.run_scopes (
        tenant_id uuid NOT NULL,
        run_id uuid NOT NULL,
        version_ref text NOT NULL,
        started_by text NOT NULL,
        bound_connection_ids text[] NOT NULL DEFAULT '{}',
        providers text[] NOT NULL DEFAULT '{}',
        child_refs text[] NOT NULL DEFAULT '{}',
        agent_id text,
        thread_id text,
        knowledge_set_id text,
        on_behalf_of_user_id text,
        allowed_operations text[],
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, run_id)
    )
    """,
    """
    CREATE TABLE m01_identity.tenant_auth_policy (
        tenant_id uuid PRIMARY KEY,
        require_two_factor boolean NOT NULL DEFAULT false
    )
    """,
    # This module's events, written in the transaction of the change (ruling R10). ``id`` is the
    # readers' cursor; ``event_id`` is the event's own id.
    """
    CREATE TABLE m01_identity.outbox (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        event_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type ~ '^identity(\\.[a-z_]+){2}$'),
        actor jsonb NOT NULL,
        payload jsonb NOT NULL,
        schema_version integer NOT NULL DEFAULT 1,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
)

WALLED = (
    "invitations",
    "teams",
    "team_members",
    "resources",
    "shares",
    "api_keys",
    "run_scopes",
    "tenant_auth_policy",
    "outbox",
)


def _wall(table: str) -> tuple[str, ...]:
    return (
        f"ALTER TABLE m01_identity.{table} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE m01_identity.{table} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY tenant_wall ON m01_identity.{table} "
        "USING (tenant_id = (SELECT oaf.current_tenant())) "
        "WITH CHECK (tenant_id = (SELECT oaf.current_tenant()))",
    )


GRANTS = (
    "REVOKE ALL ON SCHEMA m01_identity FROM PUBLIC",
    "GRANT USAGE ON SCHEMA m01_identity TO oaf_app, oaf_auth",
    # oaf-auth: sign-in, sessions, refresh, verification, two-factor. Users are read by oaf_app only
    # through oaf.member_profiles().
    "GRANT SELECT, INSERT, UPDATE ON m01_identity.users TO oaf_auth",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON m01_identity.login_methods, "
    "m01_identity.refresh_tokens, m01_identity.login_attempts, m01_identity.email_tokens, "
    "m01_identity.two_factor TO oaf_auth",
    "GRANT SELECT ON m01_identity.operators TO oaf_auth",
    "GRANT SELECT ON m01_identity.installation_auth_settings TO oaf_auth, oaf_app",
    "GRANT SELECT, INSERT, UPDATE ON m01_identity.auth_counters TO oaf_auth",
    "GRANT SELECT ON m01_identity.auth_counters TO oaf_app",
    # The API: the tenant tables, behind the wall.
    "GRANT SELECT, INSERT, UPDATE, DELETE ON m01_identity.invitations, m01_identity.teams, "
    "m01_identity.team_members, m01_identity.resources, m01_identity.shares, "
    "m01_identity.api_keys, m01_identity.run_scopes, m01_identity.tenant_auth_policy TO oaf_app",
    "GRANT INSERT ON m01_identity.outbox TO oaf_app",
)


def upgrade() -> None:
    for statement in (
        *GLOBAL_TABLES,
        *TENANT_TABLES,
        *(s for t in WALLED for s in _wall(t)),
        *GRANTS,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
