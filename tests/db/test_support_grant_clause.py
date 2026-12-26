# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's support grants at the database: A67-A70, A109 and the support-grant clause (oaf-api#126).

No phase 1 table carries the clause (coordinator ruling on oaf-api#126, 2026-11-01), so it is
proved here on a **test-only table** built by a fixture the way a module migration would build its
own: ``m98_support.definitions``, owned by ``oaf_owner``, ``FORCE`` row-level security, one policy
written from ``SUPPORT_GRANT_CLAUSE`` in both directions. Everything else is the real thing: the
grant is requested and decided through A67 and A69, the delegation is minted through M1's real
``oaf.mint_delegation_for_grant``, and every reading is made as the ``oaf_app`` login under the
scope statement ``scoped_transaction`` uses.

A second test-only table, ``m98_support.read_only_definitions``, carries the same clause in the
read-only **split** of oaf-api#235: a ``FOR ALL`` wall refusing a delegation every write, plus the
clause as a ``FOR SELECT`` read policy. Both tables are measured under the same grant and the same
credentials, so the only difference between their answers is the split.

The four A1 tests are the eight-clause measurement of M02 OQ 4 carried over to the shipped code:
the delegation reads the buyer's rows under a live grant, nothing once the grant is revoked or past
its time, no secret ever, and no write through any M2 definer. Every zero is paired with a reading
that shows the same credential is live and can see, so a dead credential or a wrong scope cannot
pass for a refusal.
"""

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from sqlalchemy.engine import Connection

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    M11_NO_JOB_NO_LINK_WALL,
    MANIFEST,
    NO_DELEGATION_CLAUSE,
    NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    NO_DELEGATION_NO_LINK_WALL,
    NO_DELEGATION_WALL,
    SUPPORT_GRANT_CLAUSE,
    SUPPORT_GRANT_WALL,
    TENANT_WALL,
    TENANT_WALL_NO_JOB_NO_LINK,
    TENANT_WALL_NO_LINK,
    Manifest,
    SchemaUsagePin,
    TablePin,
    support_grant_read_pin,
)

from .conftest import Install

PUBLISHER = str(uuid.UUID(int=0x5A))
BUYER = str(uuid.UUID(int=0x5B))
BUYER_B = str(uuid.UUID(int=0x5C))  # a second buyer of the same publisher
RIVAL = str(uuid.UUID(int=0x5D))  # another publisher
RIVAL_BUYER = str(uuid.UUID(int=0x5E))  # its buyer
PUB_USER = str(uuid.UUID(int=0x6A))
BUYER_ADMIN = str(uuid.UUID(int=0x6B))
BUYER_VIEWER = str(uuid.UUID(int=0x6C))
RIVAL_USER = str(uuid.UUID(int=0x6D))
BUYER_B_ADMIN = str(uuid.UUID(int=0x6E))

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"

# name -> (hash, tenant, kind, subject). Hashed by hand so a test can present one by name.
CREDS: dict[str, tuple[str, str, str, str | None]] = {
    "pub-session": ("a1" * 32, PUBLISHER, "session", PUB_USER),
    "pub-api-key": ("a2" * 32, PUBLISHER, "api_key", None),
    "buyer-admin": ("b1" * 32, BUYER, "session", BUYER_ADMIN),
    "buyer-viewer": ("b2" * 32, BUYER, "session", BUYER_VIEWER),
    "buyer-api-key": ("b3" * 32, BUYER, "api_key", None),
    "buyer-run": ("b4" * 32, BUYER, "run", None),
    "buyer-b-admin": ("c1" * 32, BUYER_B, "session", BUYER_B_ADMIN),
    "rival-session": ("d1" * 32, RIVAL, "session", RIVAL_USER),
}
# The delegation minted from the grant, and an installation delegation of the same publisher.
GRANT_DELEGATION = "e1" * 32
INSTALL_DELEGATION = "e2" * 32
# C61's refused kinds a credential row can hold (test_m02_definers reads the list from the CHECK).
REFUSED_KINDS = ("delegation", "run", "job", "approval_link", "file_link")

TABLE = "m98_support.definitions"
# The same clause in the read-only split oaf-api#235 made available: the wall refuses a delegation
# every write, and the support-grant clause decides reads alone. Built here, next to the
# single-policy form, so the two are measured on the same grant, the same credentials and the same
# rows -- which is what "the split is available before the first table adopts it" can mean while
# no shipped table carries the clause.
SPLIT_TABLE = "m98_support.read_only_definitions"
FIXTURE_SQL = [
    "SET ROLE oaf_owner",
    "CREATE SCHEMA m98_support",
    f"CREATE TABLE {TABLE} (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "
    "tenant_id uuid NOT NULL, name text NOT NULL)",
    f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {TABLE} "
    f"USING ({SUPPORT_GRANT_CLAUSE}) WITH CHECK ({SUPPORT_GRANT_CLAUSE})",
    f"CREATE TABLE {SPLIT_TABLE} (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "
    "tenant_id uuid NOT NULL, name text NOT NULL)",
    f"ALTER TABLE {SPLIT_TABLE} ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SPLIT_TABLE} FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SPLIT_TABLE} "
    f"USING ({NO_DELEGATION_CLAUSE}) WITH CHECK ({NO_DELEGATION_CLAUSE})",
    f"CREATE POLICY tenant_read ON {SPLIT_TABLE} FOR SELECT USING ({SUPPORT_GRANT_CLAUSE})",
    "GRANT USAGE ON SCHEMA m98_support TO oaf_app",
    f"GRANT SELECT, INSERT, UPDATE, DELETE ON {TABLE}, {SPLIT_TABLE} TO oaf_app",
    "RESET ROLE",
]
# The buyer's rows, the second buyer's and the publisher's own, by tenant.
ROWS = {BUYER: 3, BUYER_B: 2, PUBLISHER: 1}

FIXTURE_MANIFEST: Manifest = Manifest(
    roles=MANIFEST.roles,
    application_roles=MANIFEST.application_roles,
    tables={
        **MANIFEST.tables,
        TABLE: TablePin(policy=SUPPORT_GRANT_WALL, migration=None),
        SPLIT_TABLE: support_grant_read_pin(None),
    },
    global_tables=MANIFEST.global_tables,
    definers=MANIFEST.definers,
    schema_usage=(
        *MANIFEST.schema_usage,
        SchemaUsagePin(schema="m98_support", roles=frozenset({"oaf_app"}), migration=None),
    ),
    bounded_roles=MANIFEST.bounded_roles,
    unbounded_bypass_roles=MANIFEST.unbounded_bypass_roles,
)

_URL: dict[str, str] = {}


@pytest.fixture
def world(superuser: psycopg.Connection, install: Install, fresh_db: str) -> psycopg.Connection:
    """Two publishers, three buyers, their authority rows, members, credentials, the test-only
    table with rows in three tenants, and a sealed-looking secret in each buyer's vault."""
    _URL["app"] = install.url("oaf_app", fresh_db)
    tenants = (
        (PUBLISHER, None, True),
        (BUYER, PUBLISHER, False),
        (BUYER_B, PUBLISHER, False),
        (RIVAL, None, True),
        (RIVAL_BUYER, RIVAL, False),
    )
    for tenant, parent, publisher in tenants:
        superuser.execute(
            "INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id, is_publisher) "
            "VALUES (%s, 'w', %s, %s, %s)",
            (tenant, "buyer" if parent else "standard", parent, publisher),
        )
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, parent_id, state, is_publisher) "
            "VALUES (%s, %s, 'active', %s)",
            (tenant, parent, publisher),
        )
    for user, tenant, role in (
        (PUB_USER, PUBLISHER, "owner"),
        (BUYER_ADMIN, BUYER, "admin"),
        (BUYER_VIEWER, BUYER, "viewer"),
        (BUYER_B_ADMIN, BUYER_B, "admin"),
        (RIVAL_USER, RIVAL, "owner"),
    ):
        superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s)",
            (user, tenant, role),
        )
    for cred, tenant, kind, subject in CREDS.values():
        superuser.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
            "expires_at) VALUES (%s, %s, %s, %s, 'password', now() + interval '1 hour')",
            (cred, tenant, kind, subject),
        )
    for statement in FIXTURE_SQL:
        superuser.execute(statement)  # type: ignore[arg-type]
    for tenant, count in ROWS.items():
        for n in range(count):
            for table in (TABLE, SPLIT_TABLE):
                superuser.execute(
                    f"INSERT INTO {table} (tenant_id, name) VALUES (%s, %s)",  # noqa: S608
                    (tenant, f"def-{n}"),
                )
    for n, tenant in enumerate((BUYER, BUYER_B)):
        superuser.execute(
            "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, "
            "wrapped_dek) VALUES (%s, 1, 'mk-000000000000', '\\x00')",
            (tenant,),
        )
        superuser.execute(
            "INSERT INTO m03_vault.secrets (tenant_id, id, name, kind, key_version, nonce, "
            "ciphertext, created_by) VALUES (%s, gen_random_uuid(), %s, 'api_key', 1, "
            "'\\x000000000000000000000000', '\\x01', 'u')",
            (tenant, f"secret-{n}"),
        )
    superuser.commit()
    return superuser


@pytest.fixture(autouse=True)
def _forget() -> Iterator[None]:
    yield
    _URL.clear()


def _as(hash_: str, tenant: str) -> psycopg.Connection:
    """``oaf_app`` presenting one credential for the transaction, as ``scoped_transaction`` does."""
    conn = psycopg.connect(_URL["app"])
    conn.execute(SCOPE, (hash_, tenant))
    return conn


def _cred(name: str) -> psycopg.Connection:
    hash_, tenant, _, _ = CREDS[name]
    return _as(hash_, tenant)


def _message(exc: psycopg.Error) -> str:
    return (exc.diag.message_primary or "") if exc.diag else ""


def _request(duration: str = "2 hours", buyer: str = BUYER, by: str = "pub-session") -> uuid.UUID:
    with _cred(by) as conn:
        row = conn.execute(
            "SELECT id FROM m02_tenancy.request_support_grant(%s, "
            "ARRAY['definitions.read', 'runs.read_outside_installations'], %s::interval, "
            "'investigating a failed run')",
            (buyer, duration),
        ).fetchone()
        conn.commit()
    assert row is not None
    return row[0]


def _decide(grant: uuid.UUID, state: str, by: str = "buyer-admin") -> tuple[object, ...]:
    with _cred(by) as conn:
        row = conn.execute(
            "SELECT id, buyer_id, state, expires_at "
            "FROM m02_tenancy.set_support_grant_state(%s, %s)",
            (grant, state),
        ).fetchone()
        conn.commit()
    assert row is not None
    return tuple(row)


def _mint(grant: uuid.UUID, hash_: str = GRANT_DELEGATION) -> None:
    with _cred("pub-session") as conn:
        assert conn.execute(
            "SELECT oaf.mint_delegation_for_grant(%s, %s)", (hash_, grant)
        ).fetchone() == (uuid.UUID(BUYER),)
        conn.commit()


def _live_grant() -> uuid.UUID:
    grant = _request()
    _decide(grant, "approved")
    _mint(grant)
    return grant


def _fresh_hash() -> str:
    return uuid.uuid4().hex * 2


def _mint_here(
    conn: psycopg.Connection,
    *,
    grant: uuid.UUID | None = None,
    installation: uuid.UUID | None = None,
    hash_: str | None = None,
) -> str:
    """M1's mint, in ``conn``'s transaction: what A70 records must be minted by the same one."""
    hash_ = hash_ or _fresh_hash()
    if grant is not None:
        conn.execute("SELECT oaf.mint_delegation_for_grant(%s, %s)", (hash_, grant))
    else:
        conn.execute("SELECT oaf.mint_delegation(%s, %s)", (hash_, installation))
    return hash_


RECORD = "SELECT m02_tenancy.record_delegation(%s, %s, %s, {actions}, %s)"


def _record(
    conn: psycopg.Connection,
    hash_: str,
    *,
    grant: uuid.UUID | None = None,
    installation: uuid.UUID | None = None,
    actions: str = "ARRAY['definitions.read']",
    delegation: uuid.UUID | None = None,
) -> object:
    row = conn.execute(
        RECORD.format(actions=actions),  # type: ignore[arg-type]
        (delegation or uuid.uuid4(), installation, grant, hash_),
    ).fetchone()
    assert row is not None
    return row[0]


def _reading(hash_: str, tenant: str) -> tuple[uuid.UUID | None, str | None, int, list[object]]:
    """(derived tenant, credential kind, test-table rows seen, A109's answer) for one credential."""
    with _as(hash_, tenant) as conn:
        row = conn.execute(
            "SELECT oaf.current_tenant(), oaf.current_credential_kind(), "
            f"(SELECT count(*) FROM {TABLE}), oaf.current_support_grants()"  # noqa: S608
        ).fetchone()
        conn.rollback()
    assert row is not None
    return row[0], row[1], int(row[2]), list(row[3])


def _buyer_rows(conn: psycopg.Connection, tenant: str = BUYER) -> int:
    row = conn.execute(
        f"SELECT count(*) FROM {TABLE} WHERE tenant_id = %s",  # noqa: S608
        (tenant,),
    ).fetchone()
    assert row is not None
    return int(row[0])


# ------------------------------------------------------------------- the four A1 tests (OQ 4)


def test_support_grant_delegation_reads_buyer_definitions(world: psycopg.Connection) -> None:
    """Clause 6, first half: under a live grant the delegation reads exactly the buyer's rows on a
    table that carries the clause -- not the publisher's, not the other buyer's. The control is
    an installation delegation of the same publisher into the same buyer, which holds no grant
    and must read nothing: without it, a clause that admitted every delegation would pass."""
    grant = _live_grant()
    assert _buyer_rows(world) == ROWS[BUYER] > 0
    tenant, kind, seen, grants = _reading(GRANT_DELEGATION, BUYER)
    assert (tenant, kind, seen, grants) == (uuid.UUID(BUYER), "delegation", ROWS[BUYER], [grant])
    with _as(GRANT_DELEGATION, BUYER) as conn:
        assert {r[0] for r in conn.execute(f"SELECT tenant_id FROM {TABLE}")} == {  # noqa: S608
            uuid.UUID(BUYER)
        }
        conn.rollback()
    # The buyer's own session sees the same rows through the full-scope half of the clause.
    assert _reading(CREDS["buyer-admin"][0], BUYER)[2] == ROWS[BUYER]
    # The control: same publisher, same buyer, no grant.
    with _cred("pub-session") as conn:
        conn.execute("SELECT oaf.mint_install_delegation(%s, %s)", (INSTALL_DELEGATION, BUYER))
        conn.commit()
    assert _reading(INSTALL_DELEGATION, BUYER) == (uuid.UUID(BUYER), "delegation", 0, [])


@pytest.mark.parametrize("ending", ["revoked-by-buyer", "revoked-by-publisher", "expired"])
def test_support_grant_delegation_reads_nothing_after_revoke_or_expiry(
    world: psycopg.Connection, ending: str
) -> None:
    """Clause 6, second half. The delegation credential itself stays live throughout -- its kind
    and derived tenant still answer -- so the zero is the grant ending, not the credential dying.
    Expiry is measured at the boundary: the grant ends at the reading transaction's own ``now()``,
    which is ``expires_at`` + 0 s, and nothing has rewritten its state."""
    grant = _live_grant()
    assert _reading(GRANT_DELEGATION, BUYER)[2] == ROWS[BUYER]
    if ending == "expired":
        with _as(GRANT_DELEGATION, BUYER) as conn:
            now = conn.execute("SELECT now()").fetchone()
            assert now is not None
            world.execute(
                "UPDATE oaf.support_grant_links SET expires_at = %s WHERE grant_id = %s",
                (now[0], grant),
            )
            world.commit()
            row = conn.execute(
                f"SELECT oaf.current_credential_kind(), (SELECT count(*) FROM {TABLE}), "  # noqa: S608
                "oaf.current_support_grants()"
            ).fetchone()
            conn.rollback()
        assert row is not None
        assert (row[0], int(row[1]), list(row[2])) == ("delegation", 0, [])
        state = world.execute(
            "SELECT state FROM oaf.support_grant_links WHERE grant_id = %s", (grant,)
        ).fetchone()
        assert state == ("approved",)
    else:
        by = "buyer-admin" if ending == "revoked-by-buyer" else "pub-api-key"
        _decide(grant, "revoked", by=by)
        assert _reading(GRANT_DELEGATION, BUYER) == (uuid.UUID(BUYER), "delegation", 0, [])


# The buyer's rows each delegation must not see, behind NO_DELEGATION_WALL; each is planted for the
# buyer by the fixture or by _plant_refused, and the buyer's own session sees each of them.
REFUSED_READS = (
    "m03_vault.secrets",
    "m03_vault.tenant_keys",
    "m03_vault.tenant_key_state",
    "m02_tenancy.support_grants",
    "m02_tenancy.exports",
    "m01_identity.teams",
    "m04_providers.spend_limits",
)


def _plant_refused(world: psycopg.Connection) -> None:
    world.execute(
        "INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) VALUES (%s, 1)",
        (BUYER,),
    )
    world.execute(
        "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by) "
        "VALUES (%s, gen_random_uuid(), 'u')",
        (BUYER,),
    )
    world.execute("INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, 't')", (BUYER,))
    world.execute(
        "INSERT INTO m04_providers.spend_limits (tenant_id, period, amount, currency) "
        "VALUES (%s, 'day', 10, 'USD')",
        (BUYER,),
    )
    world.commit()


def test_a_table_is_owed_its_plain_wall_until_the_revision_that_refuses_delegations(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """``TablePin.policy_by``, both directions, on M3 stamped back to the revision before
    ``0010_no_delegation_walls``: the new wall is then a finding (an upgrade's earlier passes see
    the old one), and the old wall is owed. Back at head, the plain wall is the finding.

    **The stamp is taken from the row, not from a revision name** (oaf-api#226). This read
    ``WHERE version_num = '0010_no_delegation_walls'``, which stopped matching the moment a later
    m03 revision landed: the ``UPDATE`` then changed nothing, the guard went on seeing the new
    wall as correct, and the first ``any(...)`` below failed with an empty finding list -- a test
    that looks like it found a regression in the guard and has actually lost its own setup. Both
    stamps now move the row that is there and put back exactly what was read, so this measures
    ``policy_by`` rather than the chain's head.
    """
    assert check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE) == []
    owner_conn.rollback()
    head = world.execute("SELECT version_num FROM m03_vault.alembic_version").fetchone()
    assert head is not None, "no m03_vault alembic_version row: this test has no stamp to move"
    world.execute(
        "UPDATE m03_vault.alembic_version SET version_num = '0009_key_entry_stream'",
    )
    world.commit()
    findings = check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert any(f.startswith("m03_vault.secrets.tenant_wall:") for f in findings), findings
    world.execute("SET ROLE oaf_owner")
    world.execute("DROP POLICY tenant_wall ON m03_vault.secrets")
    wall = "tenant_id = (SELECT oaf.current_tenant())"
    world.execute(
        f"CREATE POLICY tenant_wall ON m03_vault.secrets USING ({wall}) WITH CHECK ({wall})"
    )
    world.execute("RESET ROLE")
    world.commit()
    findings = check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert not any(f.startswith("m03_vault.secrets") for f in findings), findings
    world.execute("UPDATE m03_vault.alembic_version SET version_num = %s", (head[0],))
    world.commit()
    findings = check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert any(
        f.startswith("m03_vault.secrets.tenant_wall:") and "IS DISTINCT FROM" in f for f in findings
    ), findings


def _counts(hash_: str, tenant: str) -> dict[str, int]:
    with _as(hash_, tenant) as conn:
        out = {}
        for table in REFUSED_READS:
            row = conn.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608
            assert row is not None
            out[table] = int(row[0])
        conn.rollback()
    return out


@pytest.mark.parametrize("delegation", ["support-grant", "installation"])
def test_no_delegation_reads_the_buyers_vault_or_administration(
    world: psycopg.Connection, delegation: str
) -> None:
    """The ruling's negative (oaf-api#126, 2026-11-04), for both delegations a publisher can hold:
    one minted from a live support grant and one minted for an installation with no grant. Each
    is live -- it derives the buyer -- and reads none of the buyer's rows in the tables that carry
    ``NO_DELEGATION_WALL``. The control is the buyer's own admin session, which reads at least one
    row in every one of them, so each zero is the wall's and not an empty table."""
    _live_grant()
    _plant_refused(world)
    hash_ = GRANT_DELEGATION
    if delegation == "installation":
        with _cred("pub-session") as conn:
            conn.execute("SELECT oaf.mint_install_delegation(%s, %s)", (INSTALL_DELEGATION, BUYER))
            conn.commit()
        hash_ = INSTALL_DELEGATION
    own = _counts(CREDS["buyer-admin"][0], BUYER)
    assert all(n > 0 for n in own.values()), own
    assert _reading(hash_, BUYER)[:2] == (uuid.UUID(BUYER), "delegation")
    assert _counts(hash_, BUYER) == dict.fromkeys(REFUSED_READS, 0)


# Tenant tables **created** on the refusing wall by the migration that creates them, rather than
# moved onto it by a later revision. A module that ships the wall-and-read-policy split in its
# first revision has no release in which the plain wall was live, so it carries no
# ``policy_before`` and names no ``policy_by`` -- there is nothing to gate. Written out rather than
# derived, so adding a table here is a deliberate act: the alternative is a rule that reads
# "policy_before may be absent", which stops catching a gate somebody dropped from a table that
# really was moved.
CREATED_ON_THE_REFUSING_WALL = frozenset(
    {
        # M6 (oaf-api#291), the first module to do it this way.
        "m06_agents.agents",
        "m06_agents.agent_versions",
        "m06_agents.edit_locks",
        # M5 (oaf-api#307), the second.
        "m05_tools.connections",
        # M5's phase 3 tables (oaf-api#39): no section 3 operation admits a delegation to them
        # yet. The two that admit a job are on this wall; the rest refuse a job too.
        "m05_tools.oauth_apps",
        "m05_tools.outbox",
        "m05_tools.tenant_packages",
        "m05_tools.tenant_tool_versions",
        "m05_tools.mcp_servers",
        "m05_tools.mcp_snapshots",
        "m05_tools.oauth_flows",
        # M5's OpenAPI tables (oaf-api#66): no section 3 operation admits a delegation or a job.
        "m05_tools.openapi_imports",
        "m05_tools.openapi_snapshots",
        # M5's API catalogue tables (OpenAgenticFramework#598): no delegation or job reaches them.
        "m05_tools.api_catalogue_settings",
        "m05_tools.catalogue_import_claims",
        # M5's secret assignments (OpenAgenticFramework#671) were created here and left it in
        # release 2 for a wall of their own: ``person_writes`` in the read-policy test below.
        # M13's alert tables (oaf-api#37): no publisher delegation reaches an alert rule.
        "m13_observability.alert_rules",
        "m13_observability.alerts",
        "m13_observability.alert_events",
        # M13's notification tables (oaf-api#63): a member's own channels, the codes counted for
        # the hourly limits and the Mattermost adapter; section 3 admits a session or an admin's
        # key, never a delegation or a job.
        "m13_observability.notification_channels",
        "m13_observability.verification_sends",
        "m13_observability.mattermost_settings",
        # What notify_pending_action sent (oaf-api#63): written under the owning run only.
        "m13_observability.notification_deliveries",
        # M9's run settings (oaf-orchestrator#60, 0003l): contract M09 section 3 admits only a
        # session or an API key to getRunSettings and updateRunSettings, never a delegation --
        # unlike the run tables, whose delegations are P5-10's and undecided.
        "m09_orchestrator.run_settings",
        # M6's phase 3 tables (oaf-api#45): no section 3 operation admits a delegation to them in
        # this phase; the job-admitting three on the refusing wall, the rest on the one that also
        # refuses the job.
        "m06_agents.agent_test_results",
        "m06_agents.knowledge_sets",
        "m06_agents.outbox",
        "m06_agents.agent_test_snapshots",
        "m06_agents.version_references",
        "m06_agents.knowledge_sources",
        "m06_agents.knowledge_set_sources",
        "m06_agents.knowledge_chunks",
        "m06_agents.notes",
        "m06_agents.agent_tests",
        # OpenAgenticFramework#55: an agent's host grants, created on the wall that also refuses
        # the job, with the read policy ``agent_versions`` has.
        "m06_agents.host_grants",
        # M15 (oaf-api#52): created on the refusing wall; no section 3 operation admits a
        # delegation. ``conversations`` and ``outbox`` admit the job, the rest refuse it too.
        "m15_assistant.conversations",
        "m15_assistant.outbox",
        "m15_assistant.onboarding_profiles",
        "m15_assistant.turns",
        "m15_assistant.changes",
        "m15_assistant.workspace_settings",
        # M8's tables (oaf-api#57), created on the refusing walls by their first revision: section
        # 3 admits a delegation to reads alone, which the read policies of three of them give.
        "m08_workflows.workflows",
        "m08_workflows.workflow_versions",
        "m08_workflows.edit_locks",
        "m08_workflows.workflow_test_snapshots",
        "m08_workflows.version_references",
        "m08_workflows.pinned_samples",
        "m08_workflows.workflow_tests",
        "m08_workflows.workflow_test_results",
        "m08_workflows.outbox",
        # oaf-api#53: the draft edit history, created on the refusing wall by its own revision.
        "m08_workflows.draft_edits",
        # OpenAgenticFramework#628: test runs, on the wall that admits the job, by their own
        # revision.
        "m08_workflows.workflow_test_runs",
    }
)


def test_the_tenant_tables_left_on_the_plain_wall_are_the_decided_ones() -> None:
    """Every tenant table still on the plain wall, which a delegation therefore reads, was looked at
    and kept on purpose (the sweep on oaf-api#126). A table added later under the plain wall fails
    here until somebody decides whether a delegation may read it."""
    # The plain wall less a file_link (oaf-api#391) still admits a delegation, so it is plain here.
    plain_walls = (TENANT_WALL, TENANT_WALL_NO_LINK)
    refusing_walls = (
        NO_DELEGATION_WALL,
        NO_DELEGATION_NO_LINK_WALL,
        # The refusing wall that also refuses the job credential (oaf-api#45, M6).
        NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    )
    plain = {name for name, pin in MANIFEST.tables.items() if pin.policy in plain_walls}
    assert plain == {
        # No application role reads an outbox; an event is written with its change. M4's is not
        # here: oaf-api#235 moved it onto the refusing wall, so no delegation writes an M4 event.
        "m01_identity.outbox",
        "m02_tenancy.outbox",
        "m13_observability.outbox",
        # Every request is counted under its own credential, a delegation's included.
        "m12_outside_doors.rate_limit_counters",
        # may_publisher audits a refusal under the delegation (M02 PublisherAccess).
        "m13_observability.audit_entries",
        # The kernel's internal-call idempotency rows, created by its own SQL.
        "oaf.oaf_internal_idempotency",
        # M9's run tables (oaf-orchestrator 0001): contract M9 section 1 admits the job credential
        # to them, and delegations on run endpoints are the orchestrator's P5-10, not decided yet.
        # Its own copy of the kernel's idempotency table, created by the same SQL.
        "m09_orchestrator.runs",
        "m09_orchestrator.run_seq",
        "m09_orchestrator.run_events",
        "m09_orchestrator.oaf_internal_idempotency",
        # M9's 0003 (oaf-orchestrator S33, oaf-api#327): the per-thread run lock and the
        # startRun idempotency rows, walled as 0001's run tables.
        "m09_orchestrator.run_threads",
        "m09_orchestrator.run_idempotency",
        # M9's 0003d (oaf-orchestrator#3): pending actions, walled as the run tables they hold,
        # for the same reason -- delegations on run and pending-action endpoints are P5-10's.
        "m09_orchestrator.pending_actions",
        # M9's 0003e (oaf-orchestrator#2): the operation ledger and the waits, walled as the run
        # tables they belong to, for the same reason.
        "m09_orchestrator.operation_ledger",
        "m09_orchestrator.waits",
        # M9's 0003n (oaf-orchestrator#7): a long-lived run's input queue, walled as the run it
        # feeds. Contract M09 section 3 admits a delegation to ``sendRunInput``, and delegations on
        # run endpoints are P5-10's, so it stays on the plain wall less a file_link.
        "m09_orchestrator.run_inputs",
        # M9's 0003r (oaf-orchestrator#9): a workflow run's step records, walled as the run they
        # belong to. Contract M09 section 3 admits a delegation to ``getStepItems``, and
        # delegations on run endpoints are P5-10's, so it stays on the plain wall less a file_link.
        "m09_orchestrator.steps",
        # M9's 0004f (OpenAgenticFramework#55): the workspace's web access mode, read at the start
        # of a run by every credential that starts one, so on the tenant's wall less a file_link.
        "m09_orchestrator.web_access_settings",
        # Phase 2's tenant tables (oaf-api#25), pinned under the plain wall with placeholder
        # revisions and refused until their module lands. Whether a delegation reads each is
        # decided by the module task that writes its migration and replaces the pin; one whose
        # task put it on a narrower wall (M3's ``file_keys``, oaf-api#28) is no longer here.
        # M10's ``boxes`` (oaf-runner#3) has landed and is on the plain wall less a file_link
        # (oaf-runner#55), which still admits a delegation, so it stays here.
        *(n for n, pin in MANIFEST.tables.items() if pin.phase == 2 and pin.policy in plain_walls),
    }
    refused = {name for name, pin in MANIFEST.tables.items() if pin.policy in refusing_walls}
    assert refused >= set(REFUSED_READS)
    # **Every table that was MOVED onto the refusing wall owes the plain wall until the revision
    # that moved it has run**, so an upgraded database is never failed in between (oaf-api#126).
    # That is the whole of the original assertion and it is kept at full strength here, over
    # ``refused`` minus the checked-in exceptions below -- not relaxed to "TENANT_WALL or None",
    # which would stop catching a ``policy_by``/``policy_before`` pair somebody dropped. Measured:
    # the relaxed form let exactly that through.
    moved = refused - CREATED_ON_THE_REFUSING_WALL
    assert all(MANIFEST.tables[t].policy_before == TENANT_WALL for t in moved)
    assert all(MANIFEST.tables[t].policy_by is not None for t in moved)
    # Since oaf-api#391 the revision that moved each onto the refusing wall is a step, and the
    # file_link refusal the last move: the release in between is owed the refusing wall alone.
    assert all(
        MANIFEST.tables[t].policy_steps[-1][1] == NO_DELEGATION_WALL
        for t in moved
        if MANIFEST.tables[t].policy != NO_DELEGATION_WALL
    )
    # And the exceptions are tables **created** on the refusing wall by their own first revision,
    # which have no release in which the plain wall was live and so nothing to gate. Each owes no
    # predecessor and names no moving revision; both halves are asserted, because a pin with one
    # and not the other is the broken state and not a new table.
    assert CREATED_ON_THE_REFUSING_WALL <= refused, sorted(CREATED_ON_THE_REFUSING_WALL - refused)
    for name in sorted(CREATED_ON_THE_REFUSING_WALL):
        pin = MANIFEST.tables[name]
        # Never the plain wall: the only predecessors are refusing walls -- the one it was created
        # on, owed until the file_link refusal (oaf-api#391) has run, and for M6's slice tables the
        # file_link refusal itself, owed until the job refusal (oaf-api#45) has run.
        assert all(expression in refusing_walls for _, expression in pin.policy_steps), name
        assert pin.policy_before in (None, NO_DELEGATION_WALL), name
        assert (pin.policy_before is None) == (pin.policy_by is None), name
    # Read but not written (oaf-api#235): the refusing wall decides the writes and a FOR SELECT
    # policy carries the read M04 section 2b admits. Each of these is in ``refused`` above as
    # well, so the write half is asserted twice and the read half once.
    reads_only = {
        name
        for name, pin in MANIFEST.tables.items()
        # ``edit_locks``' read policy refuses the job as well since oaf-api#45, and still admits a
        # delegation.
        if pin.policy in refusing_walls
        and pin.read_policy in (*plain_walls, TENANT_WALL_NO_JOB_NO_LINK)
    }
    assert reads_only == {
        "m04_providers.providers",
        "m04_providers.models",
        "m04_providers.model_defaults",
        "m04_providers.usage_records",
        # M6 (oaf-api#291): section 3 admits a delegation to listAgents, getAgent,
        # listAgentVersions and getAgentVersion and to no write. ``agent_versions`` is the one
        # that matters most, because a row inserted there is what a run executes.
        "m06_agents.agents",
        "m06_agents.agent_versions",
        "m06_agents.edit_locks",
        # OpenAgenticFramework#55: whoever may read a version may read its agent's grants (the
        # firing job among them); only a session or a key writes one, through the service.
        "m06_agents.host_grants",
        # M8 (oaf-api#57): section 3 admits a delegation to listWorkflows, getWorkflow and the two
        # version reads, and to no write; getWorkflow shows the lock.
        "m08_workflows.workflows",
        "m08_workflows.workflow_versions",
        "m08_workflows.edit_locks",
        # M5 (oaf-api#307): section 3 admits a delegation to listConnections and getConnection
        # and to no write. A connection names the repository a tenant's token is pushed to.
        "m05_tools.connections",
    }
    # M6's threads (S32, oaf-api#326) are on neither wall: theirs is the owner's (a person's own
    # threads, a run's own turns, a delegation nothing), and their read policy widens reads to a
    # workspace admin only. Pinned by name so another table cannot join them unnoticed, and each is
    # asserted to name the credential kinds rather than to be the plain wall.
    owner_walled = {"m06_agents.threads", "m06_agents.thread_messages"}
    for name in sorted(owner_walled):
        pin = MANIFEST.tables[name]
        assert pin.policy not in (TENANT_WALL, NO_DELEGATION_WALL), name
        assert "current_credential_kind" in pin.policy and "current_subject" in pin.policy, name
        assert pin.read_policy is not None and "member_profiles" in pin.read_policy, name
    # M18's files (oaf-api#29) are on neither wall either: the wall admits the full-scope kinds
    # (a delegation among them, which section 3 admits to createFile, pin and delete) and a PUT
    # link's own row, and the read policy adds a GET link's own row for reading. Pinned by name,
    # and each policy asserted to name the link, so neither can become the plain wall unnoticed.
    link_walled = {"m18_files.files"}
    for name in sorted(link_walled):
        pin = MANIFEST.tables[name]
        assert pin.policy not in (TENANT_WALL, NO_DELEGATION_WALL), name
        assert "current_file_link" in pin.policy and "'PUT'" in pin.policy, name
        assert pin.read_policy is not None and "current_file_link" in pin.read_policy, name
        assert "'PUT'" not in pin.read_policy, name
    # And nothing else in the manifest carries a read policy at all. This is the assertion that
    # catches the dangerous half-move: a table given a ``FOR SELECT`` read policy while its own
    # wall still admits a delegation is in neither set above, and lands here.
    # M3's two key tables (oaf-api#391): the wall refuses a delegation and every link, and the
    # read policy (with a FOR UPDATE one beside it) admits a PUT link alone -- never a delegation.
    key_link_reads = {"m03_vault.tenant_keys", "m03_vault.tenant_key_state"}
    for name in sorted(key_link_reads):
        pin = MANIFEST.tables[name]
        assert pin.policy in refusing_walls, name
        assert pin.read_policy is not None and "'PUT'" in pin.read_policy, name
        assert "delegation" not in pin.read_policy, name
        # Dropped by m03_vault/0021 (oaf-api#405): owed only to a database between the two.
        assert pin.read_policy_due(lambda _rev: True) is None, name
    # M11's triggers (oaf-triggers#1): the wall refuses a job and a link (a firing job never
    # writes its trigger) and the read policy admits the job to read, contract M11 section 1. The
    # read policy is the plain wall less a link, so it widens reads to a job and to nothing a
    # wall-admitted kind did not already read.
    job_reads = {"m11_triggers.triggers"}
    for name in sorted(job_reads):
        pin = MANIFEST.tables[name]
        assert pin.policy == M11_NO_JOB_NO_LINK_WALL, name
        assert pin.read_policy == TENANT_WALL_NO_LINK, name
    # M5's secret assignments (OpenAgenticFramework#671 slice 1c): the wall admits the tenant's
    # sessions alone (a person assigns), the read policy is release 1's wall (no delegation, job or
    # link), and a FOR UPDATE policy admits the tenant's runs alone (the first use). Release 1's
    # wall is owed until the revision that split it has run.
    person_writes = {"m05_tools.connection_assignments"}
    for name in sorted(person_writes):
        pin = MANIFEST.tables[name]
        assert pin.policy not in (TENANT_WALL, NO_DELEGATION_WALL), name
        assert "'session'::text" in pin.policy and "IS DISTINCT FROM" not in pin.policy, name
        assert pin.read_policy == NO_DELEGATION_NO_JOB_NO_LINK_WALL, name
        assert pin.policy_before == NO_DELEGATION_NO_JOB_NO_LINK_WALL, name
        assert pin.policy_by == pin.read_policy_by == pin.update_policy_by, name
        assert pin.update_policy is not None and "'run'::text" in pin.update_policy, name
    assert {
        n for n, pin in MANIFEST.tables.items() if pin.read_policy is not None
    } == reads_only | owner_walled | link_walled | key_link_reads | job_reads | person_writes


def test_support_grant_delegation_reads_no_secret(world: psycopg.Connection) -> None:
    """Clause 7: under a live grant that reads the buyer's rows, the buyer's vault returns no
    secret row. The control is the buyer's own session, which sees its secret, so the zero is
    the delegation's and not an empty vault."""
    _live_grant()
    with _cred("buyer-admin") as conn:
        own = conn.execute("SELECT count(*) FROM m03_vault.secrets").fetchone()
        conn.rollback()
    assert own == (1,)
    with _as(GRANT_DELEGATION, BUYER) as conn:
        row = conn.execute(
            f"SELECT (SELECT count(*) FROM {TABLE}), "  # noqa: S608
            "(SELECT count(*) FROM m03_vault.secrets)"
        ).fetchone()
        conn.rollback()
    assert row == (ROWS[BUYER], 0)


def test_support_grant_delegation_cannot_write(world: psycopg.Connection) -> None:
    """The read-only rule of phase 1 (M02 OQ 4), at the database: every M2 definer that writes
    refuses a call made under the live support-grant delegation, with the kind check's own
    message. The clause **as one policy** admits the delegation's writes on its own table -- it is
    the same expression in both directions, and the single-clause reading at the end of this file
    is that measurement. OQ 4 puts the phase 1 refusal in M2's definers and the app layer and
    defers a per-action database check to phase 5; oaf-api#235 makes the read-only split of the
    clause available for the first table that adopts it, which is the database half OQ 4
    deferred. The control: the delegation can read, so it is live, and the publisher's own session
    gets past the kind check of the same calls."""
    grant = _live_grant()
    assert _reading(GRANT_DELEGATION, BUYER)[3] == [grant]
    calls = (
        (
            "SELECT * FROM m02_tenancy.request_support_grant(%s, ARRAY['definitions.read'], "
            "interval '1 hour', 'r')",
            (BUYER,),
        ),
        ("SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'approved')", (grant,)),
        ("SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'rejected')", (grant,)),
        ("SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'revoked')", (grant,)),
        (
            "SELECT m02_tenancy.record_delegation(gen_random_uuid(), NULL, %s, "
            "ARRAY['definitions.read'], %s)",
            (grant, "f" * 64),
        ),
        ("SELECT * FROM m02_tenancy.create_buyer_tenant('b', 'en')", ()),
        ("SELECT * FROM m02_tenancy.set_buyer_suspended(%s, true, NULL)", (BUYER,)),
        ("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,)),
        ("SELECT * FROM m02_tenancy.delete_current_tenant('w')", ()),
        ("SELECT * FROM m02_tenancy.restore_current_tenant()", ()),
    )
    for sql, args in calls:
        with _as(GRANT_DELEGATION, BUYER) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute(sql, args)  # type: ignore[arg-type]
            assert "not admitted" in _message(caught.value), sql
            conn.rollback()
    # Nothing moved: the grant is still the one live grant, and no row was added anywhere.
    assert world.execute(
        "SELECT state FROM m02_tenancy.support_grants WHERE id = %s", (grant,)
    ).fetchone() == ("approved",)
    assert world.execute("SELECT count(*) FROM m02_tenancy.delegations").fetchone() == (0,)
    with _cred("pub-session") as conn:
        _record(conn, _mint_here(conn, grant=grant), grant=grant)
        conn.rollback()


# ----------------------------------------------------------------- A109's own conditions


def test_a_grant_for_one_buyer_gives_nothing_on_another(world: psycopg.Connection) -> None:
    """The delegation is the first buyer's. Presented as the second buyer it derives no tenant
    and reads nothing; and a live grant of the second buyer's, attached to it directly in the
    authority rows (no minting path can do this), is still not counted, because A109 matches the
    grant's buyer to the credential's own tenant."""
    _live_grant()
    other = _request(buyer=BUYER_B)
    _decide(other, "approved", by="buyer-b-admin")
    assert _reading(GRANT_DELEGATION, BUYER_B) == (None, None, 0, [])
    with _as(GRANT_DELEGATION, BUYER) as conn:
        seen = conn.execute(
            f"SELECT count(*) FROM {TABLE} WHERE tenant_id = %s",  # noqa: S608
            (BUYER_B,),
        ).fetchone()
        conn.rollback()
    assert seen == (0,)
    # Plant: only the second buyer's grant on the first buyer's delegation.
    world.execute(
        "DELETE FROM oaf.credential_grants WHERE credential_hash = %s", (GRANT_DELEGATION,)
    )
    world.execute(
        "INSERT INTO oaf.credential_grants (credential_hash, support_grant_id) VALUES (%s, %s)",
        (GRANT_DELEGATION, other),
    )
    world.commit()
    assert _reading(GRANT_DELEGATION, BUYER) == (uuid.UUID(BUYER), "delegation", 0, [])


def test_a_grant_from_another_publisher_is_not_the_delegations(world: psycopg.Connection) -> None:
    """A109 matches the grant's publisher to the delegation's acting tenant. A live grant to the
    same buyer from a different publisher, attached to the delegation directly, is not counted."""
    _live_grant()
    foreign = uuid.uuid4()
    world.execute(
        "INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state, expires_at) "
        "VALUES (%s, %s, %s, 'approved', now() + interval '1 hour')",
        (foreign, BUYER, RIVAL),
    )
    world.execute(
        "DELETE FROM oaf.credential_grants WHERE credential_hash = %s", (GRANT_DELEGATION,)
    )
    world.execute(
        "INSERT INTO oaf.credential_grants (credential_hash, support_grant_id) VALUES (%s, %s)",
        (GRANT_DELEGATION, foreign),
    )
    world.commit()
    assert _reading(GRANT_DELEGATION, BUYER) == (uuid.UUID(BUYER), "delegation", 0, [])


@pytest.mark.parametrize("name", ["buyer-admin", "buyer-api-key", "buyer-run", "pub-session"])
def test_current_support_grants_is_empty_for_every_other_credential(
    world: psycopg.Connection, name: str
) -> None:
    """Empty for anything that is not the delegation, even while a live grant exists -- the
    full-scope kinds read the table through the other half of the clause, not through this."""
    _live_grant()
    hash_, tenant, _, _ = CREDS[name]
    assert _reading(hash_, tenant)[3] == []


def test_a_revoked_delegation_credential_reads_nothing(world: psycopg.Connection) -> None:
    """The credential half: the grant is live, the delegation row is revoked (M1's
    revoke_delegations), and it derives nothing and reads nothing."""
    grant = _live_grant()
    with _cred("buyer-admin") as conn:
        assert conn.execute("SELECT oaf.revoke_delegations(NULL, %s)", (grant,)).fetchone() == (1,)
        conn.commit()
    assert _reading(GRANT_DELEGATION, BUYER) == (None, None, 0, [])


# ------------------------------------------------------------------------ A67 request


def test_request_writes_the_buyers_row_and_its_link_in_step(world: psycopg.Connection) -> None:
    grant = _request("24 hours")
    row = world.execute(
        "SELECT tenant_id, publisher_tenant_id, actions, state, duration, requested_by, "
        "approved_at, expires_at FROM m02_tenancy.support_grants WHERE id = %s",
        (grant,),
    ).fetchone()
    assert row is not None
    assert row[:4] == (
        uuid.UUID(BUYER),
        uuid.UUID(PUBLISHER),
        ["definitions.read", "runs.read_outside_installations"],
        "requested",
    )
    assert row[4].total_seconds() == 86400
    assert row[5:] == (PUB_USER, None, None)
    assert world.execute(
        "SELECT buyer_id, publisher_id, state, expires_at FROM oaf.support_grant_links "
        "WHERE grant_id = %s",
        (grant,),
    ).fetchone() == (uuid.UUID(BUYER), uuid.UUID(PUBLISHER), "requested", None)
    event = world.execute(
        "SELECT tenant_id, payload->>'grant_id', payload->>'publisher_tenant_id' "
        "FROM m02_tenancy.outbox WHERE type = 'tenancy.support_grant.requested'"
    ).fetchall()
    assert event == [(uuid.UUID(BUYER), str(grant), PUBLISHER)]


def test_request_refuses_more_than_24_hours(world: psycopg.Connection) -> None:
    """24 h is admitted (above); one second more is the contract's code."""
    with _cred("pub-session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.request_support_grant(%s, ARRAY['definitions.read'], "
                "interval '24 hours 1 second', 'r')",
                (BUYER,),
            )
        assert _message(caught.value) == "tenant.grant_duration_too_long"
        conn.rollback()
        _rescope(conn, "pub-session")
        with pytest.raises(psycopg.errors.InvalidParameterValue):
            conn.execute(
                "SELECT * FROM m02_tenancy.request_support_grant(%s, ARRAY['definitions.read'], "
                "interval '0', 'r')",
                (BUYER,),
            )


@pytest.mark.parametrize(("by", "buyer"), [("pub-session", RIVAL_BUYER), ("rival-session", BUYER)])
def test_request_refuses_a_workspace_that_is_not_the_callers_buyer(
    world: psycopg.Connection, by: str, buyer: str
) -> None:
    """The identical call that works for the publisher's own buyer (above) changes nothing for
    somebody else's."""
    with _cred(by) as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.request_support_grant(%s, ARRAY['definitions.read'], "
                "interval '1 hour', 'r')",
                (buyer,),
            )
        assert _message(caught.value) == "tenant.not_parent"
    assert world.execute("SELECT count(*) FROM oaf.support_grant_links").fetchone() == (0,)


def _rescope(conn: psycopg.Connection, name: str) -> None:
    hash_, tenant, _, _ = CREDS[name]
    conn.execute(SCOPE, (hash_, tenant))


# --------------------------------------------------------------------------- A68 listing


def test_the_publisher_lists_its_own_requests_only(world: psycopg.Connection) -> None:
    mine = sorted([_request(), _request(buyer=BUYER_B)])
    with _cred("rival-session") as conn:
        conn.execute(
            "SELECT * FROM m02_tenancy.request_support_grant(%s, ARRAY['definitions.read'], "
            "interval '1 hour', 'r')",
            (RIVAL_BUYER,),
        )
        conn.commit()
    with _cred("pub-api-key") as conn:
        first = conn.execute(
            "SELECT id FROM m02_tenancy.list_requested_support_grants(1, NULL)"
        ).fetchall()
        rest = conn.execute(
            "SELECT id FROM m02_tenancy.list_requested_support_grants(10, %s)", (str(mine[0]),)
        ).fetchall()
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.list_requested_support_grants(10, 'x')")
        assert _message(caught.value) == "request.bad_cursor"
    assert [r[0] for r in first + rest] == mine
    # The buyer's own session asked for nothing.
    with _cred("buyer-admin") as conn:
        assert conn.execute(
            "SELECT count(*) FROM m02_tenancy.list_requested_support_grants(10, NULL)"
        ).fetchone() == (0,)


def test_a_grant_past_its_time_is_listed_as_expired(world: psycopg.Connection) -> None:
    grant = _live_grant()
    world.execute(
        "UPDATE oaf.support_grant_links SET expires_at = now() - interval '1 second' "
        "WHERE grant_id = %s",
        (grant,),
    )
    world.execute(
        "UPDATE m02_tenancy.support_grants SET expires_at = now() - interval '1 second' "
        "WHERE id = %s",
        (grant,),
    )
    world.commit()
    with _cred("pub-session") as conn:
        assert conn.execute(
            "SELECT state FROM m02_tenancy.list_requested_support_grants(10, NULL)"
        ).fetchall() == [("expired",)]
    with _cred("buyer-admin") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'revoked')", (grant,)
            )
        assert _message(caught.value) == "tenant.grant_invalid_state"


# ---------------------------------------------------------------------- A69 decisions


def test_approval_starts_the_clock_and_keeps_the_link_in_step(world: psycopg.Connection) -> None:
    grant = _request("3 hours")
    _, buyer_id, state, expires = _decide(grant, "approved")
    assert (buyer_id, state) == (None, "approved")  # the buyer is told no publisher detail
    row = world.execute(
        "SELECT g.approved_by, g.expires_at = g.approved_at + interval '3 hours', "
        "s.state, s.expires_at = g.expires_at "
        "FROM m02_tenancy.support_grants g JOIN oaf.support_grant_links s ON s.grant_id = g.id "
        "WHERE g.id = %s",
        (grant,),
    ).fetchone()
    assert row == (BUYER_ADMIN, True, "approved", True)
    assert expires is not None


def test_publisher_cannot_approve_its_own_grant(world: psycopg.Connection) -> None:
    """At the database, by every route a publisher has: its own session and key are not the
    grant's buyer, and its delegation into the buyer -- the one credential whose derived tenant
    IS the buyer -- is refused at the kind check. The control is the buyer's admin session, which
    approves the same grant."""
    grant = _request()
    # A live delegation into the buyer from an earlier grant, so the publisher holds one.
    _mint_from_new_grant()
    for name in ("pub-session", "pub-api-key"):
        with _cred(name) as conn:
            with pytest.raises(psycopg.Error) as caught:
                conn.execute(
                    "SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'approved')", (grant,)
                )
            assert isinstance(
                caught.value,
                psycopg.errors.RaiseException | psycopg.errors.InsufficientPrivilege,
            )
            if name == "pub-session":
                assert _message(caught.value) == "tenant.grant_not_found"
            else:
                assert "not admitted" in _message(caught.value)
    with _as(GRANT_DELEGATION, BUYER) as conn:
        assert conn.execute("SELECT oaf.current_tenant()").fetchone() == (uuid.UUID(BUYER),)
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'approved')", (grant,)
            )
        assert "not admitted" in _message(caught.value)
    assert world.execute(
        "SELECT state FROM oaf.support_grant_links WHERE grant_id = %s", (grant,)
    ).fetchone() == ("requested",)
    assert _decide(grant, "approved")[2] == "approved"


def _mint_from_new_grant() -> uuid.UUID:
    grant = _request()
    _decide(grant, "approved")
    _mint(grant)
    return grant


@pytest.mark.parametrize("name", ["buyer-viewer", "buyer-api-key"])
def test_approval_needs_an_admin_session(world: psycopg.Connection, name: str) -> None:
    grant = _request()
    with _cred(name) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'approved')", (grant,)
            )
        assert ("admin session" if name == "buyer-viewer" else "not admitted") in _message(
            caught.value
        )
    assert world.execute(
        "SELECT state FROM oaf.support_grant_links WHERE grant_id = %s", (grant,)
    ).fetchone() == ("requested",)


def test_another_buyer_cannot_decide_or_revoke_the_grant(world: psycopg.Connection) -> None:
    grant = _request()
    for state in ("approved", "rejected", "revoked"):
        with _cred("buyer-b-admin") as conn:
            with pytest.raises(psycopg.errors.RaiseException) as caught:
                conn.execute(
                    "SELECT * FROM m02_tenancy.set_support_grant_state(%s, %s)", (grant, state)
                )
            assert _message(caught.value) == "tenant.grant_not_found"
    assert _decide(grant, "rejected")[2] == "rejected"


def test_a_decided_grant_cannot_be_decided_again(world: psycopg.Connection) -> None:
    grant = _request()
    _decide(grant, "rejected")
    for state in ("approved", "rejected", "revoked"):
        with _cred("buyer-admin") as conn:
            with pytest.raises(psycopg.errors.RaiseException) as caught:
                conn.execute(
                    "SELECT * FROM m02_tenancy.set_support_grant_state(%s, %s)", (grant, state)
                )
            assert _message(caught.value) == "tenant.grant_invalid_state"


def test_the_publisher_revokes_with_its_key_and_learns_the_buyer(
    world: psycopg.Connection,
) -> None:
    grant = _live_grant()
    _, buyer_id, state, _ = _decide(grant, "revoked", by="pub-api-key")
    assert (buyer_id, state) == (uuid.UUID(BUYER), "revoked")
    assert world.execute(
        "SELECT g.revoked_by, s.state FROM m02_tenancy.support_grants g "
        "JOIN oaf.support_grant_links s ON s.grant_id = g.id WHERE g.id = %s",
        (grant,),
    ).fetchone() == ("api_key", "revoked")
    assert world.execute(
        "SELECT payload->>'by' FROM m02_tenancy.outbox WHERE type = 'tenancy.support_grant.revoked'"
    ).fetchall() == [("publisher",)]


# ------------------------------------------------------------------------ A70 metadata


def test_record_delegation_writes_the_buyers_row_tied_to_its_credential(
    world: psycopg.Connection,
) -> None:
    """The row is the buyer's, names the credential this transaction minted, and carries that
    credential's own expiry, which A70 returns (oaf-api#138, rulings S1 and S3)."""
    grant = _live_grant()
    delegation = uuid.uuid4()
    with _cred("pub-session") as conn:
        hash_ = _mint_here(conn, grant=grant)
        expires = _record(conn, hash_, grant=grant, delegation=delegation)
        conn.commit()
    assert world.execute(
        "SELECT d.tenant_id, d.publisher_tenant_id, d.support_grant_id, d.actions, d.issued_to, "
        "d.credential_id = c.credential_id, d.expires_at = c.expires_at, d.expires_at "
        "FROM m02_tenancy.delegations d, oaf.credentials c WHERE d.id = %s AND c.hash = %s",
        (delegation, hash_),
    ).fetchone() == (
        uuid.UUID(BUYER),
        uuid.UUID(PUBLISHER),
        grant,
        ["definitions.read"],
        PUB_USER,
        True,
        True,
        expires,
    )


def test_record_delegation_never_says_more_than_the_grant(world: psycopg.Connection) -> None:
    grant = _live_grant()
    with _cred("pub-session") as conn:
        hash_ = _mint_here(conn, grant=grant)
        with pytest.raises(psycopg.Error) as caught:
            _record(conn, hash_, grant=grant, actions="ARRAY['definitions.write']")
        assert _message(caught.value) == "tenant.action_not_allowed"
    assert world.execute("SELECT count(*) FROM m02_tenancy.delegations").fetchone() == (0,)


def test_record_delegation_carries_the_grants_expiry_when_it_is_sooner(
    world: psycopg.Connection,
) -> None:
    """The cap is the credential's (M1 mints at most to the grant's expiry), and the row says
    exactly what the credential can do."""
    grant = _live_grant()
    world.execute(
        "UPDATE oaf.support_grant_links SET expires_at = now() + interval '2 minutes' "
        "WHERE grant_id = %s",
        (grant,),
    )
    world.commit()
    with _cred("pub-session") as conn:
        expires = _record(conn, _mint_here(conn, grant=grant), grant=grant)
        conn.commit()
    assert world.execute(
        "SELECT expires_at FROM oaf.support_grant_links WHERE grant_id = %s", (grant,)
    ).fetchone() == (expires,)


def test_record_delegation_refuses_a_grant_revoked_after_the_mint(
    world: psycopg.Connection,
) -> None:
    """A revoke keeps the grant's ``expires_at``, so only A70's state check stops a delegation
    being recorded under a grant that was revoked between the mint and the record. The control is
    the same pair on the live grant, which records."""
    grant = _live_grant()
    with _cred("pub-session") as conn:
        _record(conn, _mint_here(conn, grant=grant), grant=grant)
        conn.rollback()
    with _cred("pub-session") as conn:
        hash_ = _mint_here(conn, grant=grant)
        _decide(grant, "revoked")
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            _record(conn, hash_, grant=grant)
        assert _message(caught.value) == "tenant.grant_not_active"
    assert world.execute("SELECT count(*) FROM m02_tenancy.delegations").fetchone() == (0,)


@pytest.mark.parametrize("by", ["rival-session", "buyer-admin"])
def test_record_delegation_refuses_a_grant_that_is_not_the_callers(
    world: psycopg.Connection, by: str
) -> None:
    """Another publisher's live grant, and the buyer's own grant named by the buyer: the identity
    refusal, ``tenant.no_access`` (glue PR #213), never a word about the grant's state."""
    grant = _live_grant()
    with _cred(by) as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            _record(conn, _fresh_hash(), grant=grant)
        assert _message(caught.value) == "tenant.no_access"


def test_record_delegation_refuses_an_unknown_grant_as_no_access(
    world: psycopg.Connection,
) -> None:
    with _cred("pub-session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            _record(conn, _fresh_hash(), grant=uuid.uuid4())
        assert _message(caught.value) == "tenant.no_access"


@pytest.mark.parametrize("state", ["requested", "rejected", "expired"])
def test_record_delegation_answers_grant_not_active_for_the_callers_own_dead_grant(
    world: psycopg.Connection, state: str
) -> None:
    """The other side of the split: the grant IS the caller's, so its state may be told."""
    grant = _request()
    if state == "rejected":
        _decide(grant, "rejected")
    elif state == "expired":
        _decide(grant, "approved")
        world.execute(
            "UPDATE oaf.support_grant_links SET expires_at = now() - interval '1 second' "
            "WHERE grant_id = %s",
            (grant,),
        )
        world.commit()
    with _cred("pub-session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            _record(conn, _fresh_hash(), grant=grant)
        assert _message(caught.value) == "tenant.grant_not_active"


def _installation(world: psycopg.Connection, buyer: str = BUYER) -> uuid.UUID:
    installation = uuid.uuid4()
    world.execute(
        "INSERT INTO oaf.installations (installation_id, tenant_id, publisher_tenant_id) "
        "VALUES (%s, %s, %s)",
        (installation, buyer, PUBLISHER),
    )
    world.commit()
    return installation


def test_record_delegation_for_an_installation_is_its_publishers_only(
    world: psycopg.Connection,
) -> None:
    installation = _installation(world)
    with _cred("rival-session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            _record(conn, _fresh_hash(), installation=installation, actions="ARRAY['x']")
        assert _message(caught.value) == "tenant.no_access"
    with _cred("pub-session") as conn:
        hash_ = _mint_here(conn, installation=installation)
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            _record(conn, hash_, installation=installation)
        assert _message(caught.value) == "tenant.action_not_allowed"
        conn.rollback()
        _rescope(conn, "pub-session")
        hash_ = _mint_here(conn, installation=installation)
        _record(conn, hash_, installation=installation, actions="ARRAY['installation.manage']")
        conn.commit()
    assert world.execute(
        "SELECT tenant_id, installation_id FROM m02_tenancy.delegations"
    ).fetchall() == [(uuid.UUID(BUYER), installation)]


NOT_MINTED_HERE = "record_delegation: not a delegation this caller minted here"


def test_record_delegation_refuses_a_credential_minted_in_another_transaction(
    world: psycopg.Connection,
) -> None:
    """The hash names a real, live delegation of this publisher for this installation -- minted
    and committed earlier. Recording it later would let a second metadata row claim a credential
    whose actions were already stated; A70 takes only one this transaction minted."""
    installation = _installation(world)
    with _cred("pub-session") as conn:
        hash_ = _mint_here(conn, installation=installation)
        conn.commit()
    with _cred("pub-session") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            _record(conn, hash_, installation=installation, actions="ARRAY['installation.manage']")
        assert _message(caught.value) == NOT_MINTED_HERE
    assert world.execute("SELECT count(*) FROM m02_tenancy.delegations").fetchone() == (0,)


def test_record_delegation_refuses_a_credential_minted_for_something_else(
    world: psycopg.Connection,
) -> None:
    """Minted for one installation, recorded as another of the same buyer, or as the buyer's live
    grant: the metadata would state a scope the credential does not have."""
    first, second = _installation(world), _installation(world)
    grant = _live_grant()
    with _cred("pub-session") as conn:
        hash_ = _mint_here(conn, installation=first)
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            _record(conn, hash_, installation=second, actions="ARRAY['installation.manage']")
        assert _message(caught.value) == NOT_MINTED_HERE
        conn.rollback()
        _rescope(conn, "pub-session")
        hash_ = _mint_here(conn, installation=first)
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            _record(conn, hash_, grant=grant)
        assert _message(caught.value) == NOT_MINTED_HERE
        conn.rollback()
        # The control: the same mint recorded as what it was minted for.
        _rescope(conn, "pub-session")
        hash_ = _mint_here(conn, installation=first)
        _record(conn, hash_, installation=first, actions="ARRAY['installation.manage']")
        conn.rollback()


def test_delegation_buyer_answers_only_the_callers_own_installation_or_grant(
    world: psycopg.Connection,
) -> None:
    installation = _installation(world)
    grant = _request()
    ask = "SELECT buyer_id, active FROM m02_tenancy.delegation_buyer(%s, %s)"
    buyer = uuid.UUID(BUYER)
    with _cred("pub-session") as conn:
        assert conn.execute(ask, (installation, None)).fetchall() == [(buyer, True)]
        assert conn.execute(ask, (None, grant)).fetchall() == [(buyer, False)]  # requested
        assert conn.execute(ask, (None, uuid.uuid4())).fetchall() == []
    _decide(grant, "approved")
    with _cred("pub-session") as conn:
        assert conn.execute(ask, (None, grant)).fetchall() == [(buyer, True)]
    for name in ("rival-session", "buyer-admin"):
        with _cred(name) as conn:
            assert conn.execute(ask, (installation, None)).fetchall() == [], name
            assert conn.execute(ask, (None, grant)).fetchall() == [], name


def test_parent_workspace_name_is_the_callers_own_parent_only(world: psycopg.Connection) -> None:
    world.execute("UPDATE m02_tenancy.tenants SET name = 'Rival Inc' WHERE id = %s", (RIVAL,))
    world.execute("UPDATE m02_tenancy.tenants SET name = 'Pub Inc' WHERE id = %s", (PUBLISHER,))
    world.commit()
    ask = "SELECT m02_tenancy.parent_workspace_name()"
    for name, expected in (
        ("buyer-admin", "Pub Inc"),
        ("buyer-b-admin", "Pub Inc"),
        ("pub-session", None),
        ("rival-session", None),
    ):
        with _cred(name) as conn:
            assert conn.execute(ask).fetchone() == (expected,), name


# ------------------------------------------------------------- the step 0 kind check (C61)


@pytest.mark.parametrize("kind", REFUSED_KINDS)
def test_the_support_grant_definers_refuse_every_other_kind(
    world: psycopg.Connection, kind: str
) -> None:
    """Each of A67-A70 under each refused kind of the publisher's tenant, with the kind check's
    own message. The admitted kinds reach the same calls in the tests above."""
    hash_ = f"{REFUSED_KINDS.index(kind) + 1:x}f" * 32
    world.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, %s, %s, now() + interval '1 hour')",
        (hash_, PUBLISHER, kind, PUB_USER),
    )
    world.commit()
    calls = (
        "SELECT * FROM m02_tenancy.request_support_grant(%s, ARRAY['definitions.read'], "
        "interval '1 hour', 'r')",
        "SELECT * FROM m02_tenancy.list_requested_support_grants(10, NULL)",
        "SELECT * FROM m02_tenancy.set_support_grant_state(%s, 'revoked')",
        "SELECT m02_tenancy.record_delegation(gen_random_uuid(), NULL, %s, "
        "ARRAY['definitions.read'], repeat('f', 64))",
        "SELECT * FROM m02_tenancy.delegation_buyer(NULL, %s)",
        "SELECT m02_tenancy.parent_workspace_name()",
    )
    for sql in calls:
        with _as(hash_, PUBLISHER) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute(sql, (BUYER,) if "%s" in sql else ())  # type: ignore[arg-type]
            assert "not admitted" in _message(caught.value), sql


# -------------------------------------------------------------- the clause under the guard


def test_the_guard_accepts_a_table_that_carries_the_clause(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """``SUPPORT_GRANT_WALL`` is the deparse of ``SUPPORT_GRANT_CLAUSE``: a module that writes
    the one and pins the other passes the guard."""
    findings = check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert findings == []


def test_the_guard_reports_the_clause_loosened(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """The control for the test above, and clause 8's: the grant half replaced by ``true``."""
    world.execute(f"DROP POLICY tenant_wall ON {TABLE}")
    loose = SUPPORT_GRANT_CLAUSE.replace(
        "cardinality((SELECT oaf.current_support_grants())) > 0", "true"
    )
    assert loose != SUPPORT_GRANT_CLAUSE
    world.execute(f"CREATE POLICY tenant_wall ON {TABLE} USING ({loose}) WITH CHECK ({loose})")
    world.commit()
    findings = check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert any(f.startswith(f"{TABLE}.tenant_wall:") and "pinned" in f for f in findings), findings


# -------------------------------------------------- the clause in its read-only split (#235)


def _split_rows(hash_: str, tenant: str = BUYER) -> int:
    with _as(hash_, tenant) as conn:
        row = conn.execute(f"SELECT count(*) FROM {SPLIT_TABLE}").fetchone()  # noqa: S608
        conn.rollback()
    assert row is not None
    return int(row[0])


def test_the_split_clause_reads_the_same_rows_the_single_clause_does(
    world: psycopg.Connection,
) -> None:
    """The read half of the split is the support-grant clause unchanged, so it admits exactly what
    the single-policy table admits: the buyer's rows under a live grant, nothing without one. Both
    tables are read by the same delegation in the same measurement, so a difference between them
    would be the split's and could not be anything else."""
    _live_grant()
    assert _split_rows(GRANT_DELEGATION) == _reading(GRANT_DELEGATION, BUYER)[2] == ROWS[BUYER]
    assert _split_rows(CREDS["buyer-admin"][0]) == ROWS[BUYER]
    with _cred("pub-session") as conn:
        conn.execute("SELECT oaf.mint_install_delegation(%s, %s)", (INSTALL_DELEGATION, BUYER))
        conn.commit()
    assert _split_rows(INSTALL_DELEGATION) == 0


def test_the_split_clause_refuses_every_write_under_a_live_grant(
    world: psycopg.Connection,
) -> None:
    """What the single clause could not say and this one does: under a live grant the delegation
    reads the buyer's rows and changes none of them. ``UPDATE`` and ``DELETE`` affect 0 rows and
    ``INSERT`` is refused by the wall's ``WITH CHECK``; the control on each is the buyer's own
    admin, which makes the identical write, and the delegation's own read, which is not zero."""
    _live_grant()
    assert _split_rows(GRANT_DELEGATION) == ROWS[BUYER]
    with _as(GRANT_DELEGATION, BUYER) as conn:
        assert conn.execute(f"UPDATE {SPLIT_TABLE} SET name = 'rewritten'").rowcount == 0  # noqa: S608
        assert conn.execute(f"DELETE FROM {SPLIT_TABLE}").rowcount == 0  # noqa: S608
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute(
                f"INSERT INTO {SPLIT_TABLE} (tenant_id, name) VALUES (%s, 'planted')",  # noqa: S608
                (BUYER,),
            )
        assert "row-level security policy" in _message(caught.value)
        conn.rollback()
    assert _split_rows(GRANT_DELEGATION) == ROWS[BUYER]
    with _cred("buyer-admin") as conn:
        assert conn.execute(f"UPDATE {SPLIT_TABLE} SET name = 'rewritten'").rowcount == ROWS[BUYER]  # noqa: S608
        conn.execute(
            f"INSERT INTO {SPLIT_TABLE} (tenant_id, name) VALUES (%s, 'the buyer''s')",  # noqa: S608
            (BUYER,),
        )
        conn.commit()
    assert _split_rows(CREDS["buyer-admin"][0]) == ROWS[BUYER] + 1


def test_the_single_clause_still_admits_the_write_the_split_refuses(
    world: psycopg.Connection,
) -> None:
    """The control for the test above, and the reason the split exists: on the table carrying the
    clause as one policy, the same delegation's ``UPDATE`` changes the buyer's rows. The two
    tables differ only in how their policies are split."""
    _live_grant()
    with _as(GRANT_DELEGATION, BUYER) as conn:
        assert conn.execute(f"UPDATE {TABLE} SET name = 'rewritten'").rowcount == ROWS[BUYER]  # noqa: S608
        conn.commit()


def test_the_guard_accepts_the_split_and_reports_either_half_wrong(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """``support_grant_read_pin`` pins the deparse of both clauses the fixture wrote, so a module
    adopting the split passes the guard; and the two mutations that would undo it are reported.
    ``FOR ALL`` on the read policy is the dangerous one -- permissive policies are OR-ed, so it
    would admit every delegation write again while leaving two correctly named policies."""
    assert check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE) == []
    owner_conn.rollback()
    world.execute("SET ROLE oaf_owner")
    world.execute(f"DROP POLICY tenant_read ON {SPLIT_TABLE}")
    # No WITH CHECK, so polwithcheck stays NULL as the pinned FOR SELECT policy's does, and the
    # command is the only thing that differs from the pin: only the polcmd comparison can see it.
    world.execute(f"CREATE POLICY tenant_read ON {SPLIT_TABLE} USING ({SUPPORT_GRANT_CLAUSE})")
    world.execute("RESET ROLE")
    world.commit()
    findings = check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    widened = [f for f in findings if f.startswith(f"{SPLIT_TABLE}.tenant_read:")]
    assert len(widened) == 1, findings
    assert " cmd=* " in widened[0] and " check=None " in widened[0], widened
    world.execute("SET ROLE oaf_owner")
    world.execute(f"DROP POLICY tenant_read ON {SPLIT_TABLE}")
    world.execute("RESET ROLE")
    world.commit()
    findings = check(owner_conn, FIXTURE_MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert (
        f"{SPLIT_TABLE}: 1 policies ['tenant_wall'] (pinned ['tenant_read', 'tenant_wall'])"
        in findings
    ), findings
