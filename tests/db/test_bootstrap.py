# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Bootstrap: the roster, its attributes and memberships, the database and the password files.

The expected roster below is written out by hand from architecture section 2, ADR 0010 point 7a
and ADR 0014 *Amendments* item 3, not read from the manifest it checks: the manifest is compared
to it separately, so neither can drift alone.
"""

import io
import stat
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

import psycopg
import pytest
from oaf_kernel.db.migrate import upgrade
from psycopg import sql

from oaf_api.db.bootstrap import (
    ADMIN_URL_ENV,
    BootstrapError,
    bootstrap,
    main,
    roster,
    scram_verifier,
    verify,
)
from oaf_api.db.guard.check import check, migrate_hook
from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    MANIFEST,
    OWNER_ADMIN_ADDED_AT_PHASE_2,
    PHASE_1_ROLES_ADDED_AT_PHASE_2,
    ROLES,
)
from tests.dbsupport import offer_vector_to_managed_admin

from .conftest import ADMIN_URL, Install, admin, drop_everything, sa_engine, url_for


@dataclass(frozen=True)
class Attrs:
    login: bool
    superuser: bool = False
    createdb: bool = False
    bypassrls: bool = False
    createrole: bool = False
    member_of: frozenset[str] = frozenset()


_APP = Attrs(login=True)
_NOLOGIN_BYPASS = Attrs(login=False, bypassrls=True)
_NOLOGIN = Attrs(login=False)

EXPECTED: dict[str, Attrs] = {
    "oaf_owner": Attrs(login=True),
    "oaf_app": _APP,
    "oaf_worker": _APP,
    "oaf_auth": _APP,
    "oaf_maint": Attrs(
        login=True,
        superuser=False,
        createdb=True,
        bypassrls=True,
        createrole=False,
        # Every owner role, filled in below EXPECTED from its own NOLOGIN entries (ADR 0010
        # point 7a, ruled on oaf-api#134): "a member of the roles that own objects".
    ),
    "oaf_vault_service": _APP,
    "oaf_notify": _APP,
    "oaf_files": _APP,
    # ``oaf-admin first-boot``'s login (oaf-api#133). The same attributes as an application
    # login -- LOGIN and nothing else -- and **no membership of anything**, which is the half that
    # matters: its whole authority is two EXECUTEs, one of which stops working when setup is
    # finished. ``_APP`` by value and not by name, because it is not an application role: no
    # service runs as it and it is absent from ``APPLICATION_ROLES``.
    "oaf_firstboot": Attrs(login=True),
    "oaf_fleet": _NOLOGIN_BYPASS,
    "oaf_minting": _NOLOGIN,
    "oaf_tenancy": _NOLOGIN_BYPASS,
    "oaf_crossmint": _NOLOGIN_BYPASS,
    "oaf_vault_lifecycle": _NOLOGIN_BYPASS,
    "oaf_vault_webhook": _NOLOGIN_BYPASS,
    "oaf_vault_link": _NOLOGIN_BYPASS,
    "oaf_operator_check": _NOLOGIN,
    "oaf_installation_secret_reader": _NOLOGIN,
    "oaf_purge": _NOLOGIN_BYPASS,
    "oaf_invitation_accept": _NOLOGIN_BYPASS,
    "oaf_vault_job_owner": _NOLOGIN,
    # A143 and A144's owner, the egress allowlist's only writer (M10 section 1, RA1;
    # oaf-api#191 for oaf-runner#18). No login, and deliberately no bypass: both egress
    # tables are installation-scope with no row-level security, so nothing needs it.
    "oaf_egress_writer": _NOLOGIN,
    # A139 and A140's owner, the signed-in user's own profile (M01 section 2; oaf-api#131). No
    # login, and no bypass: users and two_factor are global tables with no row-level security.
    "oaf_profile_owner": _NOLOGIN,
    # A130's owner, revoking an API key and its credential together (oaf-api#16). No bypass on
    # purpose: api_keys carries tenant_wall with USING and WITH CHECK, so a non-bypassing owner
    # cannot reach another tenant's key at all.
    "oaf_key_revoker": _NOLOGIN,
    # A133's owner, the installation's sign-up policy (oaf-api#16), and A134's when oaf-api#226
    # adds it. No bypass: the settings are one global row with no row-level security.
    "oaf_auth_settings_writer": _NOLOGIN,
    # issue_member_reset_token's owner, createPasswordResetLink's one definer (M01 section 2;
    # oaf-api#232). No login, and no bypass: every table its body touches -- oaf.memberships and
    # M1's users, operators, two_factor and email_tokens -- carries no row-level security, so the
    # read that crosses tenants crosses no wall.
    "oaf_reset_link": _NOLOGIN,
    # oaf.tenant_two_factor_policy's owner (oaf-api#228). BYPASSRLS on purpose: the table it reads,
    # tenant_auth_policy, carries FORCE row-level security keyed on the presented credential's
    # tenant, so a non-bypassing owner would see no row of the tenant being switched into.
    "oaf_factor_policy": _NOLOGIN_BYPASS,
    # A131's and A132's owner, the first admin's rows and the operator's recovery (M01 section 2;
    # oaf-api#242). No login, and no bypass: M1's seven global tables and oaf.memberships and
    # oaf.lifecycle_ops all carry no row-level security, so nothing it reads or writes crosses a
    # wall.
    "oaf_setup_writer": _NOLOGIN,
    # A111-A122's owner: BYPASSRLS to read and re-wrap every tenant's key and write NULL-tenant
    # events.
    "oaf_vault_installation": _NOLOGIN_BYPASS,
    "oaf_data_migration": _NOLOGIN_BYPASS,
    # The scheduled-job runner (oaf-api#103), a login since oaf-api#24: LOGIN and nothing else,
    # no bypass -- it holds EXECUTE on the sweeping definers and nothing on any table.
    "oaf_sweeper": _APP,
    # The sweeping definer's owner: it must bypass the wall, since FORCE row-level security binds
    # a table's owner and the sweep carries no tenant credential.
    "oaf_internal_sweep": _NOLOGIN_BYPASS,
    # The orchestrator's function owner: A13's only grantee (oaf-api#290) and the owner of A12,
    # A20, A21 and A74. BYPASSRLS because oaf.claim_run() claims across tenants with no tenant
    # credential; its grants reach only m09_orchestrator's run tables.
    "m09_orchestrator_definer": _NOLOGIN_BYPASS,
    # SELECT on m09_orchestrator.run_events and event_epoch, granted by that schema's 0001.
    "m09_orchestrator_run_events_reader": _NOLOGIN_BYPASS,
    # M10's function owner, A86-A88 (oaf-runner#3): BYPASSRLS because claim_box_sweep leases every
    # tenant's stopping boxes with no tenant credential; its grants reach only m10_runner.boxes and
    # A78.
    "m10_runner_definer": _NOLOGIN_BYPASS,
    # M11's function owner, A79, A80, A97, A100 and A14 (oaf-triggers#1): BYPASSRLS because the
    # webhook definers find and count firings with no tenant credential; its grants reach four of
    # m11_triggers' tables and two columns of oaf.tenant_links.
    "m11_triggers_definer": _NOLOGIN_BYPASS,
    "m01_identity_outbox_reader": _NOLOGIN_BYPASS,
    "m01_identity_event_jobs": _NOLOGIN_BYPASS,
    "m01_identity_membership_events": _NOLOGIN_BYPASS,
    "m02_tenancy_outbox_reader": _NOLOGIN_BYPASS,
    "m02_tenancy_event_jobs": _NOLOGIN_BYPASS,
    "m03_vault_outbox_reader": _NOLOGIN_BYPASS,
    "m03_vault_event_jobs": _NOLOGIN_BYPASS,
    "m04_providers_outbox_reader": _NOLOGIN_BYPASS,
    "m04_providers_event_jobs": _NOLOGIN_BYPASS,
    "m13_observability_outbox_reader": _NOLOGIN_BYPASS,
    "m13_observability_event_jobs": _NOLOGIN_BYPASS,
    # Phase 2 (oaf-api#25). A84's owner, the link lookup of Ruling T9: BYPASSRLS, because a link
    # is found before any tenant is known.
    "m18_link_lookup": _NOLOGIN_BYPASS,
    # A104's owner: BYPASSRLS, INSERT on audit_entries only.
    "m13_observability_link_audit": _NOLOGIN_BYPASS,
    # A101's owner, "a minimal M9 role with SELECT on runs only": BYPASSRLS (oaf-orchestrator#48),
    # because M11 asks it with no tenant in scope; that one grant bounds it.
    "m09_orchestrator_run_check": _NOLOGIN_BYPASS,
    # M18's table owner (A102, "never BYPASSRLS"): no bypass.
    "m18_files_owner": _NOLOGIN,
    # A76 and A77's owners for the phase 2 emitting modules: four, and M6's, shipped ahead of its
    # phase 3 with the module's tables (oaf-api#45).
    "m09_orchestrator_outbox_reader": _NOLOGIN_BYPASS,
    "m09_orchestrator_event_jobs": _NOLOGIN_BYPASS,
    "m10_runner_outbox_reader": _NOLOGIN_BYPASS,
    "m10_runner_event_jobs": _NOLOGIN_BYPASS,
    "m11_triggers_outbox_reader": _NOLOGIN_BYPASS,
    "m11_triggers_event_jobs": _NOLOGIN_BYPASS,
    "m18_files_outbox_reader": _NOLOGIN_BYPASS,
    "m18_files_event_jobs": _NOLOGIN_BYPASS,
    # M5's owners, shipped ahead of phase 3 with its tables (oaf-api#39): A39 and A96's, and A19
    # and A82's, both BYPASSRLS because each reads M5's rows with no tenant credential; and its
    # A76 and A77 owners.
    "m05_tools_oauth": _NOLOGIN_BYPASS,
    "m05_tools_refresh": _NOLOGIN_BYPASS,
    "m05_tools_outbox_reader": _NOLOGIN_BYPASS,
    "m05_tools_event_jobs": _NOLOGIN_BYPASS,
    "m06_agents_outbox_reader": _NOLOGIN_BYPASS,
    "m06_agents_event_jobs": _NOLOGIN_BYPASS,
    # M15's A76 and A77 owners, shipped ahead of phase 3 with its tables (oaf-api#52).
    "m15_assistant_outbox_reader": _NOLOGIN_BYPASS,
    "m15_assistant_event_jobs": _NOLOGIN_BYPASS,
    # M8's A76 and A77 owners, shipped ahead of phase 4 with its tables (oaf-api#70).
    "m08_workflows_outbox_reader": _NOLOGIN_BYPASS,
    "m08_workflows_event_jobs": _NOLOGIN_BYPASS,
    # The maintenance services' own logins (oaf-api#402): LOGIN, members of nothing. Only the
    # files login bypasses the wall, for the grace-end purge's row check.
    "oaf_files_maintenance": Attrs(login=True, bypassrls=True),
    "oaf_orchestrator_consumers": _APP,
    "oaf_runner_maintenance": _APP,
    # The trigger service's own logins (oaf-triggers#24): LOGIN, members of nothing, no bypass.
    "oaf_triggers_maintenance": _APP,
    "oaf_triggers_worker": _APP,
    # The admission cache's own login (oaf-api#460): LOGIN, member of nothing, no bypass.
    "oaf_admission": _APP,
}
#: The trigger service's logins (oaf-triggers#24), the set a release after oaf-api#402 added.
TRIGGERS_LOGINS = ("oaf_triggers_maintenance", "oaf_triggers_worker")
#: The admission cache's login (oaf-api#460), the set the release after that added.
ADMISSION_LOGINS = ("oaf_admission",)
#: Every login added after a phase 2 install first shipped, written out rather than read from the
#: manifest: oaf-api#402's three, then the trigger service's two. An install from before
#: oaf-api#402 lacks all of them.
MAINTENANCE_LOGINS = (
    "oaf_files_maintenance",
    "oaf_orchestrator_consumers",
    "oaf_runner_maintenance",
    *TRIGGERS_LOGINS,
    *ADMISSION_LOGINS,
)
#: The phase 2 roles of the roster above, which an install bootstrapped at phase 1 lacks.
PHASE_2 = (
    "m18_link_lookup",
    "m09_orchestrator_run_check",
    "m10_runner_definer",
    "m11_triggers_definer",
    "m05_tools_oauth",
    "m05_tools_refresh",
    *(
        f"{m}_{s}"
        for m in (
            "m09_orchestrator",
            "m10_runner",
            "m11_triggers",
            "m18_files",
            "m05_tools",
            "m06_agents",
            "m15_assistant",
            "m08_workflows",
        )
        for s in ("outbox_reader", "event_jobs")
    ),
)
#: Every phase 2 role, the owners above and the logins.
PHASE_2_ROLES = (*PHASE_2, *MAINTENANCE_LOGINS)
#: ``oaf_maint``'s memberships, from this file's own roster rather than the manifest's derivation:
#: the migrate login and every role written out above as NOLOGIN.
MAINT_MEMBER_OF = frozenset({"oaf_owner"} | {n for n, a in EXPECTED.items() if not a.login})
EXPECTED["oaf_maint"] = replace(EXPECTED["oaf_maint"], member_of=MAINT_MEMBER_OF)

APPLICATION = (
    "oaf_app",
    "oaf_worker",
    "oaf_auth",
    "oaf_vault_service",
    "oaf_notify",
    "oaf_files",
    "oaf_sweeper",
    *MAINTENANCE_LOGINS,
)
# M14's reader: M5's, M6's, M15's and M8's came ahead to phase 2 (oaf-api#39, oaf-api#45,
# oaf-api#52, oaf-api#70).
LATER_PHASE = ("m14_templates_outbox_reader",)


def _read_roles() -> dict[str, Attrs]:
    with admin() as c:
        rows = c.execute(
            "SELECT r.rolname, r.rolcanlogin, r.rolsuper, r.rolcreatedb, r.rolbypassrls, "
            "r.rolcreaterole, coalesce(array_agg(g.rolname) "
            "FILTER (WHERE a.set_option OR a.inherit_option), "
            "'{}') FROM pg_roles r LEFT JOIN pg_auth_members a ON a.member = r.oid "
            "LEFT JOIN pg_roles g ON g.oid = a.roleid "
            "WHERE r.rolname ~ '^(oaf_|m[0-9]{2}_)' GROUP BY 1, 2, 3, 4, 5, 6"
        ).fetchall()
    return {
        name: Attrs(login, su, cdb, byp, crole, frozenset(members))
        for name, login, su, cdb, byp, crole, members in rows
    }


@pytest.fixture
def roles(install: Install) -> dict[str, Attrs]:
    install.ensure()
    return _read_roles()


def test_expected_roster_is_the_manifest_roster_up_to_this_phase() -> None:
    assert CURRENT_PHASE == 2
    current = {p.name for p in ROLES if p.phase <= CURRENT_PHASE}
    # A membership is pinned at its granted role's phase: oaf_maint's later-phase owner roles do
    # not exist yet.
    pinned = {
        p.name: Attrs(
            p.login, p.superuser, p.createdb, p.bypassrls, p.createrole, p.member_of & current
        )
        for p in ROLES
        if p.phase <= CURRENT_PHASE
    }
    assert pinned == EXPECTED
    assert set(EXPECTED) == {p.name for p in roster()}
    assert all(p.phase > CURRENT_PHASE for p in ROLES if p.name in LATER_PHASE)
    assert {p.name for p in ROLES if p.phase == 2} == set(PHASE_2_ROLES)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_bootstrap_creates_every_role_with_its_attributes(
    roles: dict[str, Attrs], name: str
) -> None:
    assert roles[name] == EXPECTED[name]


def test_maint_attributes_are_the_adr_0010_point_7a_ones(roles: dict[str, Attrs]) -> None:
    assert roles["oaf_maint"] == Attrs(
        login=True,
        superuser=False,
        createdb=True,
        bypassrls=True,
        createrole=False,
        member_of=MAINT_MEMBER_OF,
    )
    # The original three are still among them.
    assert {"oaf_owner", "oaf_fleet", "oaf_minting"} <= MAINT_MEMBER_OF


def test_bootstrap_creates_no_role_beyond_this_phases_roster(roles: dict[str, Attrs]) -> None:
    assert set(roles) == set(EXPECTED)
    for name in LATER_PHASE:
        assert name not in roles


def test_no_application_role_is_member_of_maint_or_any_owner_role(roles: dict[str, Attrs]) -> None:
    owner_roles = {n for n, a in EXPECTED.items() if not a.login} | {"oaf_owner", "oaf_maint"}
    members: dict[str, set[str]] = {}
    for name, attrs in roles.items():
        for granted in attrs.member_of:
            members.setdefault(granted, set()).add(name)
    for role in APPLICATION:
        assert roles[role].member_of == frozenset(), role
        assert not any(role in members.get(o, set()) for o in owner_roles), role
    # The operator-held role is a member of the owner roles and has no member itself.
    assert "oaf_maint" not in members


# The roles the migrations hand definers to: oaf_owner may grant each, never use it.
OWNER_ADMIN_OPTIONS = [
    (role, True, False, False)
    for role in (
        "m01_identity_event_jobs",
        "m01_identity_membership_events",
        "m01_identity_outbox_reader",
        # A76-A78's owners: m02_tenancy/0002_tenancy_definers hands them their functions.
        "m02_tenancy_event_jobs",
        "m02_tenancy_outbox_reader",
        "m03_vault_event_jobs",
        "m03_vault_outbox_reader",
        # A76 and A77's owners for M4: m04_providers/0001_providers hands them read_outbox and
        # enqueue_event_job (oaf-api#17).
        "m04_providers_event_jobs",
        "m04_providers_outbox_reader",
        # A12, A20, A21 and A74's owner: oaf-orchestrator's m09_orchestrator/0002 hands it those
        # four, running as this login.
        "m09_orchestrator_definer",
        # A76 and A77's owners for M13: m13_observability/0001_audit_and_email hands them
        # read_outbox and enqueue_event_job.
        "m13_observability_event_jobs",
        "m13_observability_outbox_reader",
        # A133's owner: m01_identity/0013_keys_and_operator hands it write_signup_policy
        # (oaf-api#16).
        "oaf_auth_settings_writer",
        "oaf_crossmint",
        # A143 and A144's owner: oaf-runner's own migration hands it those two, running as this
        # login, so the same ADMIN OPTION applies (oaf-api#191). The list is ordered by role name,
        # which is how _grants_of returns them.
        "oaf_egress_writer",
        # oaf.tenant_two_factor_policy's owner: m01_identity/0016_two_factor hands it the definer
        # (oaf-api#228).
        "oaf_factor_policy",
        "oaf_fleet",
        "oaf_installation_secret_reader",
        "oaf_internal_sweep",
        "oaf_invitation_accept",
        # A130's owner: m01_identity/0013_keys_and_operator hands it revoke_api_key (oaf-api#16).
        "oaf_key_revoker",
        "oaf_minting",
        "oaf_operator_check",
        # A139 and A140's owner: m01_identity/0009_my_profile hands it both (oaf-api#131).
        "oaf_profile_owner",
        "oaf_purge",
        # issue_member_reset_token's owner: m01_identity/0015_member_reset_token hands it that
        # function (oaf-api#232).
        "oaf_reset_link",
        # A131's and A132's owner: m01_identity/0019_first_admin_rows creates both as this role
        # (oaf-api#242).
        "oaf_setup_writer",
        # A56-A66's owner: m02_tenancy/0002_tenancy_definers hands it eight functions.
        "oaf_tenancy",
        # A111-A122's owner: m03_vault/0002_installation_writes hands it its definers.
        "oaf_vault_installation",
        # A108's owner: m03_vault/0004_signup_keys hands it dequeue_tenant_key_job.
        "oaf_vault_job_owner",
        "oaf_vault_lifecycle",
        # Phase 2 (oaf-api#25): every owner a phase 2 migration hands a definer to -- in oaf-api's
        # chains and in the three other repositories' chains that run as this login.
        "oaf_vault_link",
        "oaf_vault_webhook",
        "m09_orchestrator_run_events_reader",
        # Phase 1 roles since oaf-api#29 (A104's and A102's owners name phase 1 pins), still
        # handed their definers by phase 2 migrations.
        "m13_observability_link_audit",
        "m18_files_owner",
        *PHASE_2,
    )
]


def _grants_of(member: str) -> list[tuple[str, bool, bool, bool]]:
    """(role, admin, inherit, set) for every grant ``member`` holds."""
    with admin() as c:
        rows = c.execute(
            "SELECT g.rolname, a.admin_option, a.inherit_option, a.set_option "
            "FROM pg_auth_members a "
            "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid "
            "WHERE m.rolname = %s ORDER BY 1, 2, 3, 4",
            (member,),
        ).fetchall()
    return [tuple(r) for r in rows]


def test_owner_login_holds_only_admin_option_on_the_owner_roles(install: Install) -> None:
    """After the migration's momentary grant is revoked: it may grant them, never use them."""
    install.ensure()
    assert sorted(_grants_of("oaf_owner")) == sorted(OWNER_ADMIN_OPTIONS)


def test_no_login_but_maint_has_a_standing_membership_in_an_authority_role(
    install: Install,
) -> None:
    install.ensure()
    authority = {n for n, a in EXPECTED.items() if not a.login} | {"oaf_owner", "oaf_maint"}
    with admin() as c:
        rows = c.execute(
            "SELECT DISTINCT m.rolname, g.rolname FROM pg_auth_members a "
            "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid "
            "WHERE m.rolcanlogin AND (a.set_option OR a.inherit_option) ORDER BY 1, 2"
        ).fetchall()
    standing = [(m, g) for m, g in rows if g in authority]
    # The operator's login, and no other, is a standing member: of every owner role (ADR 0010
    # point 7a, ruled on oaf-api#134).
    assert standing == [("oaf_maint", g) for g in sorted(MAINT_MEMBER_OF)]


def test_password_files_are_0400_in_a_0700_directory_and_each_logs_in(install: Install) -> None:
    install.ensure()
    assert stat.S_IMODE(install.secrets_dir.stat().st_mode) == 0o700
    files = sorted(install.secrets_dir.iterdir())
    logins = sorted(p.name for p in roster() if p.login and p.name != "oaf_maint")
    assert [f.name for f in files] == [f"{n}.password" for n in logins]
    for f in files:
        assert stat.S_IMODE(f.stat().st_mode) == 0o400, f.name
        role = f.name.removesuffix(".password")
        with psycopg.connect(url_for(role, f.read_text(), "t5_template")) as c:
            assert c.execute("SELECT current_user").fetchone() == (role,)


def test_maint_password_not_on_secrets_volume(install: Install) -> None:
    install.ensure()
    lines = [ln for ln in install.operator_output.splitlines() if ln.strip()]
    printed = lines[-1].strip()
    assert "oaf_maint password" in install.operator_output
    assert len(printed) >= 40
    # It is the real password: it logs in as the maintenance role.
    with psycopg.connect(url_for("oaf_maint", printed, "t5_template")) as c:
        assert c.execute("SELECT current_user").fetchone() == ("oaf_maint",)
    # And it is nowhere on the volume, under any name.
    for f in install.secrets_dir.rglob("*"):
        assert "oaf_maint" not in f.name
        if f.is_file():
            assert printed.encode() not in f.read_bytes(), f.name


def test_database_belongs_to_maint_and_public_holds_nothing(
    install: Install, fresh_db: str
) -> None:
    with admin(fresh_db) as c:
        owner = c.execute(
            "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()"
        ).fetchone()
        assert owner == ("oaf_maint",)
        for priv in ("CONNECT", "TEMP", "CREATE"):
            row = c.execute(
                "SELECT has_database_privilege('public', current_database(), %s)", (priv,)
            ).fetchone()
            assert row == (False,), priv
        for role in APPLICATION:
            row = c.execute(
                "SELECT has_database_privilege(%s, current_database(), 'CONNECT'), "
                "has_database_privilege(%s, current_database(), 'TEMP')",
                (role, role),
            ).fetchone()
            assert row == (True, False), role


def test_application_role_cannot_create_temp_tables(install: Install, fresh_db: str) -> None:
    with psycopg.connect(install.url("oaf_app", fresh_db)) as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("CREATE TEMP TABLE t5_shadow (x int)")


def test_second_bootstrap_changes_nothing(install: Install) -> None:
    install.ensure()
    before = sorted((f.name, f.read_text()) for f in install.secrets_dir.iterdir())
    result = bootstrap(ADMIN_URL, install.secrets_dir, database="t5_template")
    assert result.created is False
    assert sorted((f.name, f.read_text()) for f in install.secrets_dir.iterdir()) == before


def test_second_bootstrap_with_another_secrets_dir_is_refused(
    install: Install, tmp_path: Path
) -> None:
    """The install is only healthy with the password files its services log in with."""
    install.ensure()
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, tmp_path / "again", database="t5_template")
    assert not (tmp_path / "again").exists()


def test_scram_verifier_is_what_the_server_accepts() -> None:
    verifier = scram_verifier("pw", salt=b"0123456789abcdef")
    assert verifier.startswith("SCRAM-SHA-256$4096:MDEyMzQ1Njc4OWFiY2RlZg==$")
    assert verifier != scram_verifier("pw")  # a fresh salt each time


# ------------------------------------------------------------------------ a cluster of its own


@pytest.fixture
def bare_cluster(install: Install) -> Iterator[None]:
    """The cluster with no roster (the shared install torn down; rebuilt by the next user)."""
    install.teardown()
    yield
    drop_everything()


def test_bootstrap_refuses_a_partial_install(bare_cluster: None, tmp_path: Path) -> None:
    with admin() as c:
        c.execute("CREATE ROLE oaf_app NOLOGIN")
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, tmp_path / "s", database="t5_partial")
    with admin() as c:
        assert c.execute(
            "SELECT count(*) FROM pg_roles WHERE rolname = 'oaf_owner'"
        ).fetchone() == (0,)
        assert c.execute(
            "SELECT count(*) FROM pg_database WHERE datname = 't5_partial'"
        ).fetchone() == (0,)
    assert not (tmp_path / "s").exists()


def test_bootstrap_works_under_a_non_superuser_admin(bare_cluster: None, tmp_path: Path) -> None:
    """The DigitalOcean ``doadmin`` shape: NOSUPERUSER CREATEROLE CREATEDB REPLICATION BYPASSRLS."""
    with admin() as c:
        c.execute(
            "CREATE ROLE t5_doadmin LOGIN PASSWORD 't5-doadmin-pw' NOSUPERUSER CREATEROLE "
            "CREATEDB REPLICATION BYPASSRLS"
        )
    offer_vector_to_managed_admin()
    admin_url = url_for("t5_doadmin", "t5-doadmin-pw", "postgres")
    out = io.StringIO()
    result = bootstrap(admin_url, tmp_path / "s", database="t5_nonsuper", operator_out=out)
    assert result.created and set(result.roles) == set(EXPECTED)
    assert _read_roles() == EXPECTED
    owner_pw = (tmp_path / "s" / "oaf_owner.password").read_text()
    owner_url = url_for("oaf_owner", owner_pw, "t5_nonsuper")
    # The migrate step, with the real guard hook, as oaf_owner.
    upgrade("oaf", "oaf_api.db.migrations.oaf", owner_url, "30s", guard=migrate_hook)
    engine = sa_engine(owner_url)
    with engine.connect() as conn:
        assert check(conn, MANIFEST, phase=CURRENT_PHASE) == []
        conn.rollback()
    engine.dispose()
    # The admin's self-granted memberships are revoked; it keeps only the creator's ADMIN
    # OPTION on each role (no SET, no INHERIT), and the owner login the same on its owner roles.
    held = _grants_of("t5_doadmin")
    assert {g[0] for g in held} == set(EXPECTED)
    assert all(g[1:] == (True, False, False) for g in held), held
    assert sorted(_grants_of("oaf_owner")) == sorted(OWNER_ADMIN_OPTIONS)
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_nonsuper")))


# ------------------------------------------------------------------- phase 2 roles (oaf-api#25)


@pytest.mark.parametrize("name", PHASE_2)
def test_bootstrap_creates_phase2_roles_with_their_attributes(
    roles: dict[str, Attrs], name: str
) -> None:
    """Each phase 2 role exists with the attributes written out above, carries ``phase=2`` in the
    manifest (what the role check reads), and ``oaf_maint`` can use it (ADR 0010 point 7a)."""
    assert roles[name] == EXPECTED[name]
    assert {p.name: p.phase for p in ROLES}[name] == 2
    assert name in roles["oaf_maint"].member_of


@pytest.mark.parametrize("superuser", [True, False], ids=["superuser", "managed-admin"])
def test_plain_bootstrap_advances_a_phase_1_install_to_this_phase(
    bare_cluster: None, tmp_path: Path, superuser: bool
) -> None:
    """Every start runs a plain bootstrap, so the first start of this release meets an install
    whose roster stops at phase 1. It is finished without ``--resume``: the phase 2 roles are
    created, ``oaf_maint`` is made a member of each and ``oaf_owner`` gets ADMIN OPTION on every
    owner its pin now names -- and the install then verifies exactly as a fresh one does."""
    admin_url = ADMIN_URL
    if not superuser:
        with admin() as c:
            c.execute(
                "CREATE ROLE t5_doadmin LOGIN PASSWORD 't5-doadmin-pw' NOSUPERUSER CREATEROLE "
                "CREATEDB REPLICATION BYPASSRLS"
            )
        offer_vector_to_managed_admin()
        admin_url = url_for("t5_doadmin", "t5-doadmin-pw", "postgres")
    secrets = tmp_path / "s"
    bootstrap(admin_url, secrets, database="t5_advance", phase=1, operator_out=io.StringIO())
    before = _read_roles()
    assert not set(PHASE_2_ROLES) & set(before)
    result = bootstrap(admin_url, secrets, database="t5_advance", operator_out=io.StringIO())
    assert result.created and result.resumed
    assert _read_roles() == EXPECTED
    assert sorted(_grants_of("oaf_owner")) == sorted(OWNER_ADMIN_OPTIONS)
    if not superuser:
        held = _grants_of("t5_doadmin")
        assert all(g[1:] == (True, False, False) for g in held), held
    # And a third run finds nothing to do.
    again = bootstrap(admin_url, secrets, database="t5_advance", operator_out=io.StringIO())
    assert not again.created
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_advance")))


#: What a phase 2 install bootstrapped before oaf-api#45 lacks: M6's two event owners.
M06_EVENT_OWNERS = ("m06_agents_outbox_reader", "m06_agents_event_jobs")


def _shape_as_before_m06_events(database: str) -> None:
    """An install as the release before oaf-api#45 bootstrapped it: no ``vector`` extension, no
    ``USAGE`` on schema ``public`` for the two logins that use it, and no M6 event owners."""
    with admin(database) as c:
        c.execute("DROP EXTENSION vector")
        c.execute("REVOKE USAGE ON SCHEMA public FROM oaf_owner, oaf_app")
    with admin() as c:
        for name in M06_EVENT_OWNERS:
            c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


def test_plain_bootstrap_adds_the_vector_extension_to_an_install_from_before_it(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The live installs' first start of this release (phase 3 plan Gaps 14, oaf-api#45): the
    extension, the two ``USAGE`` grants and M6's event owners are added by the plain run every
    start makes, and the install then verifies as a fresh one does. Before it, ``verify`` names
    exactly what is missing."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_vector", operator_out=io.StringIO())
    _shape_as_before_m06_events("t5_vector")
    findings = verify(ADMIN_URL, secrets, database="t5_vector")
    assert {f"role {n}: missing" for n in M06_EVENT_OWNERS} <= set(findings), findings
    result = bootstrap(ADMIN_URL, secrets, database="t5_vector", operator_out=io.StringIO())
    assert result.created and result.resumed
    assert verify(ADMIN_URL, secrets, database="t5_vector") == []
    assert _read_roles() == EXPECTED
    with admin("t5_vector") as c:
        assert c.execute(
            "SELECT count(*) FROM pg_extension WHERE extname = 'vector'"
        ).fetchone() == (1,)
    # With only the extension missing, verify names it and the two grants, and nothing else.
    with admin("t5_vector") as c:
        c.execute("DROP EXTENSION vector")
        c.execute("REVOKE USAGE ON SCHEMA public FROM oaf_owner, oaf_app")
    assert sorted(verify(ADMIN_URL, secrets, database="t5_vector")) == sorted(
        [
            "database t5_vector: extension vector missing (bootstrap creates it as the "
            "administrator; the migrate login cannot)",
            "database t5_vector: oaf_app lacks USAGE on schema public",
            "database t5_vector: oaf_owner lacks USAGE on schema public",
        ]
    )
    assert bootstrap(ADMIN_URL, secrets, database="t5_vector", operator_out=io.StringIO()).created
    assert verify(ADMIN_URL, secrets, database="t5_vector") == []
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_vector")))


def _vector_version(database: str) -> tuple[str, str]:
    """The version ``database`` records, and the one the cluster's image carries."""
    with admin(database) as c:
        row = c.execute(
            "SELECT e.extversion, a.default_version FROM pg_extension e "
            "JOIN pg_available_extensions a ON a.name = e.extname WHERE e.extname = 'vector'"
        ).fetchone()
    assert row is not None
    return row


def _back_to_vector_0_7_4(database: str) -> None:
    """The extension as 0.7.4 left it: what the ``0.7.4--0.8.0`` script adds taken out again, and
    the recorded version set back. pgvector ships one full script, so an older version cannot be
    created directly."""
    with admin(database) as c:
        for kind in ("integer", "real", "double precision", "numeric"):
            function = f"array_to_sparsevec({kind}[], integer, boolean)"
            for thing in (f"CAST ({kind}[] AS sparsevec)", f"FUNCTION {function}"):
                c.execute(f"ALTER EXTENSION vector DROP {thing}")  # type: ignore[arg-type]
                c.execute(f"DROP {thing}")  # type: ignore[arg-type]
        c.execute("UPDATE pg_extension SET extversion = '0.7.4' WHERE extname = 'vector'")


def test_every_start_brings_the_extension_to_the_images_version(
    bare_cluster: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """oaf-api#163: a newer database image leaves the catalogue at the version the first bootstrap
    recorded. The plain run every start makes updates it, on an install that is otherwise complete,
    and says so; the start after that has nothing to do and says nothing."""
    secrets, name = tmp_path / "s", "t5_vector"
    bootstrap(ADMIN_URL, secrets, database=name, operator_out=io.StringIO())
    _back_to_vector_0_7_4(name)
    installed, carried = _vector_version(name)
    assert installed == "0.7.4" != carried
    monkeypatch.setenv(ADMIN_URL_ENV, ADMIN_URL)
    argv = ["--secrets-dir", str(secrets), "--database", name]
    capsys.readouterr()
    assert main(argv) == 0
    assert f"pgvector in {name} updated from 0.7.4 to {carried}" in capsys.readouterr().err
    assert _vector_version(name) == (carried, carried)
    with admin(name) as c:  # the script really ran: what 0.8.0 added is there and works
        assert c.execute("SELECT (ARRAY[1, 0, 2]::int[])::sparsevec::text").fetchone() == (
            "{1:1,3:2}/3",
        )
    assert main(argv) == 0
    assert capsys.readouterr().err == ""
    assert verify(ADMIN_URL, secrets, database=name) == []
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def test_an_image_older_than_the_recorded_version_starts_and_says_so(
    bare_cluster: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """There is no downgrade, so the install keeps the version it has. The start succeeds, as it
    did before anything looked, and one line names both versions and the image it needs."""
    secrets, name = tmp_path / "s", "t5_vector"
    bootstrap(ADMIN_URL, secrets, database=name, operator_out=io.StringIO())
    with admin(name) as c:
        c.execute("UPDATE pg_extension SET extversion = '99.0.0' WHERE extname = 'vector'")
    _, carried = _vector_version(name)
    monkeypatch.setenv(ADMIN_URL_ENV, ADMIN_URL)
    capsys.readouterr()
    assert main(["--secrets-dir", str(secrets), "--database", name]) == 0
    err = capsys.readouterr().err
    assert f"uses pgvector 99.0.0 and the database image carries {carried}" in err
    assert len(err.splitlines()) == 1 and "Traceback" not in err, err
    assert _vector_version(name) == ("99.0.0", carried)
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def test_a_managed_admin_that_may_not_update_the_extension_says_what_to_run(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The administrator of a managed host is no superuser and may not own the extension. The
    start succeeds and names the one statement to run."""
    with admin() as c:
        c.execute(
            "CREATE ROLE t5_doadmin LOGIN PASSWORD 't5-doadmin-pw' NOSUPERUSER CREATEROLE "
            "CREATEDB REPLICATION BYPASSRLS"
        )
    offer_vector_to_managed_admin()
    admin_url = url_for("t5_doadmin", "t5-doadmin-pw", "postgres")
    secrets, name = tmp_path / "s", "t5_vector"
    bootstrap(admin_url, secrets, database=name, operator_out=io.StringIO())
    # Nothing to update, nothing said: this administrator cannot even connect to the database.
    assert bootstrap(admin_url, secrets, database=name).vector_note is None
    _back_to_vector_0_7_4(name)
    result = bootstrap(admin_url, secrets, database=name, operator_out=io.StringIO())
    assert not result.created
    assert result.vector_note is not None
    assert "`ALTER EXTENSION vector UPDATE`" in result.vector_note
    assert _vector_version(name)[0] == "0.7.4"
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def test_a_managed_admin_that_cannot_add_the_extension_says_what_to_run(
    bare_cluster: None, tmp_path: Path
) -> None:
    """On a managed host the administrator cannot reach the database once bootstrap took its
    self-grants back, so the upgrade cannot add the extension itself: the run fails naming the
    two statements the operator runs once (phase 3 plan Gaps 14) and creates nothing else."""
    with admin() as c:
        c.execute(
            "CREATE ROLE t5_doadmin LOGIN PASSWORD 't5-doadmin-pw' NOSUPERUSER CREATEROLE "
            "CREATEDB REPLICATION BYPASSRLS"
        )
    offer_vector_to_managed_admin()
    admin_url = url_for("t5_doadmin", "t5-doadmin-pw", "postgres")
    secrets = tmp_path / "s"
    bootstrap(admin_url, secrets, database="t5_vector", operator_out=io.StringIO())
    with admin("t5_vector") as c:
        c.execute("DROP EXTENSION vector")
    with pytest.raises(BootstrapError, match="CREATE EXTENSION IF NOT EXISTS vector SCHEMA public"):
        bootstrap(admin_url, secrets, database="t5_vector", operator_out=io.StringIO())
    with admin("t5_vector") as c:
        c.execute("CREATE EXTENSION vector SCHEMA public")
    assert verify(admin_url, secrets, database="t5_vector") == []
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_vector")))


def test_phase_advance_refuses_a_phase_1_install_with_drift(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The control for the test above: the advance is accepted only when the missing phase 2
    roles are all that is wrong. One stray membership beside them, and the plain run refuses as
    any partial install is refused, creating none of the phase 2 roles."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_drift", phase=1, operator_out=io.StringIO())
    with admin() as c:
        c.execute("GRANT oaf_fleet TO oaf_app")
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_drift", operator_out=io.StringIO())
    assert not set(PHASE_2_ROLES) & set(_read_roles())
    with admin() as c:
        c.execute("REVOKE oaf_fleet FROM oaf_app")
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_drift")))


def test_phase_advance_refuses_a_revoked_phase_1_owner_grant(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The ADMIN OPTION half of the control (oaf-api#25 review): a phase 1 install also missing a
    grant ``oaf_owner`` held at phase 1 is drift, not the prior state this release upgrades. The
    owner set is short by more than the grants this release adds, so the plain run refuses."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_revoked", phase=1, operator_out=io.StringIO())
    with admin() as c:
        c.execute("REVOKE oaf_fleet FROM oaf_owner")
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_revoked", operator_out=io.StringIO())
    assert not set(PHASE_2_ROLES) & set(_read_roles())
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_revoked")))


# ------------------------------------------- upgrading the v0.7.3 install (glue release gate)

#: What an install bootstrapped by v0.7.3 (commit 0701666, the previous release) lacks next to one
#: this code bootstraps at phase 1, read off a real v0.7.3 bootstrap on Postgres 16: two roles that
#: oaf-api#29 moved from phase 2 to phase 1, and ``oaf_owner``'s ADMIN OPTION on those two and on
#: two older phase 1 owners that v0.7.3 did not yet grant it. Written out, not derived from the
#: manifest, so a change to the manifest cannot quietly change the install this test upgrades.
V0_7_3_LACKS_ROLES = ("m13_observability_link_audit", "m18_files_owner")
V0_7_3_LACKS_OWNER_ADMIN = ("m09_orchestrator_run_events_reader", "oaf_vault_link")


def _shape_as_v0_7_3() -> None:
    with admin() as c:
        for name in V0_7_3_LACKS_ROLES:
            c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))
        for name in V0_7_3_LACKS_OWNER_ADMIN:
            c.execute(sql.SQL("REVOKE {} FROM oaf_owner").format(sql.Identifier(name)))


def test_phase_1_roles_added_at_phase_2_are_the_v0_7_3_gap() -> None:
    """The manifest's set is exactly the two roles v0.7.3 never created, each pinned at phase 1
    and a NOLOGIN owner, and the advance grants ``oaf_owner`` ADMIN OPTION on each."""
    assert set(PHASE_1_ROLES_ADDED_AT_PHASE_2) == set(V0_7_3_LACKS_ROLES)
    by_name = {p.name: p for p in ROLES}
    for name in V0_7_3_LACKS_ROLES:
        assert by_name[name].phase == 1 and not by_name[name].login
    assert PHASE_1_ROLES_ADDED_AT_PHASE_2 <= OWNER_ADMIN_ADDED_AT_PHASE_2
    assert set(V0_7_3_LACKS_OWNER_ADMIN) <= OWNER_ADMIN_ADDED_AT_PHASE_2


@pytest.mark.parametrize("superuser", [True, False], ids=["superuser", "managed-admin"])
def test_plain_bootstrap_upgrades_a_v0_7_3_install(
    bare_cluster: None, tmp_path: Path, superuser: bool
) -> None:
    """The glue release gate's upgrade step: the first start of this release on an install from
    v0.7.3. That install lacks every phase 2 role and also two roles now pinned at phase 1. A plain
    bootstrap finishes it, and it then verifies exactly as a fresh install does."""
    admin_url = ADMIN_URL
    if not superuser:
        with admin() as c:
            c.execute(
                "CREATE ROLE t5_doadmin LOGIN PASSWORD 't5-doadmin-pw' NOSUPERUSER CREATEROLE "
                "CREATEDB REPLICATION BYPASSRLS"
            )
        offer_vector_to_managed_admin()
        admin_url = url_for("t5_doadmin", "t5-doadmin-pw", "postgres")
    secrets = tmp_path / "s"
    bootstrap(admin_url, secrets, database="t5_v073", phase=1, operator_out=io.StringIO())
    _shape_as_v0_7_3()
    before = _read_roles()
    assert not (set(PHASE_2_ROLES) | set(V0_7_3_LACKS_ROLES)) & set(before)
    result = bootstrap(admin_url, secrets, database="t5_v073", operator_out=io.StringIO())
    assert result.created and result.resumed
    assert _read_roles() == EXPECTED
    assert sorted(_grants_of("oaf_owner")) == sorted(OWNER_ADMIN_OPTIONS)
    if not superuser:
        held = _grants_of("t5_doadmin")
        assert all(g[1:] == (True, False, False) for g in held), held
    again = bootstrap(admin_url, secrets, database="t5_v073", operator_out=io.StringIO())
    assert not again.created
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_v073")))


def test_v0_7_3_upgrade_refuses_a_missing_older_phase_1_role(
    bare_cluster: None, tmp_path: Path
) -> None:
    """Control: the v0.7.3 shape plus a phase 1 role v0.7.3 did create, dropped. That role is not
    one this release adds, so the plain run refuses and creates nothing."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_v073_drift", phase=1, operator_out=io.StringIO())
    _shape_as_v0_7_3()
    with admin() as c:
        c.execute("DROP ROLE oaf_purge")
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_v073_drift", operator_out=io.StringIO())
    assert not (set(PHASE_2_ROLES) | set(V0_7_3_LACKS_ROLES)) & set(_read_roles())
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_v073_drift")))


def test_a_dropped_phase_1_role_on_an_advanced_install_is_drift(
    bare_cluster: None, tmp_path: Path
) -> None:
    """Control: an install already at this phase with ``m18_files_owner`` dropped. Unlike the
    v0.7.3 install it holds every phase 2 role, so the missing phase 1 role is damage and the
    plain run refuses instead of recreating it."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_dropped", operator_out=io.StringIO())
    with admin() as c:
        c.execute("DROP ROLE m18_files_owner")
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_dropped", operator_out=io.StringIO())
    assert "m18_files_owner" not in _read_roles()
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_dropped")))


def test_v0_7_3_upgrade_refuses_only_one_of_the_two_roles_missing(
    bare_cluster: None, tmp_path: Path
) -> None:
    """Control: every phase 2 role missing, but only one of the two roles v0.7.3 lacks. That is
    not the v0.7.3 shape (it created neither), so the plain run refuses and creates nothing."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_v073_half", phase=1, operator_out=io.StringIO())
    with admin() as c:
        c.execute("DROP ROLE m18_files_owner")
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_v073_half", operator_out=io.StringIO())
    assert not ({"m18_files_owner"} | set(PHASE_2_ROLES)) & set(_read_roles())
    assert "m13_observability_link_audit" in _read_roles()
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_v073_half")))


# --------------------------------------------------------- maintenance logins (oaf-api#402)


def _drop_maintenance_logins(
    database: str,
    secrets: Path,
    *,
    keep_files: bool = False,
    names: tuple[str, ...] = MAINTENANCE_LOGINS,
) -> None:
    """Put a bootstrapped install back where a release before oaf-api#402 left it: none of the
    added logins, no ``CONNECT`` for them, and (unless ``keep_files``) no password file. With
    ``names``, only those (the release between oaf-api#402 and oaf-triggers#24 lacks the
    trigger service's two)."""
    with admin() as c:
        for name in names:
            c.execute(
                sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(
                    sql.Identifier(database), sql.Identifier(name)
                )
            )
            c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))
    if not keep_files:
        for name in names:
            (secrets / f"{name}.password").unlink()


def _logs_in(name: str, secrets: Path, database: str) -> bool:
    password = (secrets / f"{name}.password").read_text()
    try:
        with psycopg.connect(url_for(name, password, database)) as conn:
            return conn.execute("SELECT current_user").fetchone() == (name,)
    except psycopg.OperationalError:
        return False


@pytest.mark.parametrize("superuser", [True, False], ids=["superuser", "managed-admin"])
def test_plain_bootstrap_adds_the_maintenance_logins_to_an_install_without_them(
    bare_cluster: None, tmp_path: Path, superuser: bool
) -> None:
    """Every start runs a plain bootstrap, so the first start of this release meets an install
    with none of the three logins. It adds them without ``--resume``: each role as pinned, its
    password file (0400) written first, ``CONNECT``, and a login that works with that file. No
    password reaches the operator's stream."""
    admin_url = ADMIN_URL
    if not superuser:
        with admin() as c:
            c.execute(
                "CREATE ROLE t5_doadmin LOGIN PASSWORD 't5-doadmin-pw' NOSUPERUSER CREATEROLE "
                "CREATEDB REPLICATION BYPASSRLS"
            )
        offer_vector_to_managed_admin()
        admin_url = url_for("t5_doadmin", "t5-doadmin-pw", "postgres")
    secrets = tmp_path / "s"
    bootstrap(admin_url, secrets, database="t5_logins", operator_out=io.StringIO())
    _drop_maintenance_logins("t5_logins", secrets)
    assert not set(MAINTENANCE_LOGINS) & set(_read_roles())
    out = io.StringIO()
    result = bootstrap(admin_url, secrets, database="t5_logins", operator_out=out)
    assert result.created and result.resumed
    assert set(result.password_files) == set(MAINTENANCE_LOGINS)
    assert _read_roles() == EXPECTED
    for name in MAINTENANCE_LOGINS:
        path = secrets / f"{name}.password"
        assert stat.S_IMODE(path.stat().st_mode) == 0o400
        assert path.read_text() not in out.getvalue()
        assert _logs_in(name, secrets, "t5_logins")
    if not superuser:
        held = _grants_of("t5_doadmin")
        assert all(g[1:] == (True, False, False) for g in held), held
    again = bootstrap(admin_url, secrets, database="t5_logins", operator_out=io.StringIO())
    assert not again.created
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_logins")))


def test_plain_bootstrap_finishes_a_login_upgrade_that_stopped_after_the_files(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The files are written before any role, so a run that stopped there leaves them on the
    volume and no role; the next plain run accepts that state and gives each role the password its
    file already holds."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_logins_files", operator_out=io.StringIO())
    held = {n: (secrets / f"{n}.password").read_text() for n in MAINTENANCE_LOGINS}
    _drop_maintenance_logins("t5_logins_files", secrets, keep_files=True)
    bootstrap(ADMIN_URL, secrets, database="t5_logins_files", operator_out=io.StringIO())
    for name, password in held.items():
        assert (secrets / f"{name}.password").read_text() == password
        assert _logs_in(name, secrets, "t5_logins_files")
    with admin() as c:
        c.execute(
            sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_logins_files"))
        )


@pytest.mark.parametrize("drift", ["stray-membership", "login-without-connect"])
def test_the_login_upgrade_refuses_an_install_with_drift(
    bare_cluster: None, tmp_path: Path, drift: str
) -> None:
    """The controls for the two tests above: the logins are added only when their absence is all
    that is wrong. A stray membership beside it, or one of the logins present and missing only
    ``CONNECT`` (a state no run of the upgrade leaves, since the role and the grant are one
    transaction), and the plain run refuses, adding nothing."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_logins_drift", operator_out=io.StringIO())
    _drop_maintenance_logins("t5_logins_drift", secrets)
    with admin() as c:
        if drift == "stray-membership":
            c.execute("GRANT oaf_fleet TO oaf_app")
        else:
            c.execute("CREATE ROLE oaf_runner_maintenance LOGIN")
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_logins_drift", operator_out=io.StringIO())
    present = set(_read_roles())
    assert not ({"oaf_files_maintenance", "oaf_orchestrator_consumers"} & present)
    assert not (secrets / "oaf_files_maintenance.password").exists()
    with admin() as c:
        if drift == "stray-membership":
            c.execute("REVOKE oaf_fleet FROM oaf_app")
        c.execute(
            sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_logins_drift"))
        )


def test_one_maintenance_login_dropped_after_deployment_is_refused(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The exact prior-release shape is all three missing. One dropped beside two that exist is a
    login removed after deployment; recreating it would bring it back without its grants, so the
    plain run refuses and adds nothing."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_one_login", operator_out=io.StringIO())
    with admin() as c:
        c.execute("REVOKE CONNECT ON DATABASE t5_one_login FROM oaf_runner_maintenance")
        c.execute("DROP ROLE oaf_runner_maintenance")
    (secrets / "oaf_runner_maintenance.password").unlink()
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_one_login", operator_out=io.StringIO())
    assert "oaf_runner_maintenance" not in _read_roles()
    assert not (secrets / "oaf_runner_maintenance.password").exists()
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_one_login")))


@pytest.mark.parametrize("superuser", [True, False], ids=["superuser", "managed-admin"])
@pytest.mark.parametrize(
    "added",
    [(*TRIGGERS_LOGINS, *ADMISSION_LOGINS), ADMISSION_LOGINS],
    ids=["before-the-trigger-logins", "before-the-admission-login"],
)
def test_plain_bootstrap_adds_the_trigger_logins_to_an_install_from_the_release_before(
    bare_cluster: None, tmp_path: Path, superuser: bool, added: tuple[str, ...]
) -> None:
    """oaf-triggers#24: an install from the release that had oaf-api#402's three logins and not the
    trigger service's two (nor oaf-api#460's admission login, which came later still); and one from
    the release that had the trigger logins and not the admission login. The first start of this
    release adds what is missing without ``--resume``, each with its 0400 password file and
    ``CONNECT``, logs in with that file, and leaves the logins that exist and their files exactly as
    they were."""
    admin_url = ADMIN_URL
    if not superuser:
        with admin() as c:
            c.execute(
                "CREATE ROLE t5_doadmin LOGIN PASSWORD 't5-doadmin-pw' NOSUPERUSER CREATEROLE "
                "CREATEDB REPLICATION BYPASSRLS"
            )
        offer_vector_to_managed_admin()
        admin_url = url_for("t5_doadmin", "t5-doadmin-pw", "postgres")
    secrets = tmp_path / "s"
    bootstrap(admin_url, secrets, database="t5_trg_logins", operator_out=io.StringIO())
    kept = {
        n: (secrets / f"{n}.password").read_text() for n in MAINTENANCE_LOGINS if n not in added
    }
    _drop_maintenance_logins("t5_trg_logins", secrets, names=added)
    assert not set(added) & set(_read_roles())
    out = io.StringIO()
    result = bootstrap(admin_url, secrets, database="t5_trg_logins", operator_out=out)
    assert result.created and result.resumed
    assert set(result.password_files) == set(added)
    assert _read_roles() == EXPECTED
    for name in added:
        path = secrets / f"{name}.password"
        assert stat.S_IMODE(path.stat().st_mode) == 0o400
        assert path.read_text() not in out.getvalue()
        assert _logs_in(name, secrets, "t5_trg_logins")
    for name, password in kept.items():
        assert (secrets / f"{name}.password").read_text() == password
        assert _logs_in(name, secrets, "t5_trg_logins")
    again = bootstrap(admin_url, secrets, database="t5_trg_logins", operator_out=io.StringIO())
    assert not again.created
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_trg_logins")))


@pytest.mark.parametrize(
    "dropped",
    [
        ("oaf_triggers_worker",),
        ("oaf_files_maintenance", "oaf_orchestrator_consumers", "oaf_runner_maintenance"),
        TRIGGERS_LOGINS,
    ],
    ids=["one-trigger-login", "earlier-set-beside-a-later-one", "trigger-set-beside-admission"],
)
def test_a_login_set_no_release_left_missing_is_refused(
    bare_cluster: None, tmp_path: Path, dropped: tuple[str, ...]
) -> None:
    """The controls for the test above: a release lacks a whole set and every set after it. One
    trigger login missing beside the other, or oaf-api#402's three missing while the trigger
    service's two exist, is no release's shape -- a login dropped after deployment -- so the plain
    run refuses and adds nothing."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_set_drift", operator_out=io.StringIO())
    _drop_maintenance_logins("t5_set_drift", secrets, names=dropped)
    with pytest.raises(BootstrapError, match="partial install"):
        bootstrap(ADMIN_URL, secrets, database="t5_set_drift", operator_out=io.StringIO())
    assert not set(dropped) & set(_read_roles())
    assert not any((secrets / f"{n}.password").exists() for n in dropped)
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_set_drift")))


@pytest.mark.parametrize("copied_from", ["oaf_app", "oaf_files_maintenance"])
def test_a_kept_password_file_that_repeats_another_logins_password_is_refused(
    bare_cluster: None, tmp_path: Path, copied_from: str
) -> None:
    """A file kept from a run that stopped after the files is reused as it is. One holding another
    login's password -- an existing service's, or another of the logins being added -- would give
    two logins one password, so the run refuses before creating any role, naming the files and
    never the value."""
    secrets = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets, database="t5_dup", operator_out=io.StringIO())
    _drop_maintenance_logins("t5_dup", secrets, keep_files=True)
    shared = (secrets / f"{copied_from}.password").read_text()
    target = secrets / "oaf_runner_maintenance.password"
    target.unlink()
    target.write_text(shared)
    target.chmod(0o400)
    with pytest.raises(BootstrapError, match="hold the same password") as refused:
        bootstrap(ADMIN_URL, secrets, database="t5_dup", operator_out=io.StringIO())
    assert shared not in str(refused.value)
    assert not set(MAINTENANCE_LOGINS) & set(_read_roles())
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier("t5_dup")))
