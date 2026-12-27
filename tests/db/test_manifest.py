# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The manifest and the migration text, read without a database."""

import re

import pytest

from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    DEFINERS,
    EMITTING_MODULES,
    M01_LINK_AND_BOUND_JOB,
    M01_SIGNUP,
    M09_CLAIM_TENANT,
    M09_ENGINE_DEFINERS,
    M09_LONG_LIVED,
    OAF_0001,
    OAF_0003,
    OAF_0012,
    OAF_ALERT_JOBS,
    OAF_EVENT_JOBS,
    OAF_FIRING_JOBS,
    OAF_JOB_KIND_MARKER,
    OAF_OAUTH_REFRESH_JOBS,
    OWNER,
    PURGE,
    PURGING_MODULES,
    ROLES,
    _pin,
)
from oaf_api.db.guard.migration_text import (
    MigrationTextError,
    expected_functions,
    module_scripts,
    parse_functions,
)
from oaf_api.db.migrations import MIGRATION_ORDER, MIGRATION_PACKAGES

ROUND_0 = {
    "oaf.current_tenant()",
    "oaf.current_installations()",
    "oaf.current_credential_kind()",
    "oaf.current_subject()",
    "oaf.current_credential_id()",
    "oaf.mint_session(uuid,text,uuid)",
    "oaf.mint_api_key(text)",
    "oaf.enqueue_job()",
    "oaf.dequeue_job()",
    "oaf.mint_delegation(text,uuid)",
    "oaf.buyer_health()",
    "oaf.verify_service_token(text)",
}
REPLACED_BY_0003 = {"oaf.dequeue_job()", "oaf.mint_delegation(text,uuid)"}
# And replaced again in place: oaf.mint_delegation mints 15 minutes (oaf-api#138, ruling S3).
REPLACED_BY_0012 = {"oaf.mint_delegation(text,uuid)"}
# And oaf.dequeue_job stops taking event jobs, which get their own dequeue (oaf-api#14).
REPLACED_BY_0020 = {"oaf.dequeue_job()"}
# And oaf.current_credential_kind takes a bound webhook_firing credential's row FOR SHARE when the
# scope is set, in M1's chain (oaf-api#27).
REPLACED_BY_M01_LINK = {"oaf.current_credential_kind()"}


def test_migration_order() -> None:
    assert MIGRATION_ORDER == (
        "oaf",
        "m01_identity",
        "m18_files",
        "m02_tenancy",
        "m03_vault",
        "m13_observability",
        "m04_providers",
        "m05_tools",
        "m06_agents",
        "m15_assistant",
        "m08_workflows",
        "m12_outside_doors",
        "m17_setup",
    )
    assert set(MIGRATION_PACKAGES) == set(MIGRATION_ORDER)


def test_oaf_baseline_defines_exactly_the_round_0_definers() -> None:
    parsed = expected_functions(OAF_0001)
    assert parsed is not None
    assert set(parsed) == ROUND_0
    # oaf/0003 replaces two of them (oaf-api#12 G1, G2); the guard reads those bodies there.
    replaced = expected_functions(OAF_0003)
    assert replaced is not None
    assert set(replaced) == REPLACED_BY_0003
    again = expected_functions(OAF_0012)
    assert again is not None
    assert set(again) & ROUND_0 == REPLACED_BY_0012
    latest = expected_functions(OAF_EVENT_JOBS)
    assert latest is not None
    assert set(latest) & ROUND_0 == REPLACED_BY_0020
    # oaf/0025 replaces it again: firing jobs have their own dequeue (oaf-api#421).
    firing = expected_functions(OAF_FIRING_JOBS)
    assert firing is not None
    assert set(firing) & ROUND_0 == REPLACED_BY_0020
    # oaf/0028 once more: OAuth refresh jobs are their own worker's (oaf-api#39).
    refresh = expected_functions(OAF_OAUTH_REFRESH_JOBS)
    assert refresh is not None
    assert set(refresh) & ROUND_0 == REPLACED_BY_0020
    # oaf/0030 once more: a plain job's credential names its job's kind (oaf-api#65).
    marked = expected_functions(OAF_JOB_KIND_MARKER)
    assert marked is not None
    assert set(marked) & ROUND_0 == REPLACED_BY_0020
    # oaf/0031 once more: alert jobs are their own dequeue's (oaf-api#64).
    alerting = expected_functions(OAF_ALERT_JOBS)
    assert alerting is not None
    assert set(alerting) & ROUND_0 == REPLACED_BY_0020
    linked = expected_functions(M01_LINK_AND_BOUND_JOB)
    assert linked is not None
    assert set(linked) & ROUND_0 == REPLACED_BY_M01_LINK
    pinned = {p.signature: (p.migration, p.replaces) for p in DEFINERS if p.signature in ROUND_0}
    assert pinned == {
        s: (OAF_0012, OAF_0003)
        if s in REPLACED_BY_0012
        else (OAF_ALERT_JOBS, OAF_JOB_KIND_MARKER)
        if s in REPLACED_BY_0020
        else (M01_LINK_AND_BOUND_JOB, OAF_0001)
        if s in REPLACED_BY_M01_LINK
        else (OAF_0003 if s in REPLACED_BY_0003 else OAF_0001, None)
        for s in ROUND_0
    }
    for signature in REPLACED_BY_0012:
        fn = again[signature]
        assert fn.security_definer and fn.language == "plpgsql", signature
        assert fn.proconfig == "search_path=pg_catalog", signature
    for pin in DEFINERS:
        if pin.migration in (OAF_0001, OAF_0003):
            fn = (replaced if pin.migration == OAF_0003 else parsed)[pin.signature]
            assert fn.security_definer and fn.language == "plpgsql", pin.signature
            assert fn.proconfig == pin.proconfig == "search_path=pg_catalog", pin.signature
            assert fn.volatility == pin.volatility, pin.signature
            assert pin.phase == 1


def test_round_0_exceptions_are_pinned_at_phase_1() -> None:
    pins = {p.signature: p for p in DEFINERS}
    assert pins["oaf.enqueue_job()"].phase == 1
    assert pins["oaf.buyer_health()"].phase == 1
    assert pins["oaf.buyer_health()"].owner == "oaf_fleet"


def test_every_purge_tenant_rows_is_owned_by_the_purge_owner() -> None:
    """Every module's purge definer, in every phase, is owned by a role that sees the rows.

    The tenant tables are FORCE row-level security and owned by ``oaf_owner``, which is not
    BYPASSRLS, and the maintenance call carries no tenant credential. A purge definer owned by
    ``oaf_owner`` deletes nothing and reports success (oaf-api#109). So no module may fall back
    to it: a module added to PURGING_MODULES gets the purge owner without anybody remembering to
    list it, including the later-phase modules no migration here has created yet.
    """
    pins = {p.signature: p for p in DEFINERS}
    roles = {r.name: r for r in ROLES}
    assert roles[PURGE].bypassrls is True
    assert roles[OWNER].bypassrls is False
    wrong = {
        module: pins[f"{module}.purge_tenant_rows(uuid)"].owner
        for module in PURGING_MODULES
        if pins[f"{module}.purge_tenant_rows(uuid)"].owner != PURGE
    }
    assert wrong == {}
    # The phase-2-and-later modules are the ones a per-module list would forget.
    assert any(phase > CURRENT_PHASE for phase in PURGING_MODULES.values())


def test_list_a_is_pinned_whole() -> None:
    sigs = {p.signature for p in DEFINERS}
    assert len(sigs) == len(DEFINERS)  # no signature twice
    for module in PURGING_MODULES:
        assert f"{module}.purge_tenant_rows(uuid)" in sigs
    assert len(PURGING_MODULES) == 14
    assert len(EMITTING_MODULES) == 14
    for module in EMITTING_MODULES:
        assert f"{module}.read_outbox(bigint,integer)" in sigs
        assert f"{module}.enqueue_event_job(uuid,text)" in sigs
    # A sample across the list, including the later phases that must be absent now.
    for sig, phase in [
        ("oaf.claim_run()", 1),
        ("oaf.enqueue_due_waits()", 1),
        ("m09_orchestrator.read_run_events(bigint,integer)", 2),
        ("oaf.redeem_file_link(uuid,text)", 2),
        ("oaf.mint_file_link_credential(uuid,uuid,uuid,uuid,text,timestamp with time zone)", 2),
        ("m03_vault.dequeue_tenant_key_job()", 1),
        ("oaf.publish_catalogue_entry(uuid)", 5),
        ("oaf.assign_remote_job(uuid)", 6),
        ("oaf.read_installation_secret(uuid)", 1),
    ]:
        assert next(p.phase for p in DEFINERS if p.signature == sig) == phase, sig


def test_every_pinned_role_is_in_the_roster_by_the_pins_phase() -> None:
    """A role a pin names exists by the pin's phase -- except a grantee a **later** revision adds
    (``granted_later``), which must exist by the phase of the release that ships that revision:
    bootstrap creates the roster up to ``CURRENT_PHASE`` before any migration runs, so a phase 2
    role can be granted EXECUTE on a phase 1 definer by a revision this release ships (A78 to
    ``m10_runner_definer``, m02_tenancy/0022, oaf-runner#3). The owner and the first grantees are
    still held to the pin's own phase."""
    roles = {r.name: r for r in ROLES}
    for pin in DEFINERS:
        later = {role for role, _ in pin.granted_later}
        for name in {pin.owner, *pin.executable_by}:
            assert name in roles, (pin.signature, name)
            bound = CURRENT_PHASE if name in later else pin.phase
            assert roles[name].phase <= bound, (pin.signature, name)


def test_no_owner_is_an_application_login() -> None:
    applications = {
        "oaf_app",
        "oaf_worker",
        "oaf_auth",
        "oaf_vault_service",
        "oaf_notify",
        "oaf_files",
        "oaf_maint",
    }
    assert not any(p.owner in applications for p in DEFINERS)


def test_current_phase_is_2() -> None:
    # Raised by oaf-api#25 with the landing rule that makes it safe (PHASE_HEADS).
    assert CURRENT_PHASE == 2


def test_signature_normalisation() -> None:
    text = '''X = """CREATE OR REPLACE FUNCTION oaf.f(p_a timestamptz, b int[], OUT c text,
p_d text DEFAULT 'x') RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $body$
BEGIN RETURN NULL; END
$body$"""'''
    parsed = parse_functions(text, "test")
    assert list(parsed) == ["oaf.f(timestamp with time zone,integer[],text)"]
    assert parsed["oaf.f(timestamp with time zone,integer[],text)"].body == (
        "\nBEGIN RETURN NULL; END\n"
    )


@pytest.mark.parametrize(
    "definition",
    [
        # no SET search_path
        "CREATE FUNCTION oaf.f() RETURNS int LANGUAGE plpgsql STABLE SECURITY DEFINER "
        "AS $$ BEGIN RETURN 1; END $$",
        # unqualified name
        "CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql STABLE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN 1; END $$",
        # an argument type the reader does not know
        "CREATE FUNCTION oaf.f(p money) RETURNS int LANGUAGE plpgsql STABLE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN 1; END $$",
    ],
    ids=["no-search-path", "unqualified", "unknown-type"],
)
def test_unreadable_definition_is_refused_not_skipped(definition: str) -> None:
    with pytest.raises(MigrationTextError):
        parse_functions(f"X = {definition!r}", "test")


def test_migration_text_never_names_a_module_schema() -> None:
    path = __import__("oaf_api.db.migrations.oaf", fromlist=["x"]).__path__[0]
    from pathlib import Path

    for f in Path(path).rglob("*.py"):
        assert not re.search(r"\bm\d{2}_", f.read_text()), f


def test_a_later_grant_is_owed_only_once_its_revision_has_run() -> None:
    """``granted_later``: that grantee is not owed until its revision is done, and only it."""
    pin = next(p for p in DEFINERS if p.signature == "m01_identity.write_membership_events(uuid)")
    assert pin.granted_later == (("oaf_invitation_accept", M01_SIGNUP),)
    assert pin.grantees_due(lambda rev: True) == pin.executable_by
    assert pin.grantees_due(lambda rev: rev != M01_SIGNUP) == pin.executable_by - {
        "oaf_invitation_accept"
    }


def test_a20_is_owed_the_body_its_database_has_reached() -> None:
    """oaf-orchestrator#30: an install still at M9's 0004h owes 0003n's body, one at 0004i the new
    one, and the callers are the same two logins at both."""
    pin = next(p for p in DEFINERS if p.signature == "oaf.claim_is_current(uuid,bigint)")
    order = [M09_ENGINE_DEFINERS, M09_LONG_LIVED, M09_CLAIM_TENANT]
    for n, expected in enumerate(order, start=1):
        assert pin.due_migration(lambda rev, n=n: rev in order[:n]) == expected
    assert pin.executable_by == {"oaf_app", "oaf_worker"}
    assert pin.granted_later == ()


def test_a_later_grant_must_name_a_pinned_grantee() -> None:
    with pytest.raises(ValueError, match="not in executable_by"):
        _pin("oaf.x()", "oaf_owner", {"oaf_app"}, "v", 1, OAF_0001, granted_later={"oaf_auth": "a"})


def test_every_later_grant_is_a_later_revision_of_the_same_chain() -> None:
    """Its revision exists, is in the chain that creates the function, and comes after it.

    A later grant in a different chain, or at or before the function's own revision, would make
    ``grantees_due`` excuse a grant at passes where it is genuinely owed.

    One exception: a function replaced in place may be granted at the replacing revision itself
    (oaf-orchestrator#44's 0003f, oaf-runner#56's 0004 grant the new body to a new login). Before
    that revision runs the function is owed as the body it replaces, which nobody granted to that
    login, so the grant must then come after ``replaces`` in the same chain.
    The other exception: a grant made **before** the in-place replacement, to the body it replaces
    (M13's purge, granted to the files-maintenance login at ``0006`` and replaced at
    ``0008_alerts``, oaf-api#37). ``CREATE OR REPLACE`` keeps the grant, so it comes after
    ``replaces``, which is what the grant is checked against when it precedes ``migration`` --
    or after one of ``replaces_earlier`` when the function was replaced more than once since
    (M9's purge, granted to the files-maintenance login at 0003f and replaced at 0003l and again
    at 0003n, oaf-orchestrator#7).
    """
    seen = 0
    for pin in DEFINERS:
        for _, later in pin.granted_later:
            seen += 1
            own = pin.replaces if (later == pin.migration and pin.replaces) else pin.migration
            module, _, created = own.partition("/")
            later_module, _, revision = later.partition("/")
            assert later_module == module, (pin.signature, later)
            scripts = module_scripts(module)
            assert scripts is not None and revision in scripts.revisions, later
            ancestors: set[str] = set()
            stack = list(scripts.revisions[revision][1])
            while stack:
                rev = stack.pop()
                if rev not in ancestors:
                    ancestors.add(rev)
                    stack.extend(scripts.revisions[rev][1])
            if created not in ancestors and pin.replaces and later != pin.migration:
                # Granted to a body a later revision replaced: ``replaces``, or one of the bodies
                # before it when the function was replaced more than once after the grant.
                earlier = [r.partition("/")[2] for r in (pin.replaces, *pin.replaces_earlier)]
                created = next((r for r in earlier if r in ancestors), earlier[0])
            assert created in ancestors, f"{later} does not come after {pin.migration}"
    assert seen >= 1  # the check ran over something
