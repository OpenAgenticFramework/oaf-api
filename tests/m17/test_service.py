# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresSetup`` over a real database: the reads the routes serve, and the error boundary.

The routes are driven in ``test_routes.py``; this is the service's own surface -- what
``get_install_checks`` composes, what the origins answer before anything is recorded, and what a
database fault that is **not** a declared refusal turns into.
"""

import hashlib
import uuid
from datetime import UTC, datetime

import pytest
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.m17_setup.service import (
    UPGRADE_CHECK_PROBLEM_CODES,
    setup_token_hash,
    upgrade_check_problems,
)
from tests.m17.harness import API_ORIGIN, LINK, UI_ORIGIN, World


async def test_a_link_is_hashed_exactly_as_it_was_printed() -> None:
    """One place decides what is hashed, so no caller can hash it differently -- and nothing is
    trimmed or case-folded on the way, because the link is compared as a bearer value."""
    link = SecretStr("planted-setup-link-1")
    assert setup_token_hash(link) == hashlib.sha256(b"planted-setup-link-1").hexdigest()
    assert setup_token_hash(SecretStr(" planted-setup-link-1")) != setup_token_hash(link)
    assert setup_token_hash(SecretStr("PLANTED-SETUP-LINK-1")) != setup_token_hash(link)


async def test_the_origins_answer_the_deployment_until_something_is_recorded(
    world: World,
) -> None:
    """Contract open question 6: an install that has recorded nothing still has to answer, because
    CORS needs a UI origin before the first admin can be created. ``recorded`` is how a caller
    tells the two apart."""
    before = await world.setup.recorded_origins()
    assert before.recorded is False
    assert before.origins.api_public_origin == "http://localhost:8000"
    assert before.origins.ui_origins == ["http://localhost:5173"]
    assert before.origins.warnings == ["not_https"]
    await world.setup.write_origins(API_ORIGIN, [UI_ORIGIN], ctx=world.operator())
    after = await world.setup.recorded_origins()
    assert after.recorded is True
    assert (after.origins.api_public_origin, after.origins.ui_origins) == (
        API_ORIGIN,
        [UI_ORIGIN],
    )
    assert after.origins.warnings == []


async def test_the_install_checks_are_the_two_from_the_database_and_the_two_from_the_origins(
    world: World,
) -> None:
    """A53 answers what its own schema can know; the service adds what the recorded origins imply,
    from the one classifier M1 and M12 read. Both halves, and the message key of each."""
    fresh = await world.setup.get_install_checks()
    # Nothing recorded: the deployment's own layout is plain HTTP and same-site.
    assert [c.code for c in fresh] == ["setup_unfinished", "not_https"]
    assert [c.message_key for c in fresh] == [
        "install_check.setup_unfinished",
        "install_check.not_https",
    ]
    await world.setup.write_origins(
        "https://api.example.com", ["https://ui.example.org"], ctx=world.operator()
    )
    world.record_maintenance("backup", "failed")
    with_warnings = await world.setup.get_install_checks()
    assert [c.code for c in with_warnings] == [
        "last_backup_failed",
        "setup_unfinished",
        "cross_site",
    ]
    # Finished setup, a good backup and a same-site HTTPS layout: no standing warning at all.
    await world.setup.write_origins(
        "https://api.example.com", ["https://ui.example.com"], ctx=world.operator()
    )
    world.record_maintenance("backup", "ok")
    await world.through_step(6)
    await world.setup.record_step("done", 7, ctx=world.operator())
    assert await world.setup.get_install_checks() == []


async def test_a_database_fault_that_is_not_a_refusal_carries_none_of_the_statement(
    world: World,
) -> None:
    """Invariant: a definer's declared refusal keeps its code; **any other** database error is a
    500 that carries nothing of the failed statement.

    The reason is the parameters. A statement of this module binds the sha256 of a setup link, and
    on the operator paths the credential hash the scope was set from; a chained database exception
    carries both, into whatever formats the traceback. Driven by removing a definer, which is the
    cheapest real fault: the call reaches the database and fails for a reason that is not a
    refusal.
    """
    world.issue_link()
    world.su.execute("DROP FUNCTION oaf.record_setup_step(text, integer, text)")
    world.su.commit()
    with pytest.raises(ApiError) as caught:
        await world.setup.record_step("done", 1, token=LINK)
    assert (caught.value.code, caught.value.status) == ("platform.internal", 500)
    # Nothing of the statement, and nothing of what it was called with, in the error or its chain.
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    text = f"{caught.value!r} {caught.value}"
    assert setup_token_hash(LINK) not in text
    assert "record_setup_step" not in text


# ------------------------------------------------------------- the last upgrade check's problems


def _closed(result: str, report: dict[str, object]) -> dict[str, object]:
    """One ``maintenance_records`` row as A54 hands it over: a check that ran and closed."""
    return {
        "id": uuid.uuid4(),
        "kind": "upgrade_check",
        "from_version": "0.2.0",
        "to_version": "0.3.0",
        "started_at": datetime(2026, 11, 15, 9, 0, tzinfo=UTC),
        "finished_at": datetime(2026, 11, 15, 9, 20, tzinfo=UTC),
        "result": result,
        "report": report,
    }


#: What ``upgrade-check`` writes into the report of a run that passed (``commands/upgrade.py``).
PASSING_REPORT: dict[str, object] = {
    "to_version": "0.3.0",
    "from_version": "0.2.0",
    "durations": {"backup_seconds": 1.5, "restore_seconds": 2.0, "migrate_seconds": 3.0},
    "space": {"database_bytes": 100, "free_bytes": 1000, "required_bytes": 120},
    "modules": [{"module": "oaf", "ok": True}],
    "failure": None,
    "guard_findings": [],
    "module_edge_findings": [],
    "scratch_dropped": True,
    "summary": "the new release migrates the restored backup cleanly",
    "result": "ok",
}

#: ``(result, report, [(code, params)])`` -- one row per way a check can fail, each report written
#: as ``commands/upgrade.py`` writes it. Read twice: by the case below, and by the completeness
#: test at the end of the file, which is why it is a table and not eight decorator arguments.
FAILURE_CASES: tuple[tuple[str, dict[str, object], list[tuple[str, dict[str, str]]]], ...] = (
    # The roles check, which refuses before anything is written: one problem per finding.
    (
        "failed",
        {"role_findings": ["oaf_runner is missing", "oaf_app may log in"]},
        [
            ("roles_not_this_release", {"finding": "oaf_runner is missing"}),
            ("roles_not_this_release", {"finding": "oaf_app may log in"}),
        ],
    ),
    # Short of the margin: the three numbers an operator needs to free the right amount.
    (
        "failed",
        {"space": {"database_bytes": 100, "free_bytes": 50, "required_bytes": 120}},
        [
            (
                "insufficient_space",
                {"free_bytes": "50", "database_bytes": "100", "required_bytes": "120"},
            )
        ],
    ),
    # The probe could not answer, which is a refusal and never "enough": no ``free_bytes``.
    (
        "failed",
        {"space": {"database_bytes": 100, "required_bytes": 120}},
        [("free_space_unknown", {"database_bytes": "100", "required_bytes": "120"})],
    ),
    # The migrate step itself failed, at a named module.
    (
        "failed",
        {"failure": {"step": "upgrade", "module": "m03_vault"}, "guard_findings": []},
        [("migrate_failed", {"step": "upgrade", "module": "m03_vault"})],
    ),
    # The dry-run program's own refusals, which name a step and no module: ``static`` (the
    # migrate step refusing before it ran anything) and ``report`` (a report that was not whole).
    # The empty ``module`` is left out rather than interpolated as a blank.
    (
        "failed",
        {"failure": {"step": "static", "detail": "a revision is not reachable"}},
        [("migrate_failed", {"step": "static"})],
    ),
    (
        "failed",
        {"failure": {"step": "report", "exit": 1, "detail": "unreadable report line"}},
        [("migrate_failed", {"step": "report"})],
    ),
    # ``step: "checks"`` is the guard and the module-edge check **failing to run at all**, which
    # is neither the guard finding something nor the migrate step failing. Its own code, so an
    # operator is not sent to the wrong place: the dry run proves nothing either way.
    (
        "failed",
        {"failure": {"step": "checks", "detail": "OperationalError: server closed the connection"}},
        [("checks_did_not_run", {})],
    ),
    # The guard failed after a module applied: its own code, and every finding named.
    (
        "failed",
        {
            "failure": {"step": "guard", "module": "m01_identity"},
            "guard_findings": ["m99_planted.unpinned is not pinned"],
            "module_edge_findings": ["m99_planted.unpinned -> oaf.tenants"],
        },
        [
            ("guard_failed", {"module": "m01_identity"}),
            ("guard_finding", {"finding": "m99_planted.unpinned is not pinned"}),
            ("module_edge_finding", {"finding": "m99_planted.unpinned -> oaf.tenants"}),
        ],
    ),
    # A copy the command could not drop is on the volume until somebody drops it by hand.
    (
        "failed",
        {"scratch_dropped": False, "scratch_database": "oaf_dryrun_20261115t090000"},
        [("scratch_database_left_behind", {"database": "oaf_dryrun_20261115t090000"})],
    ),
    # SIGTERM while the check ran. The row closes as interrupted rather than staying open.
    ("interrupted", {"summary": "interrupted"}, [("interrupted", {})]),
    # Killed outright, so the shielded closing write never ran: no result to read at all.
    (
        "",  # replaced below; the row's ``result`` and ``finished_at`` are both null
        {},
        [("not_finished", {})],
    ),
    # **The backstop, and it is not only for drift.** ``BackupError`` and ``RestoreError`` escape
    # ``upgrade_check``'s inner handlers, so a failed ``pg_dump`` -- one of the likeliest ways a
    # real check ends -- closes the row ``failed`` with no ``summary`` and no ``failure`` at all.
    # This is that report, written as the command leaves it.
    (
        "failed",
        {
            "to_version": "0.3.0",
            "from_version": "0.2.0",
            "durations": {},
            "scratch_database": "oaf_dryrun_20261115t090000",
            "leftovers_dropped": [],
            "leftovers_in_use": [],
            "role_findings": [],
            "space": {"database_bytes": 100, "free_bytes": 1000, "required_bytes": 120},
        },
        [("failed", {})],
    ),
    # And the same code for a failure that did name itself but that nothing here maps.
    (
        "failed",
        {"summary": "something nobody mapped", "durations": {}},
        [("failed", {"summary": "something nobody mapped"})],
    ),
)


def test_a_check_that_passed_names_no_problem_at_all() -> None:
    """The negative control for every case below: on this report the derivation must be silent, or
    a problem list that is never empty would say nothing about a failure."""
    assert upgrade_check_problems(_closed("ok", PASSING_REPORT)) == []


@pytest.mark.parametrize(("result", "report", "expected"), FAILURE_CASES)
def test_each_way_a_check_can_fail_is_named_as_its_own_problem(
    result: str, report: dict[str, object], expected: list[tuple[str, dict[str, str]]]
) -> None:
    row = _closed(result, report)
    if not result:
        row |= {"result": None, "finished_at": None}
    problems = upgrade_check_problems(row)
    assert [(p["code"], p["params"]) for p in problems] == expected
    # Every problem carries the catalogue key the UI renders it from, derived from the code.
    assert [p["message_key"] for p in problems] == [f"upgrade_check.{code}" for code, _ in expected]


def test_a_half_written_row_is_read_from_whichever_half_is_missing() -> None:
    """``finished_at`` and ``result`` are written by one statement and the table's CHECK ties them
    together, so a row carrying one without the other cannot be stored. The derivation answers
    from either half anyway -- it is handed a mapping, not a row, and the one thing it must not do
    with a record it cannot read is fall through to "no problems"."""
    for missing in ({"finished_at": None}, {"result": None}, {"finished_at": None, "result": None}):
        row = _closed("ok", PASSING_REPORT) | missing
        assert [p["code"] for p in upgrade_check_problems(row)] == ["not_finished"], missing


def test_a_report_that_is_not_an_object_is_read_as_no_report_rather_than_crashing() -> None:
    """``report`` is a jsonb column; a row written by hand, or by an older release, can hold
    anything. The read answers the failure it can see instead of a 500."""
    for shape in (None, ["a list"], "text"):
        row = _closed("failed", shape)  # type: ignore[arg-type]
        assert [p["code"] for p in upgrade_check_problems(row)] == ["failed"], shape


def test_the_declared_problem_codes_are_exactly_the_ones_the_cases_reach() -> None:
    """``UPGRADE_CHECK_PROBLEM_CODES`` is what the UI builds its catalogue from, so a code in the
    list that no case reaches is an entry nobody will notice has gone stale, and a code the cases
    reach that the list does not name would reach a client as a key nothing can render.

    The codes are taken from the table rather than accumulated as the cases run: a set filled by
    other tests would answer differently under ``-k``, under a reordering, or split across
    workers. **What this cannot catch, and the limit is worth knowing:** an ``add()`` on a report
    shape no row above covers is invisible here, because this compares the constant against the
    table and the case above compares the table against the implementation. The chain holds for
    every shape in the table and says nothing about one that is not. Adding a branch means adding
    a row.
    """
    # And no case expects silence: "a check that did not pass always names at least one problem"
    # is what ``LastUpgradeCheck`` tells a client, and the backstop case above is what holds for
    # the failures nothing here anticipated.
    assert all(expected for _, _, expected in FAILURE_CASES)
    reached = {code for _, _, expected in FAILURE_CASES for code, _ in expected}
    assert reached == set(UPGRADE_CHECK_PROBLEM_CODES), {
        "emitted but not declared": sorted(reached - set(UPGRADE_CHECK_PROBLEM_CODES)),
        "declared but unreachable": sorted(set(UPGRADE_CHECK_PROBLEM_CODES) - reached),
    }


#: A password no field of a real report would hold by chance, in each spelling a quoted error
#: could carry it: inside a connection URL, as libpq's keyword pair, and as an environment line.
LEAKED = "Planted-Pw-7f3c"
LEAKY_TEXTS = (
    f"pg_dump: error: connection to postgresql://oaf_owner:{LEAKED}@db:5432/oaf failed",
    f"could not connect: host=db user=oaf_owner password={LEAKED} dbname=oaf",
    f"PGPASSWORD={LEAKED} psql exited 2",
    f"postgresql+psycopg://oaf_owner:{LEAKED}@db/oaf?sslmode=require",
)


@pytest.mark.parametrize("leaky", LEAKY_TEXTS)
def test_no_free_text_field_carries_a_password_out_of_a_report(leaky: str) -> None:
    """The current command writes no secret into a report, but an older release or a record
    written by hand could quote one, and every interpolation is copied out of that free text.
    Each field that carries text is planted, and the rest of the sentence must survive -- an
    answer emptied of everything would pass the first assertion and tell the operator nothing."""
    report: dict[str, object] = {
        "summary": leaky,
        "role_findings": [leaky],
        "guard_findings": [leaky],
        "module_edge_findings": [leaky],
        "failure": {"step": leaky, "module": leaky},
        "scratch_dropped": False,
        "scratch_database": leaky,
    }
    for row in (_closed("failed", report), _closed("failed", {"summary": leaky})):
        problems = upgrade_check_problems(row)
        values = [value for p in problems for value in p["params"].values()]
        assert values, problems
        assert not [value for value in values if LEAKED in value], problems
        assert all("oaf_owner" in value or "psql exited" in value for value in values), values
