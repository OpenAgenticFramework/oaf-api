# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin upgrade-check`` (oaf-api#135, contract M17 section 2b; ADR 0010 point 8).

**What is here runs anywhere**: the command's own decisions, with its database calls replaced, and
the two halves' boundaries -- what crosses into the target image's container, and what the host
accepts back. The same flow against a real Postgres, with the real dry-run program migrating a real
scratch database, is ``tests/m17/test_upgrade_check_db.py``.

**The four install tests oaf-api#135 names are not here.** They drive the command from the host
against a compose install, which needs the harness oaf-api#333 builds (the install's network,
secrets volume and Postgres container, discovered rather than guessed). They are absent rather than
stubbed for the reason #134 gave: ``install.yml`` selects ``-m install`` across this directory, and
a marked body that raises would turn the shared install job red for every other lane.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from oaf_api.m17_setup.commands import dryrun_migrate, oaf_admin, upgrade
from oaf_api.m17_setup.commands.backup import BackupResult
from oaf_api.m17_setup.commands.upgrade import (
    DockerMigrate,
    DryRunReport,
    FreeSpaceUnknown,
    UpgradeCheckError,
    UpgradeCheckRefused,
    checked_version,
    host_free_bytes,
    parse_df,
    scratch_name,
    upgrade_check,
)
from oaf_api.m17_setup.commands.workflow_checks import WorkflowsChecked

NOW = datetime(2026, 11, 14, 12, 30, 45, tzinfo=UTC)
RUN = "0123abcd"
SCRATCH = f"oaf_dryrun_20261114123045_{RUN}"
CONNINFO = "host=db.example port=5432 dbname=oaf user=oaf_maint password=s3cret"


# --- what crosses into the target image's container ---------------------------------------------


def _docker() -> DockerMigrate:
    return DockerMigrate(
        image="oaf-smoke-api:next-good", network="oaf-net", secrets_volume="oaf-secrets"
    )


def test_the_container_gets_names_and_one_mounted_file_and_no_credential() -> None:
    """ADR 0010 point 7a: no credential in an argument or an environment variable of a container.

    Both are in the daemon's record of it. The migrate login's password reaches the container only
    as the one file the install's own migrate step reads, mounted by subpath and read-only.
    """
    argv = _docker().argv("oaf_dryrun_20261114123045", "oaf-upgrade-check-x")
    envs = [argv[i + 1] for i, word in enumerate(argv) if word in ("--env", "-e")]
    assert sorted(e.split("=", 1)[0] for e in envs) == [
        "OAF_DATABASE_HOST",
        "OAF_DATABASE_PORT",
        "OAF_DRYRUN_DATABASE",
    ]
    mounts = [argv[i + 1] for i, word in enumerate(argv) if word in ("--mount", "-v", "--volume")]
    assert mounts == [
        "type=volume,src=oaf-secrets,dst=/run/oaf/secrets/oaf_owner.password,"
        "volume-subpath=oaf_owner.password,readonly"
    ]
    assert not any("password=" in word.lower() or "PGPASSWORD" in word for word in argv)
    assert argv[argv.index("oaf-smoke-api:next-good") :] == [
        "oaf-smoke-api:next-good",
        "python",
        "-m",
        "oaf_api.m17_setup.commands.dryrun_migrate",
    ]


def test_the_container_refuses_a_database_that_is_not_a_scratch_copy() -> None:
    with pytest.raises(UpgradeCheckError, match="not a scratch database"):
        _docker().argv("oaf", "n")


def test_the_dry_run_program_refuses_any_target_but_a_scratch_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The program migrates for real, so the live database is the one name it must refuse.

    Checked on both sides: the host builds only scratch names, and the program in the image
    refuses anything else, so a mistyped flag cannot reach production through either.
    """
    pw = tmp_path / "pw"
    pw.write_text("x")
    monkeypatch.setenv(dryrun_migrate.PASSWORD_FILE_ENV, str(pw))
    for name in ("oaf", "", "oaf_dryrun_", "oaf_dryrunx"):
        monkeypatch.setenv(dryrun_migrate.DATABASE_ENV, name)
        with pytest.raises(dryrun_migrate.DryRunRefused):
            dryrun_migrate._target()
    # The control: a scratch name with a readable password file is accepted.
    monkeypatch.setenv(dryrun_migrate.DATABASE_ENV, "oaf_dryrun_20261114123045")
    assert dryrun_migrate._target()[0] == "oaf_dryrun_20261114123045"


def test_the_dry_run_program_refuses_an_empty_password_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pw = tmp_path / "pw"
    pw.write_text("\n")
    monkeypatch.setenv(dryrun_migrate.PASSWORD_FILE_ENV, str(pw))
    monkeypatch.setenv(dryrun_migrate.DATABASE_ENV, "oaf_dryrun_1")
    with pytest.raises(dryrun_migrate.DryRunRefused, match="empty"):
        dryrun_migrate._target()


#: A password holding every character a URL or a pgpass file treats specially.
AWKWARD = "p@ss:w/rd%2B+ x\\y"


def test_scrub_removes_the_password_in_every_spelling() -> None:
    """The report reaches ``maintenance_records``, which the API serves to the operator.

    A URL percent-encodes the password (two ways, depending on who built it), and a pgpass line
    backslash-escapes it; each spelling is a leak if it survives.
    """
    from urllib.parse import quote, quote_plus

    forms = [AWKWARD, quote(AWKWARD), quote(AWKWARD, safe=""), quote_plus(AWKWARD)]
    forms.append(dryrun_migrate.pgpass_escape(AWKWARD))
    leaked = " | ".join(f"postgresql://oaf_owner:{f}@postgres/oaf_dryrun_1" for f in forms)
    scrubbed = dryrun_migrate.scrub(leaked, AWKWARD)
    for form in forms:
        assert form not in scrubbed, form
    assert len(dryrun_migrate.scrub("x" * 10_000, "pw")) == dryrun_migrate.STDERR_KEEP


def test_the_password_reaches_libpq_through_a_file_and_never_a_url(tmp_path: Path) -> None:
    """The first line of defence: no URL the program builds carries the password at all."""
    url = dryrun_migrate._url("oaf_dryrun_1", "postgres", "5432")
    assert url == "postgresql+psycopg://oaf_owner@postgres:5432/oaf_dryrun_1"
    path = dryrun_migrate.write_pgpass(tmp_path, AWKWARD)
    assert path.stat().st_mode & 0o777 == 0o600
    # libpq's rule: backslash and colon escaped, so the colon in the password is not a separator.
    assert path.read_text() == "*:*:*:oaf_owner:p@ss\\:w/rd%2B+ x\\\\y\n"
    with pytest.raises(FileExistsError):
        dryrun_migrate.write_pgpass(tmp_path, "again")


# --- what the host accepts back -----------------------------------------------------------------


def test_no_report_line_is_a_failure_never_a_pass() -> None:
    """A container that died before reporting must not read as a clean dry run."""
    dry = DryRunReport.from_output("", exit_code=125, stderr="no such image", seconds=1.0)
    assert dry.failure is not None and dry.failure["step"] == "report"
    assert upgrade._verdict(dry)[0] == "upgrade.dry_run_failed"


def test_an_unreadable_report_line_is_a_failure() -> None:
    out = dryrun_migrate.REPORT_MARKER + "{not json"
    dry = DryRunReport.from_output(out, exit_code=0, stderr="", seconds=1.0)
    assert upgrade._verdict(dry)[0] == "upgrade.dry_run_failed"


def test_a_guard_failure_inside_the_migrate_step_is_reported_as_the_guard() -> None:
    """The guard runs in ``oaf-migrate`` after a module commits; the program says ``guard``."""
    body = {"failure": {"step": "guard", "module": "oaf", "detail": "coverage guard after oaf"}}
    dry = DryRunReport.from_output(
        dryrun_migrate.REPORT_MARKER + json.dumps(body), exit_code=0, stderr="", seconds=1.0
    )
    assert upgrade._verdict(dry)[0] == "upgrade.guard_failed"
    body["failure"]["step"] = "migrate"
    dry = DryRunReport.from_output(
        dryrun_migrate.REPORT_MARKER + json.dumps(body), exit_code=0, stderr="", seconds=1.0
    )
    assert upgrade._verdict(dry)[0] == "upgrade.dry_run_failed"


def _whole() -> dict[str, Any]:
    """Every field the program writes on a clean run, with the types it writes them."""
    return {
        "modules": [{"module": "oaf", "ok": True}, {"module": "m17_setup", "ok": True}],
        "failure": None,
        "guard_findings": [],
        "module_edge_findings": [],
        "guard_ran": True,
        "offline_sql": "",
        "offline_sql_unavailable": [],
    }


def _parse(body: object, *, exit_code: int = 0) -> DryRunReport:
    line = dryrun_migrate.REPORT_MARKER + json.dumps(body)
    return DryRunReport.from_output(line, exit_code=exit_code, stderr="", seconds=1.0)


def test_a_whole_clean_report_with_a_zero_exit_passes() -> None:
    """The control for the test below: without it, a parser refusing everything would pass it."""
    assert upgrade._verdict(_parse(_whole()))[0] is None


def _without(key: str) -> dict[str, Any]:
    body = _whole()
    del body[key]
    return body


@pytest.mark.parametrize(
    ("label", "body", "exit_code"),
    [
        ("empty object", {}, 0),
        ("no modules", _without("modules"), 0),
        ("no failure field", _without("failure"), 0),
        ("no guard findings", _without("guard_findings"), 0),
        ("no module-edge findings", _without("module_edge_findings"), 0),
        ("guard not stated to run", _without("guard_ran"), 0),
        ("guard stated not to run", {**_whole(), "guard_ran": False}, 0),
        ("empty module list", {**_whole(), "modules": []}, 0),
        ("module not applied", {**_whole(), "modules": [{"module": "oaf", "ok": False}]}, 0),
        ("module without a result", {**_whole(), "modules": [{"module": "oaf"}]}, 0),
        ("findings not a list", {**_whole(), "guard_findings": "none"}, 0),
        ("not an object", [], 0),
        ("clean body, nonzero exit", _whole(), 1),
    ],
)
def test_anything_short_of_a_whole_report_is_a_failure(
    label: str, body: object, exit_code: int
) -> None:
    dry = _parse(body, exit_code=exit_code)
    assert upgrade._verdict(dry)[0] == "upgrade.dry_run_failed", label


def test_two_report_lines_are_a_failure() -> None:
    line = dryrun_migrate.REPORT_MARKER + json.dumps(_whole())
    dry = DryRunReport.from_output(f"{line}\n{line}", exit_code=0, stderr="", seconds=1.0)
    assert upgrade._verdict(dry)[0] == "upgrade.dry_run_failed"


def test_a_clean_report_passes_and_a_finding_does_not() -> None:
    body = _whole()
    line = dryrun_migrate.REPORT_MARKER + json.dumps(body)
    clean = DryRunReport.from_output(f"noise\n{line}\n", exit_code=0, stderr="", seconds=2.0)
    assert upgrade._verdict(clean)[0] is None
    body["module_edge_findings"] = ["m01_identity.x -> m02_tenancy.y"]
    line = dryrun_migrate.REPORT_MARKER + json.dumps(body)
    found = DryRunReport.from_output(line, exit_code=0, stderr="", seconds=2.0)
    assert upgrade._verdict(found)[0] == "upgrade.guard_failed"


# --- free space ---------------------------------------------------------------------------------


def test_df_output_is_read_in_bytes() -> None:
    out = (
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        "/dev/sda1 1000000 400000 600000 40% /var/lib/postgresql/data\n"
    )
    assert parse_df(out) == 600000 * 1024


@pytest.mark.parametrize("out", ["", "Filesystem\n", "h\n/dev/sda1 1 2 lots 4% /\n", "a\nb\nc\n"])
def test_unreadable_df_output_is_unknown_not_zero_or_plenty(out: str) -> None:
    with pytest.raises(FreeSpaceUnknown):
        parse_df(out)


async def test_a_host_path_that_cannot_be_measured_is_unknown(tmp_path: Path) -> None:
    with pytest.raises(FreeSpaceUnknown):
        await host_free_bytes(tmp_path / "missing")()
    assert await host_free_bytes(tmp_path)() > 0


# --- names and inputs ---------------------------------------------------------------------------


def test_scratch_database_is_named_for_the_contract() -> None:
    assert scratch_name(NOW, RUN) == SCRATCH
    assert upgrade.SCRATCH_NAME.fullmatch(scratch_name(NOW))
    assert scratch_name(NOW) != scratch_name(NOW), "two runs in one second share a name"


@pytest.mark.parametrize("bad", ["", "1.0;rm -rf", "../x", "-flag", "a" * 200, "v 1"])
def test_a_version_outside_a_tags_alphabet_is_refused(bad: str) -> None:
    with pytest.raises(UpgradeCheckError):
        checked_version(bad)


def test_ordinary_versions_are_accepted() -> None:
    for good in ("0.3.0", "v0.3.0-rc.1", "next-good"):
        assert checked_version(good) == good


# --- the command's own decisions, its database calls replaced -----------------------------------


class _Db:
    """The command's database calls, replaced by a record of what was asked."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, *, size: int = 1000, roles: list[str] | None = None
    ) -> None:
        self.calls: list[str] = []
        self.records: list[dict[str, Any]] = []
        self.existing: set[str] = set()

        async def record(_engine: object, statement: object, params: dict[str, Any]) -> None:
            self.records.append(dict(params))

        def sweep(_c: str) -> dict[str, list[str]]:
            self.calls.append("sweep")
            return {"dropped": [], "in_use": []}

        real_name = upgrade.scratch_name
        self.locks: list[str] = []

        class _Lock:
            def __init__(lock, name: str) -> None:
                self.locks.append(f"hold {name}")
                lock.name = name

            def close(lock) -> None:
                self.locks.append(f"release {lock.name}")

        def size_of(_c: str) -> tuple[str, int]:
            self.calls.append("size")
            return "oaf", size

        def role_findings(_c: str) -> list[str]:
            self.calls.append("roles")
            return list(roles or [])

        def create(_c: str, name: str) -> None:
            self.calls.append(f"create {name}")
            self.existing.add(name)

        def drop(_c: str, name: str) -> None:
            self.calls.append(f"drop {name}")
            self.existing.discard(name)

        monkeypatch.setattr(upgrade, "_record", record)
        monkeypatch.setattr(upgrade, "_sweep_leftovers", sweep)
        monkeypatch.setattr(upgrade, "_database_size", size_of)
        monkeypatch.setattr(upgrade, "role_findings", role_findings)
        monkeypatch.setattr(upgrade, "_create_scratch", create)
        monkeypatch.setattr(upgrade, "drop_scratch", drop)
        monkeypatch.setattr(upgrade, "scratch_exists", lambda _c, n: n in self.existing)
        monkeypatch.setattr(upgrade, "login_engine", lambda _c: _Engine())
        monkeypatch.setattr(upgrade, "scratch_name", lambda now: real_name(now, RUN))
        monkeypatch.setattr(upgrade, "hold_scratch", lambda _c, name: _Lock(name))

    @property
    def closed(self) -> dict[str, Any]:
        (close,) = [r for r in self.records if "result" in r]
        return close


class _Engine:
    async def dispose(self) -> None:
        return None


async def _no_published_workflows(_c: str, _release: dict[str, Any]) -> WorkflowsChecked:
    """The published-definition check (oaf-api#69) over a copy with nothing published.

    A required argument of ``upgrade_check``, so a run that checks no published workflow says so
    here rather than by leaving a keyword out. The real one is
    ``tests/m17/test_workflows_in_checks.py``.
    """
    return WorkflowsChecked(report={"ran": True})


def _seams(calls: list[str], *, free: int = 10_000, migrate: Any = None) -> dict[str, Any]:
    async def free_bytes() -> int:
        return free

    async def take_backup(out: Path) -> BackupResult:
        calls.append("backup")
        out.mkdir()
        return BackupResult(
            out=out, record_id=uuid.uuid4(), sealed_key_count=0, started_at=NOW, finished_at=NOW
        )

    async def restore_into(_c: str, _dump: Path) -> None:
        calls.append("restore")

    def reapply(_c: str) -> None:
        calls.append("reapply")

    async def clean(_scratch: str) -> DryRunReport:
        calls.append("migrate")
        return DryRunReport(modules=[{"module": "oaf", "ok": True}], offline_sql="SELECT 1;\n")

    return {
        "free_bytes": free_bytes,
        "take_backup": take_backup,
        "restore_into": restore_into,
        "reapply_state": reapply,
        "migrate": migrate or clean,
        "check_workflows": _no_published_workflows,
    }


async def _check(tmp_path: Path, **seams: Any) -> Any:
    return await upgrade_check(
        to_version="next-good",
        out=tmp_path / "check",
        conninfo=CONNINFO,
        from_version="0.2.0",
        clock=lambda: NOW,
        **seams,
    )


async def test_disk_short_refuses_before_any_backup_or_scratch_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch, size=1000)
    with pytest.raises(UpgradeCheckRefused) as refused:
        await _check(tmp_path, **_seams(db.calls, free=1199))
    assert refused.value.code == "upgrade.insufficient_space"
    assert db.calls == ["sweep", "roles", "size"]
    assert db.closed["result"] == "failed"
    assert json.loads(db.closed["report"])["space"] == {
        "database_bytes": 1000,
        "free_bytes": 1199,
        "required_bytes": 1200,
    }


async def test_exactly_the_margin_is_enough(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The control for the test above: 1200 free for a 1000-byte database proceeds."""
    db = _Db(monkeypatch, size=1000)
    result = await _check(tmp_path, **_seams(db.calls, free=1200))
    assert result.report["summary"].startswith("the new release migrates")
    assert db.calls[:4] == ["sweep", "roles", "size", "backup"]


async def test_a_free_space_probe_that_cannot_answer_refuses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch)
    seams = _seams(db.calls)

    async def blind() -> int:
        raise FreeSpaceUnknown("df exited 126")

    seams["free_bytes"] = blind
    with pytest.raises(UpgradeCheckRefused) as refused:
        await _check(tmp_path, **seams)
    assert refused.value.code == "upgrade.insufficient_space"
    assert "backup" not in db.calls


async def test_role_findings_refuse_before_any_backup_or_scratch_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The roles are the cluster's and the new release's bootstrap has not run yet: a finding
    refuses with the remedy before the space probe, the backup and the scratch copy, and is
    recorded. The control is every passing test here, whose role check finds nothing."""
    finding = "role oaf_maint: member of ['oaf_owner'] (pinned ['oaf_owner', 'oaf_tenancy'])"
    db = _Db(monkeypatch, roles=[finding])
    with pytest.raises(UpgradeCheckRefused) as refused:
        await _check(tmp_path, **_seams(db.calls))
    assert refused.value.code == "upgrade.dry_run_failed"
    assert finding in refused.value.detail
    assert upgrade.NEW_BOOTSTRAP_FIRST in refused.value.detail
    assert db.calls == ["sweep", "roles"]
    report = json.loads(db.closed["report"])
    assert db.closed["result"] == "failed"
    assert report["role_findings"] == [finding]
    assert "backup" not in report and "space" not in report


async def test_a_pass_runs_every_step_in_order_and_drops_the_scratch_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch)
    calls = db.calls
    await _check(tmp_path, **_seams(calls))
    scratch = SCRATCH
    assert calls == [
        "sweep",
        "roles",
        "size",
        "backup",
        f"create {scratch}",
        "restore",
        "reapply",
        "migrate",
        f"drop {scratch}",
    ]
    assert db.closed["result"] == "ok"
    opened = db.records[0]
    assert (opened["from_version"], opened["to_version"]) == ("0.2.0", "next-good")
    report = json.loads(db.closed["report"])
    assert report["scratch_dropped"] is True
    # The run's lock on its scratch name was held across the whole run and released at the end,
    # and the open record names the copy, which is what lets a later sweep tell it is a leftover.
    assert db.locks == [f"hold {SCRATCH}", f"release {SCRATCH}"]
    assert json.loads(opened["report"])["scratch_database"] == SCRATCH
    assert (tmp_path / "check" / "offline.sql").read_text() == "SELECT 1;\n"
    assert report["offline_sql"]["bytes"] == len("SELECT 1;\n")


async def test_a_failed_migration_still_drops_the_scratch_copy_and_says_where(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch)

    async def broken(_scratch: str) -> DryRunReport:
        return DryRunReport(
            modules=[{"module": "oaf", "ok": True}, {"module": "m01_identity", "ok": False}],
            failure={"step": "migrate", "module": "m01_identity", "detail": "boom"},
        )

    with pytest.raises(UpgradeCheckRefused) as refused:
        await _check(tmp_path, **_seams(db.calls, migrate=broken))
    assert refused.value.code == "upgrade.dry_run_failed"
    assert "m01_identity" in refused.value.detail
    assert db.calls[-1] == f"drop {SCRATCH}"
    assert db.closed["result"] == "failed"
    assert json.loads(db.closed["report"])["failure"]["module"] == "m01_identity"


async def test_a_migrate_step_that_raises_still_drops_the_scratch_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch)

    async def crashes(_scratch: str) -> DryRunReport:
        raise UpgradeCheckError("docker went away")

    with pytest.raises(UpgradeCheckError):
        await _check(tmp_path, **_seams(db.calls, migrate=crashes))
    assert db.calls[-1] == f"drop {SCRATCH}"
    assert db.existing == set()
    assert db.closed["result"] == "failed"


async def test_an_interrupted_check_drops_the_scratch_copy_and_closes_as_interrupted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch)

    async def cancelled(_scratch: str) -> DryRunReport:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await _check(tmp_path, **_seams(db.calls, migrate=cancelled))
    assert db.existing == set()
    assert db.closed["result"] == "interrupted"


async def test_a_scratch_copy_that_will_not_drop_is_reported_not_swallowed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch)

    def stuck(_c: str, name: str) -> None:
        raise UpgradeCheckError(f"dropping {name} failed (55006)")

    monkeypatch.setattr(upgrade, "drop_scratch", stuck)
    with pytest.raises(UpgradeCheckError, match="could not be dropped"):
        await _check(tmp_path, **_seams(db.calls))
    assert json.loads(db.closed["report"])["scratch_dropped"] is False
    # The dry run itself passed; a check that could not clean up is still never recorded `ok`,
    # because `upgrade` reads this row.
    assert db.closed["result"] == "failed"


async def test_an_existing_output_directory_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = _Db(monkeypatch)
    (tmp_path / "check").mkdir()
    with pytest.raises(UpgradeCheckError, match="already exists"):
        await _check(tmp_path, **_seams(db.calls))
    assert db.calls == [] and db.records == []


# --- the container on the way out ---------------------------------------------------------------


class _Sleeper(DockerMigrate):
    """``DockerMigrate`` running a stand-in for ``docker run`` that does nothing for a while."""

    def argv(self, scratch: str, name: str) -> list[str]:
        return ["sleep", "30"]


def _removal(answer: str | None, seen: list[str]) -> Any:
    def remover(name: str) -> str | None:
        seen.append(name)
        return answer

    return remover


async def test_a_cancelled_run_keeps_its_exception_and_reports_a_container_left_behind() -> None:
    seen: list[str] = []
    runner = _Sleeper(
        image="i", network="n", secrets_volume="v", remover=_removal("container x left", seen)
    )
    task = asyncio.create_task(runner(SCRATCH))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError) as stopped:
        await task
    assert len(seen) == 1 and seen[0].startswith("oaf-upgrade-check-")
    assert stopped.value.__notes__ == ["container x left"]


async def test_a_timed_out_run_is_a_failure_naming_what_was_left() -> None:
    seen: list[str] = []
    runner = _Sleeper(
        image="i",
        network="n",
        secrets_volume="v",
        timeout=0.2,
        remover=_removal("container y left", seen),
    )
    with pytest.raises(UpgradeCheckError, match="ran past") as stopped:
        await runner(SCRATCH)
    assert stopped.value.__notes__ == ["container y left"]


def _listing(rm: int, ps: int, out: str) -> Any:
    def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
        if argv[1] == "rm":
            return subprocess.CompletedProcess(argv, rm, "", "")
        return subprocess.CompletedProcess(argv, ps, out, "")

    return run


def test_a_container_is_gone_only_when_a_listing_says_so() -> None:
    # rm failing because --rm got there first is fine, if nothing is listed afterwards.
    assert upgrade.remove_container("c", _listing(1, 0, "")) is None
    assert "docker rm -f c" in (upgrade.remove_container("c", _listing(0, 0, "abc123\n")) or "")
    # A listing that cannot be read is not "gone".
    assert upgrade.remove_container("c", _listing(0, 1, "")) is not None

    def broken(argv: list[str]) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("docker")

    assert upgrade.remove_container("c", broken) is not None


async def test_a_create_that_fails_part_way_is_still_dropped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The server made the database and then the call failed: the copy must not stay behind."""
    db = _Db(monkeypatch)

    def half(_c: str, name: str) -> None:
        db.calls.append(f"create {name}")
        db.existing.add(name)
        raise UpgradeCheckError(f"creating {name} failed (57014)")

    monkeypatch.setattr(upgrade, "_create_scratch", half)
    with pytest.raises(UpgradeCheckError, match="57014"):
        await _check(tmp_path, **_seams(db.calls))
    assert db.calls[-1] == f"drop {SCRATCH}"
    assert db.existing == set()
    assert db.closed["result"] == "failed"


# --- the image: pinned to its id, proven to be --to ------------------------------------------


IMAGE_ID = "sha256:" + "ab" * 32


class _Docker:
    """``docker image inspect`` / ``pull`` answers, and the commands asked."""

    def __init__(
        self,
        *,
        label: str | None = "v0.3.0",
        present: bool = True,
        pull: bool = True,
        image_id: str = IMAGE_ID,
        digests: list[str] | None = None,
    ) -> None:
        self.asked: list[list[str]] = []
        self.present, self.pull, self.label = present, pull, label
        self.image_id, self.digests = image_id, digests or []

    def __call__(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        self.asked.append(argv)
        if argv[1:3] == ["image", "inspect"]:
            if not self.present:
                return subprocess.CompletedProcess(argv, 1, "", "no such image")
            labels = {} if self.label is None else {upgrade.VERSION_LABEL: self.label}
            body = [
                {"Id": self.image_id, "RepoDigests": self.digests, "Config": {"Labels": labels}}
            ]
            return subprocess.CompletedProcess(argv, 0, json.dumps(body), "")
        if argv[1] == "pull":
            self.present = self.pull
            return subprocess.CompletedProcess(argv, 0 if self.pull else 1, "", "")
        raise AssertionError(argv)


def test_the_image_is_pinned_to_its_id_and_the_digest_is_kept() -> None:
    digest = "ghcr.io/openagenticframework/oaf-api@sha256:" + "cd" * 32
    pinned = upgrade.resolve_image("oaf-api:v0.3.0", "0.3.0", _Docker(digests=[digest]))
    assert pinned == {
        "ref": "oaf-api:v0.3.0",
        "id": IMAGE_ID,
        "repo_digest": digest,
        "version": "v0.3.0",
    }


def test_an_image_of_another_release_is_refused() -> None:
    """``--image`` naming a different release than ``--to`` must not be checked under its name."""
    with pytest.raises(UpgradeCheckError, match="not --to"):
        upgrade.resolve_image("oaf-api:latest", "0.4.0", _Docker(label="v0.3.0"))


def test_an_image_with_no_version_label_is_refused() -> None:
    with pytest.raises(UpgradeCheckError, match="no org.opencontainers.image.version"):
        upgrade.resolve_image("local:dev", "0.3.0", _Docker(label=None))


def test_an_image_id_that_is_not_a_digest_is_refused() -> None:
    with pytest.raises(UpgradeCheckError, match="not a content digest"):
        upgrade.resolve_image("x:1", "1", _Docker(label="1", image_id="latest"))


def test_an_absent_image_is_pulled_and_one_that_cannot_be_is_refused() -> None:
    docker = _Docker(present=False)
    assert upgrade.resolve_image("oaf-api:v0.3.0", "v0.3.0", docker)["id"] == IMAGE_ID
    assert ["docker", "pull", "--quiet", "oaf-api:v0.3.0"] in docker.asked
    with pytest.raises(UpgradeCheckError, match="could not be pulled"):
        upgrade.resolve_image("oaf-api:v0.3.0", "v0.3.0", _Docker(present=False, pull=False))


async def test_the_pinned_image_is_recorded_from_the_first_write(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``upgrade`` is to run exactly the image the check ran, so the record carries its id."""
    db = _Db(monkeypatch)
    pinned = {"ref": "r", "id": IMAGE_ID, "repo_digest": "", "version": "next-good"}
    await _check(tmp_path, image=pinned, **_seams(db.calls))
    assert json.loads(db.records[0]["report"])["image"] == pinned
    assert json.loads(db.closed["report"])["image"] == pinned


# --- the command line ---------------------------------------------------------------------------


_BASE = ["upgrade-check", "--to", "0.3.0", "--out", "/x", "--network", "n"]


@pytest.mark.parametrize(
    "extra",
    [
        ["--secrets-volume", "v"],  # no free-space source
        ["--secrets-volume", "v", "--data-path", "/", "--postgres-container", "pg"],  # both
        ["--data-path", "/"],  # no secrets volume
    ],
)
def test_the_command_line_requires_one_free_space_source_and_the_secrets_volume(
    extra: list[str],
) -> None:
    with pytest.raises(SystemExit) as exited:
        oaf_admin.main([*_BASE, *extra])
    assert exited.value.code == 2


def test_the_command_refuses_without_the_maint_credential(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """ADR 0010 point 7a: the credential comes from the operator, never the secrets volume."""
    monkeypatch.delenv(oaf_admin.MAINT_URL_ENV, raising=False)
    code = oaf_admin.main([*_BASE, "--secrets-volume", "v", "--data-path", "/", "--no-prompt"])
    assert code == 2
    assert oaf_admin.CREDENTIAL_REQUIRED in capsys.readouterr().err


@pytest.mark.parametrize(
    ("release", "found", "clause"),
    [
        (None, None, "; published agents were not checked"),
        ({"tools": []}, {"engines_checked": False, "agents": []}, "engines were not checked"),
    ],
)
async def test_a_compatibility_step_that_could_not_look_is_said_in_the_summary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    release: dict[str, Any] | None,
    found: dict[str, Any] | None,
    clause: str,
) -> None:
    """A clean migrate whose agent check did not run, or ran without the engines, never passes
    with a summary that reads as if every published agent had been checked."""
    db = _Db(monkeypatch)
    seams = _seams(db.calls)

    async def migrate(_scratch: str) -> DryRunReport:
        return DryRunReport(
            modules=[{"module": "oaf", "ok": True}], offline_sql="SELECT 1;\n", release=release
        )

    async def compatibility(_c: str, _v: str, _r: dict[str, Any]) -> dict[str, Any]:
        assert found is not None
        return found

    seams["migrate"] = migrate
    result = await _check(tmp_path, compatibility=compatibility, **seams)
    assert clause in result.report["summary"]


async def test_a_fully_checked_compatibility_step_adds_no_caveat(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The control for the test above."""
    db = _Db(monkeypatch)
    seams = _seams(db.calls)

    async def migrate(_scratch: str) -> DryRunReport:
        return DryRunReport(
            modules=[{"module": "oaf", "ok": True}], offline_sql="SELECT 1;\n", release={}
        )

    async def compatibility(_c: str, _v: str, _r: dict[str, Any]) -> dict[str, Any]:
        return {"engines_checked": True, "agents": []}

    seams["migrate"] = migrate
    result = await _check(tmp_path, compatibility=compatibility, **seams)
    assert "not checked" not in result.report["summary"]
