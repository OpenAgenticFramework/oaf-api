# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin backup`` and ``restore`` (oaf-api#134, contract M17 section 2b).

**These are the tests that can run without an install.** The ones oaf-api#134's Done-when names need
a whole install and the harness to reach its volumes (oaf-api#333); they are in
``test_backup_on_install.py``.
What is here is where these commands' own logic lives: the layout written, what is refused on the
way back in, and where a credential is allowed to appear.

**What the install tests must not become.** ``sealed_backups_for_backup_command`` already filters
keys past retention (ADR 0016 point 7), so a test that called it directly and checked its result
would be measuring M3 and reporting it as evidence about this command. Both key tests therefore
assert on **what landed in the output directory**, which is the only thing this command decides.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, cast

import pytest
from psycopg.conninfo import make_conninfo
from pydantic import SecretStr

from oaf_api.m17_setup.commands.backup import (
    BACKUP_FORMAT,
    DUMP_NAME,
    KEYS_DIR,
    MANIFEST_NAME,
    OBJECTS_DIR,
    BackupError,
    backup,
    pg_env,
    stderr_excerpt,
)
from oaf_api.m17_setup.commands.restore import (
    RestoreError,
    _pg_restore,
    parse_toc,
    read_manifest,
    restore,
    sealed_files,
    split_toc,
)
from oaf_api.m18_files.backup import INDEX_NAME
from tests.commands.conftest import operator_workspace

# Keyword form, which is what `_maint_conninfo` actually hands over: it builds the string with
# `make_conninfo`, precisely so a password holding a space or a quote survives. A URL with a raw
# space is refused by psycopg before it ever reaches this code, so testing one would have been
# testing the wrong input.
CONNINFO = make_conninfo(
    "", host="db.example", port="5432", dbname="oaf", user="oaf_maint", password="pa ss'word"
)


# --- the credential rule ----------------------------------------------------------------------


def test_pg_env_carries_the_password_in_the_environment_and_not_on_the_command_line() -> None:
    """A conninfo holding the operator's password must never become an argument.

    `ps` shows a process's command line to every other user on the host, so a password there is
    readable for as long as the dump runs -- the same credential ADR 0010 point 7a keeps off the
    secrets volume, handed over by a different door.
    """
    env = pg_env(CONNINFO)
    assert env["PGPASSWORD"] == "pa ss'word"
    assert env["PGUSER"] == "oaf_maint"
    assert env["PGDATABASE"] == "oaf"
    assert env["PGHOST"] == "db.example"


def test_pg_env_drops_inherited_pg_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    """An ambient PG* must not reach the child: it could re-credential or redirect the connection.

    The negative control for the test above: without this, a `PGPASSWORD` already in the
    operator's shell would be inherited and the conninfo's own password silently ignored, so the
    dump would run under whatever that was -- and the test above would still pass.
    """
    monkeypatch.setenv("PGPASSWORD", "somebody-elses")
    monkeypatch.setenv("PGSERVICE", "elsewhere")
    monkeypatch.setenv("PGSSLMODE", "disable")
    env = pg_env(CONNINFO)
    assert env["PGPASSWORD"] == "pa ss'word"
    assert "PGSERVICE" not in env
    assert "PGSSLMODE" not in env
    # And no file on the host may supply a credential or redirect the connection either.
    #
    # Compared against `os.devnull` by name, not against each other: `PGSERVICEFILE == PGPASSFILE`
    # passes just as happily when both point at an attacker's credential file, which is the one
    # outcome this line exists to exclude. Found in review.
    assert env["PGSERVICEFILE"] == os.devnull
    assert env["PGPASSFILE"] == os.devnull


# --- what a failed child said, and what of it is printed -----------------------------------------

#: What ``psql`` says when a restore stops on an owner it cannot ``SET ROLE`` to, followed by the
#: kinds of line that must not be printed: a row of the dump, a continuation of it, a statement,
#: and the connection's password.
PSQL_STDERR = (
    'psql:<stdin>:400: ERROR:  must be able to SET ROLE "m01_identity_event_jobs"\n'
    "DETAIL:  Failing row contains (sealed-value-bytes,\n"
    "  continued-row-value).\n"
    'CONTEXT:  COPY users, line 1: "row-from-the-dump"\n'
    "LINE 1: SELECT 'statement-literal'\n"
    "psql: connection to server failed: password pa ss'word rejected\n"
)


def test_a_childs_stderr_is_quoted_as_its_error_class_and_nothing_it_quoted() -> None:
    """A failed restore reported only ``psql exited 3; 59 bytes on stderr``, which sent the first
    one looking for a client-side cause; the error was the server's. So the error line is
    printed -- but only it, with every quoted string replaced, because an error can quote a
    value from the dump's rows (hashes, sealed values) as easily as an object name. Every other
    line is dropped and counted, and the password is scrubbed as the dry run scrubs its report."""
    said = stderr_excerpt(PSQL_STDERR.encode(), "pa ss'word")
    assert said.startswith("psql:<stdin>:400: ERROR:  must be able to SET ROLE <quoted>")
    for leaked in (
        "m01_identity_event_jobs",
        "sealed-value-bytes",
        "continued-row-value",
        "row-from-the-dump",
        "statement-literal",
        "pa ss'word",
    ):
        assert leaked not in said, leaked
    assert "5 other stderr line(s) withheld" in said
    # A planted value in the error line itself, quoted, and one whose quote never closes.
    typed = b'ERROR:  invalid input syntax for type integer: "planted-secret-value"\n'
    assert "planted-secret-value" not in stderr_excerpt(typed, None)
    assert "invalid input syntax for type integer" in stderr_excerpt(typed, None)
    open_quote = b'ERROR:  invalid input syntax for type uuid: "planted-unclosed\n'
    assert "planted-unclosed" not in stderr_excerpt(open_quote, None)
    # The password, spelled in an error line without quotes, is still scrubbed.
    bare = b"FATAL:  password authentication failed for hunter2hunter2\n"
    assert "hunter2hunter2" not in stderr_excerpt(bare, "hunter2hunter2")
    # No error line, or nothing at all, still says something.
    assert stderr_excerpt(b"just noise\n", None) == "no error line among 1 line(s) on stderr"
    assert stderr_excerpt(b"", None) == "nothing on stderr"


def test_a_failed_restore_transaction_names_what_psql_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end through ``_pg_restore``, with ``pg_restore`` and ``psql`` stand-ins on ``PATH``:
    the refusal carries psql's error line, and not its password or a quoted row."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "pg_restore").write_text(
        "#!/bin/sh\n"
        'case "$1" in --list) echo "1; 2615 16385 SCHEMA - m01_identity oaf_owner";; '
        '*) echo "CREATE SCHEMA m01_identity;";; esac\n'
    )
    (tmp_path / "psql.err").write_text(PSQL_STDERR)
    (bindir / "psql").write_text(
        f"#!/bin/sh\ncat > /dev/null\ncat {tmp_path / 'psql.err'} >&2\nexit 3\n"
    )
    for tool in ("pg_restore", "psql"):
        (bindir / tool).chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    dump = tmp_path / "dump"
    dump.write_bytes(b"PGDMP")

    with pytest.raises(RestoreError) as failed:
        asyncio.run(_pg_restore(CONNINFO, dump))
    said = str(failed.value)
    assert "psql exited 3" in said
    assert "ERROR:  must be able to SET ROLE <quoted>" in said
    assert "pa ss'word" not in said and "sealed-value-bytes" not in said


# --- what restore refuses to read back ----------------------------------------------------------


def _manifest(out: Path, *, fmt: object = BACKUP_FORMAT, **fields: object) -> None:
    """A manifest as ``backup`` writes it: format 2 describes its (here empty) object half."""
    body: dict[str, object] = {"format": fmt, "postgres": DUMP_NAME}
    if fmt == BACKUP_FORMAT:
        body.update({"objects": OBJECTS_DIR, "object_count": 0, "object_bytes": 0})
    body.update(fields)
    (out / MANIFEST_NAME).write_text(json.dumps(body))


def _set(tmp_path: Path, *, fmt: object = BACKUP_FORMAT, dump: bool = True) -> Path:
    out = tmp_path / "set"
    (out / KEYS_DIR).mkdir(parents=True)
    (out / OBJECTS_DIR).mkdir()
    (out / OBJECTS_DIR / INDEX_NAME).write_text("[]\n")
    if dump:
        (out / DUMP_NAME).write_bytes(b"not a real dump")
    _manifest(out, fmt=fmt)
    return out


def test_restore_refuses_a_directory_with_no_manifest(tmp_path: Path) -> None:
    bare = tmp_path / "bare"
    bare.mkdir()
    with pytest.raises(RestoreError, match=MANIFEST_NAME):
        read_manifest(bare)


def test_restore_refuses_an_unknown_format_rather_than_guessing(tmp_path: Path) -> None:
    """A later layout that moved the dump would otherwise restore as an empty success."""
    with pytest.raises(RestoreError, match="format"):
        read_manifest(_set(tmp_path, fmt=BACKUP_FORMAT + 1))


def test_restore_refuses_a_set_whose_dump_is_missing(tmp_path: Path) -> None:
    with pytest.raises(RestoreError, match=DUMP_NAME):
        read_manifest(_set(tmp_path, dump=False))


def test_restore_accepts_the_set_this_backup_writes(tmp_path: Path) -> None:
    """The control for the three refusals above: a well-formed set must be accepted.

    Without it, a `read_manifest` that refused everything would pass all three.
    """
    assert read_manifest(_set(tmp_path))["format"] == BACKUP_FORMAT


# --- the sealed files -----------------------------------------------------------------------------


def test_sealed_files_are_enumerated_in_a_fixed_order_and_only_from_the_key_directory(
    tmp_path: Path,
) -> None:
    """Names come from the directory listing, never from anything inside a file.

    ADR 0016 point 7 guards the restore side against a crafted backup reaching a path; this is the
    structural half of that -- there is no code path from file contents to a path component.
    """
    out = _set(tmp_path)
    for name in ("002.sealed", "000.sealed", "001.sealed"):
        (out / KEYS_DIR / name).write_bytes(b"sealed-" + name.encode())
    (out / KEYS_DIR / "notes.txt").write_text("ignored")
    (out / "stray.sealed").write_bytes(b"outside the key directory")

    found = sealed_files(out)
    assert [p.name for p in found] == ["000.sealed", "001.sealed", "002.sealed"]
    assert all(p.parent.name == KEYS_DIR for p in found)


def test_sealed_files_is_empty_when_there_is_no_key_directory(tmp_path: Path) -> None:
    """A hosted install seals nothing (the KMS holds the key), and that is not an error."""
    out = tmp_path / "hosted"
    out.mkdir()
    assert sealed_files(out) == []


# --- the install tests oaf-api#134 names live in `test_backup_on_install.py` -----------------
#
# They drive `oaf-admin` from the host against a disposable install, through the harness in
# `conftest.py` (oaf-api#333). The two backup tests are there; the restore test is not yet, and the
# note at the end of that file says what was measured and why.


# --- the guards review round 1 asked for -------------------------------------------------------


async def test_backup_refuses_a_directory_that_already_exists(tmp_path: Path) -> None:
    """A reused directory can resurrect a key M3 left out as past retention.

    `backup` overwrote file by file, so a run carrying fewer keys than the last left the surplus
    behind -- and `restore` enumerates that directory. The stale file undoes the crypto-shred of
    ADR 0016 point 6, which is the one outcome point 7 exists to prevent.
    """
    out = tmp_path / "reused"
    (out / KEYS_DIR).mkdir(parents=True)
    (out / KEYS_DIR / "007.sealed").write_bytes(b"a key from an older set")
    with pytest.raises(BackupError, match="already exists"):
        await backup(
            out=out, conninfo=CONNINFO, vault=cast(Any, object()), files=cast(Any, object())
        )
    # It refused before touching anything: the operator's directory is still theirs.
    assert (out / KEYS_DIR / "007.sealed").read_bytes() == b"a key from an older set"


async def test_backup_refuses_an_existing_empty_directory_so_two_runs_cannot_share_one(
    tmp_path: Path,
) -> None:
    """The race, not just the reuse: emptiness-then-create left a window two runs fit through.

    A host crontab and an operator by hand -- which ADR 0010 point 7a describes side by side --
    could both find the directory empty and both proceed, interleaving two sets under whichever
    manifest landed last. A count check cannot catch that, because the mixture can add up. Only
    one caller can create a directory, so creation is the claim.
    """
    out = tmp_path / "empty-but-there"
    out.mkdir()
    with pytest.raises(BackupError, match="already exists"):
        await backup(
            out=out, conninfo=CONNINFO, vault=cast(Any, object()), files=cast(Any, object())
        )


def test_restore_refuses_a_set_missing_a_sealed_key(tmp_path: Path) -> None:
    """The manifest states the count, so a deleted sealed file is caught now, not at first use."""
    out = _set(tmp_path)
    _manifest(out, sealed_key_count=2)
    (out / KEYS_DIR / "000.sealed").write_bytes(b"one of the two")
    with pytest.raises(RestoreError, match="sealed master-key backup"):
        asyncio.run(
            restore(
                src=out,
                conninfo=CONNINFO,
                passphrase=SecretStr("x"),
                vault=cast(Any, object()),
                files=cast(Any, object()),
                services=None,
                compose_files=(),
            )
        )


def test_restore_accepts_a_whole_set(tmp_path: Path) -> None:
    """The control: the count check must not refuse a set that is complete.

    Without it, a `restore` that refused every set would pass the test above.
    """
    out = _set(tmp_path)
    _manifest(out, sealed_key_count=1)
    (out / KEYS_DIR / "000.sealed").write_bytes(b"the only one")
    assert len(sealed_files(out)) == 1
    assert read_manifest(out)["sealed_key_count"] == 1


# --- the two passes of a restore (oaf-api#134) ----------------------------------------------------

#: Lines of a real ``pg_restore --list`` of an install (2026-11-14), plus one owner the
#: manifest does not pin. A backslash inside the string joins a line too long for this file.
TOC = """;
; Archive created at 2026-11-14 21:21:55 UTC
;     dbname: oaf
;
; Selected TOC Entries:
;
7; 2615 16647 SCHEMA - m01_identity oaf_owner
4709; 0 0 ACL - SCHEMA m01_identity oaf_owner
11; 2615 16464 SCHEMA - oaf oaf_owner
357; 1255 16914 FUNCTION m01_identity enqueue_event_job(uuid, text) m01_identity_event_jobs
4721; 0 0 ACL m01_identity FUNCTION enqueue_event_job(p_event uuid, p_consumer text) \
m01_identity_event_jobs
356; 1255 16912 FUNCTION oaf enqueue_event_job_row(uuid, text, uuid) oaf_minting
300; 1259 16700 TABLE m01_identity users oaf_owner
4100; 0 16700 TABLE DATA m01_identity users oaf_owner
301; 1255 16999 FUNCTION oaf planted(uuid) somebody_unpinned
"""


def test_the_toc_is_split_into_schemas_first_and_everything_else_after() -> None:
    entries = parse_toc(TOC)
    first, second, _ = split_toc(entries)
    assert [e.line.split(";")[0] for e in first] == ["7", "4709", "11"]
    assert len(first) + len(second) == len(entries) == 9
    # Nothing is dropped and the order within each pass is the dump's own.
    assert [e.line.split(";")[0] for e in second] == ["357", "4721", "356", "300", "4100", "301"]


def test_a_momentary_create_is_owed_only_to_a_pinned_owner_that_does_not_own_the_schema() -> None:
    """``oaf_owner`` owns both schemas and needs nothing; the two definer owners each need CREATE
    on their own schema; an ACL or a table's data is not an object being handed over; and a role
    the manifest does not pin is granted nothing -- ``pg_restore`` stops on it and the guard names
    it, which is where an owner nobody pinned should be learned about."""
    _, _, pairs = split_toc(parse_toc(TOC))
    assert pairs == [("m01_identity", "m01_identity_event_jobs"), ("oaf", "oaf_minting")]


#: The two entries every install's dump carries with an EMPTY owner (2026-11-26, a phase
#: 4 install; the trailing space is pg_restore's own): bootstrap's ``vector`` and its comment.
EXTENSION_TOC = "2; 3079 16578 EXTENSION - vector \n6745; 0 0 COMMENT - EXTENSION vector \n"


def test_an_extension_with_no_owner_parses() -> None:
    """oaf-api#591: an owner was required, so every set from an install with pgvector -- all of
    them -- was refused before anything was restored."""
    entries = parse_toc(TOC + EXTENSION_TOC)
    ext, comment = entries[-2:]
    assert (ext.desc, ext.namespace, ext.tag, ext.owner) == ("EXTENSION", "-", "vector", "")
    got = (comment.desc, comment.namespace, comment.tag, comment.owner)
    assert got == ("COMMENT", "-", "EXTENSION vector", "")
    # An owner is still read as the owner, not folded into the tag.
    users = next(e for e in entries if e.desc == "TABLE")
    assert (users.tag, users.owner) == ("users", "oaf_owner")


def test_the_extension_is_restored_and_its_comment_left_out() -> None:
    """``CREATE EXTENSION IF NOT EXISTS`` stays (bootstrap's extension is left as it is); ``COMMENT
    ON EXTENSION`` goes, because only the extension's owner may set it and ``oaf_maint`` is not."""
    first, second, pairs = split_toc(parse_toc(TOC + EXTENSION_TOC))
    lines = [e.line for e in first + second]
    assert "2; 3079 16578 EXTENSION - vector " in lines
    assert not any("COMMENT - EXTENSION" in line for line in lines)
    assert pairs == [("m01_identity", "m01_identity_event_jobs"), ("oaf", "oaf_minting")]


def test_only_an_extension_comment_is_left_out() -> None:
    """A comment on anything else is the install's own and is restored."""
    toc = TOC + "6746; 0 0 COMMENT m01_identity TABLE users oaf_owner\n"
    _, second, _ = split_toc(parse_toc(toc))
    assert second[-1].line == "6746; 0 0 COMMENT m01_identity TABLE users oaf_owner"


def test_an_entry_the_parser_cannot_read_is_refused_rather_than_dropped() -> None:
    """``-L`` restores only what it lists, so a line skipped here is an object missing after."""
    with pytest.raises(RestoreError, match="cannot read"):
        parse_toc(TOC + "302; 1255 17000 lowercase-desc oaf x oaf_owner\n")


# --- the install tests' plaintext workspace ------------------------------------------------------


def test_the_operator_workspace_is_removed_even_when_the_test_fails() -> None:
    """``operator_workspace`` holds copied master keys in plaintext, so it must be gone however
    the test using it ends -- including the failing case, which is when nobody looks.

    Fails if the removal in ``conftest.py`` is taken out, or moved out of its ``finally``.
    """
    seen: list[Path] = []
    with pytest.raises(RuntimeError, match="the inner block failed"):
        with operator_workspace() as path:
            seen.append(path)
            (path / "mk-000000000000.key").write_bytes(b"plaintext stand-in")
            raise RuntimeError("the inner block failed")
    (path,) = seen
    assert not path.exists(), f"{path} survived a failing block"
    # And it was never under pytest's retained base directory.
    assert "pytest-of-" not in str(path)


def test_a_vault_refusal_during_restore_is_reported_by_code_and_exits_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A wrong passphrase reaches ``main`` as M3's ``vault.backup_invalid``. It is a failure the
    operator must read -- the code and its message, exit 1 -- not a traceback, and nothing from
    the exception's own arguments is printed."""
    from oaf_kernel.errors import ApiError

    from oaf_api.m17_setup.commands import oaf_admin

    async def refused(src: Path, *, prompt: bool, project: str, compose_files: Any) -> None:
        raise ApiError("vault.backup_invalid", details={"never": "printed"})

    monkeypatch.setattr(oaf_admin, "_run_restore", refused)
    argv = ["restore", "--from", str(tmp_path), "--project", "p", "--compose", "c.yaml"]
    assert oaf_admin.main([*argv, "--no-prompt"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("oaf-admin restore: vault.backup_invalid")
    assert "printed" not in err and "Traceback" not in err


def test_a_wrong_passphrase_is_refused_before_the_database_is_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every sealed file is opened in memory first: a wrong passphrase is ``vault.backup_invalid``
    with no connection made at all -- no lock taken, no schema read, nothing restored."""
    from oaf_kernel.errors import ApiError

    from oaf_api.m03_vault.lifecycle import seal_backup
    from oaf_api.m17_setup.commands import restore as restore_mod

    def untouched(*_: object, **__: object) -> None:
        raise AssertionError("the database was touched before the passphrase was proved")

    monkeypatch.setattr(restore_mod, "_take_locks", untouched)
    monkeypatch.setattr(restore_mod, "_module_schemas", untouched)
    out = _set(tmp_path)
    _manifest(out, sealed_key_count=1)
    (out / KEYS_DIR / "000.sealed").write_bytes(
        seal_backup("mk-0123456789ab", b"k" * 32, SecretStr("the right one"))
    )
    with pytest.raises(ApiError) as refused:
        asyncio.run(
            restore(
                src=out,
                conninfo=CONNINFO,
                passphrase=SecretStr("the wrong one"),
                vault=cast(Any, object()),
                files=cast(Any, object()),
                services=None,
                compose_files=(),
            )
        )
    assert refused.value.code == "vault.backup_invalid"


# --- the objects step of a restore (oaf-api#34) ---------------------------------------------------


class _Objects:
    """M18's side of a restore: answers ``missing`` as told and records what it is asked."""

    def __init__(self, missing: int) -> None:
        self.missing = missing
        self.calls: list[str] = []

    async def store_object_count(self) -> int:
        return 0

    async def restore_objects(self, source: Any, *, restored: Any = None) -> Any:
        from oaf_kernel.contracts.m18_files import ObjectRestoreReport

        self.calls.append(f"restore {Path(source.uri).name}")
        return ObjectRestoreReport(objects=3 - self.missing, bytes=30, missing=self.missing)

    async def undo_restored(self, restored: Any) -> int:
        self.calls.append("undo")
        return 0


@pytest.mark.parametrize("missing", [1, 0], ids=["a-row-without-its-object", "control"])
def test_a_restore_whose_rows_name_an_object_that_did_not_come_back_is_refused_and_undone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: int
) -> None:
    """The restore runs every step for real except the ones that need a server or a child process
    (stubbed below, each recording that it ran). One restored row whose object did not come back
    refuses the restore, before the guard, and the undo takes the objects back out and drops
    what was restored. The control: nothing missing, the same run reaches the guard and succeeds.
    """
    from oaf_api.m17_setup.commands import restore as restore_mod

    log: list[str] = []

    class _Lock:
        def close(self) -> None:
            log.append("unlock")

    class _Engine:
        async def dispose(self) -> None:
            return None

    async def step(*_: object, **__: object) -> None:
        return None

    monkeypatch.setattr(restore_mod, "_take_locks", lambda _c: _Lock())
    monkeypatch.setattr(restore_mod, "_not_database_only", lambda _c: [])
    monkeypatch.setattr(restore_mod, "_pg_restore", step)
    monkeypatch.setattr(restore_mod, "_record", step)
    monkeypatch.setattr(restore_mod, "_reapply_database_state", lambda _c: None)
    monkeypatch.setattr(restore_mod, "login_engine", lambda _c: _Engine())
    monkeypatch.setattr(restore_mod, "_undo", lambda *_a: log.append("undo database"))
    monkeypatch.setattr(restore_mod, "_forget_service_identities", lambda _c: 0)
    out = _set(tmp_path)
    _manifest(out, sealed_key_count=0)
    objects = _Objects(missing)

    def guard() -> list[str]:
        log.append("guard")
        return []

    run = restore(
        src=out,
        conninfo=CONNINFO,
        passphrase=SecretStr("x"),
        vault=cast(Any, object()),
        files=cast(Any, objects),
        services=None,
        compose_files=(),
        guard=guard,
    )
    if missing:
        with pytest.raises(RestoreError, match="1 file\\(s\\) or installation object\\(s\\)"):
            asyncio.run(run)
        assert objects.calls == [f"restore {OBJECTS_DIR}", "undo"]
        assert log == ["undo database", "unlock"], "refused after the guard, or not undone"
    else:
        assert asyncio.run(run).objects_restored == 3
        assert objects.calls == [f"restore {OBJECTS_DIR}"]
        assert log == ["guard", "unlock"]


# --- the service identities of a restore (oaf-api#593) --------------------------------------------


class _Compose:
    """The install's compose project as a restore uses it, recording each call."""

    def __init__(self, log: list[str], hashes: dict[str, str], expected: set[str]) -> None:
        self.log, self.hashes, self.expected = log, hashes, expected

    async def run_first_boot(self, files: Any) -> None:
        self.log.append(f"first boot {[str(f) for f in files]}")

    async def expected_tokens(self, files: Any) -> set[str]:
        return self.expected

    async def token_hashes(self, files: Any) -> dict[str, str]:
        self.log.append("token hashes")
        return self.hashes


@pytest.mark.parametrize(
    ("answer", "hashed"),
    [("registered", {"api", "auth"}), ("kept", {"api", "auth"}), ("registered", {"api"})],
    ids=["control", "a-service-holds-another-identity", "a-token-first-boot-did-not-write"],
)
def test_a_restore_forgets_the_old_identities_then_registers_this_installs_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str, hashed: set[str]
) -> None:
    """The order: the dump, then the restored identities forgotten before anything else, then --
    after a clean guard -- first boot through the install's compose files and upgrade's oaf_maint
    registration over the tokens it wrote. A ``kept`` answer or a token the compose file declares
    and first boot did not write refuses the restore and undoes it."""
    from oaf_api.m17_setup.commands import restore as restore_mod

    log: list[str] = []

    class _Lock:
        def close(self) -> None:
            log.append("unlock")

    class _Engine:
        async def dispose(self) -> None:
            return None

    async def dump(*_: object, **__: object) -> None:
        log.append("dump")

    async def record(*_: object, **__: object) -> None:
        return None

    def register(conninfo: str, hashes: dict[str, str]) -> dict[str, list[str]]:
        assert conninfo == CONNINFO
        log.append(f"register {sorted(hashes)}")
        out: dict[str, list[str]] = {"registered": [], "already_registered": [], "kept": []}
        out[answer] = sorted(hashes)
        return out

    def forget(_c: str) -> int:
        log.append("forget")
        return 6

    monkeypatch.setattr(restore_mod, "_take_locks", lambda _c: _Lock())
    monkeypatch.setattr(restore_mod, "_not_database_only", lambda _c: [])
    monkeypatch.setattr(restore_mod, "_pg_restore", dump)
    monkeypatch.setattr(restore_mod, "_record", record)
    monkeypatch.setattr(restore_mod, "_reapply_database_state", lambda _c: log.append("state"))
    monkeypatch.setattr(restore_mod, "login_engine", lambda _c: _Engine())
    monkeypatch.setattr(restore_mod, "_undo", lambda *_a: log.append("undo database"))
    monkeypatch.setattr(restore_mod, "_forget_service_identities", forget)
    monkeypatch.setattr(restore_mod, "register_missing_tokens", register)
    out = _set(tmp_path)
    _manifest(out, sealed_key_count=0)
    hashes = {s: "a" * 64 for s in hashed}
    compose = _Compose(log, hashes, {"api", "auth"})

    def guard() -> list[str]:
        log.append("guard")
        return []

    run = restore(
        src=out,
        conninfo=CONNINFO,
        passphrase=SecretStr("x"),
        vault=cast(Any, object()),
        files=cast(Any, _Objects(0)),
        services=compose,
        compose_files=[Path("compose.yaml")],
        guard=guard,
    )
    head = ["dump", "state", "forget", "guard", "first boot ['compose.yaml']", "token hashes"]
    if answer == "registered" and hashed == {"api", "auth"}:
        result = asyncio.run(run)
        assert result.identities_forgotten == 6
        assert result.tokens_registered == ("api", "auth")
        assert log == [*head, "register ['api', 'auth']", "unlock"]
    elif answer == "kept":
        with pytest.raises(RestoreError, match=r"already held another identity.*\['api', 'auth'\]"):
            asyncio.run(run)
        assert log == [*head, "register ['api', 'auth']", "undo database", "unlock"]
    else:
        with pytest.raises(RestoreError, match=r"\['auth'\]"):
            asyncio.run(run)
        assert log == [*head, "undo database", "unlock"], "registered a short set"
