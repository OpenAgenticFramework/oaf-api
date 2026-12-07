# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_api.entrypoint`` prepares the master-key directory, refuses anything it cannot make
usable, drops to the runtime user, and runs the container's command.

Every case the review rounds found is kept as a regression, because a rewrite that only runs the
tests written for it proves nothing about the faults it replaced. Cases marked REGRESSION were
reproduced in a real container first, and the note says what the code used to do.

What these tests do NOT cover, and why: the successful chown and the real privilege drop need root,
so only their failure modes are here; the success paths are measured by running the built image and
the pull request quotes those runs. The denied and could-not-determine verdicts of the create probe
are pinned by injection, because reaching them for real needs an ACL or a filesystem this suite
cannot mount.

Four tests here are **Linux-only** and are skipped elsewhere with a reason that appears in the run's
output -- ``-rfs`` is in ``addopts`` so that is true of every run and not only of one that remembers
the flag. Their subject is the three-uid identity itself, and ``os.getresuid``/``os.getresgid``
do not exist on darwin, where half the development fleet works -- so on such a platform there is no
identity to assert anything about. They are skipped rather than ported: the entry point only ever
runs inside this image's Linux container, so the code is right and a port would exercise a
mechanism that does not ship. Do not try to port them. Every other test in this file runs on every
platform the fleet develops on, and is expected to.
"""

import errno
import os
import subprocess
import sys
from pathlib import Path

import pytest

from oaf_api import entrypoint
from oaf_api.entrypoint import (
    EXPECTED_UID,
    Refused,
    drop_privileges,
    holds_privilege,
    main,
    prepare_key_directory,
    runtime_identity,
)

ME = os.getuid()
MY_GID = os.getgid()
SOMEONE_ELSE = ME + 1
ROOTISH = ME == 0

#: Skips the cases whose subject is the three-uid identity. The condition is the symbols' absence
#: rather than ``sys.platform == "darwin"``, because the absence is the actual cause -- a list of
#: platform names is a guess about which platform somebody develops on next. Both calls are named:
#: ``drop_privileges`` reads ``getresuid`` and ``getresgid`` to check the drop took, and CPython
#: gates them on separate build-time checks, so testing one would let a build that has only that
#: one run these cases and fail them.
_linux_identity_only = pytest.mark.skipif(
    not (hasattr(os, "getresuid") and hasattr(os, "getresgid")),
    reason=(
        "Linux-only: os.getresuid/os.getresgid do not exist on darwin, and the entry point runs "
        "only inside the Linux image"
    ),
)


def _dir(tmp_path: Path, name: str = "master-keys", mode: int = 0o700) -> Path:
    d = tmp_path / name
    d.mkdir(mode=mode)
    return d


def _prepare(path: object, uid: int = ME, gid: int = MY_GID, *, priv: bool = False) -> None:
    prepare_key_directory(str(path), uid, gid, am_privileged=priv)


# ---------------------------------------------------------------------------
# Absent is the only quiet case, and it is quiet only when it is really absent
# ---------------------------------------------------------------------------


def test_an_absent_directory_under_a_writable_parent_is_left_to_the_application(
    tmp_path: Path,
) -> None:
    """The application creates it with the right mode as the running user. Creating it here would
    put key material in the container's writable layer rather than the volume."""
    missing = tmp_path / "never-mounted"
    _prepare(missing)
    assert not missing.exists(), "it must be left for the application, not created here"


def test_an_absent_directory_the_runtime_user_could_not_create_refuses(tmp_path: Path) -> None:
    """REGRESSION. The previous version returned quietly for every ENOENT, so a leaf under a parent
    the runtime user cannot write started the container and the application's own mkdir then
    failed. "The application creates it" is only true when it can."""
    if ROOTISH:
        pytest.skip("root can write any directory, so the parent is never refused")
    parent = _dir(tmp_path, "shut", mode=0o500)
    try:
        with pytest.raises(Refused) as refused:
            _prepare(parent / "keys")
        assert "does not exist and" in str(refused.value)
        assert str(parent) in str(refused.value)
    finally:
        parent.chmod(0o700)


def test_an_unreadable_parent_refuses_rather_than_reading_as_absent(tmp_path: Path) -> None:
    """REGRESSION. The shell version started here: ``-L`` and ``-e`` are both false when the lookup
    gets EACCES, which is indistinguishable from the path not being there."""
    if ROOTISH:
        pytest.skip("root ignores the mode bits, so the lookup never gets EACCES")
    parent = _dir(tmp_path, "root-only")
    (parent / "keys").mkdir()
    parent.chmod(0o000)
    try:
        with pytest.raises(Refused) as refused:
            _prepare(parent / "keys")
        assert "not the same as it being absent" in str(refused.value)
    finally:
        parent.chmod(0o700)


# ---------------------------------------------------------------------------
# Present and wrong
# ---------------------------------------------------------------------------


def test_a_plain_file_refuses(tmp_path: Path) -> None:
    a_file = tmp_path / "passwd-ish"
    a_file.write_text("")
    with pytest.raises(Refused) as refused:
        _prepare(a_file)
    assert "exists and is not a directory" in str(refused.value)


def test_a_file_spelled_with_a_trailing_slash_refuses(tmp_path: Path) -> None:
    """REGRESSION. ``/a-file/`` gave ENOTDIR, so ``-e`` was false and the shell version started."""
    a_file = tmp_path / "a-file"
    a_file.write_text("")
    with pytest.raises(Refused) as refused:
        _prepare(f"{a_file}/")
    assert "is not a directory" in str(refused.value)


def test_a_symlink_refuses(tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to(_dir(tmp_path, "real"))
    with pytest.raises(Refused) as refused:
        _prepare(link)
    assert "is a symbolic link" in str(refused.value)


def test_a_symlink_with_a_trailing_slash_still_refuses(tmp_path: Path) -> None:
    """REGRESSION. ``O_NOFOLLOW`` applies to the final component, and with a trailing slash that
    component is empty -- so the link would be opened as its target, which is what the shell
    version did with ``lstat``."""
    link = tmp_path / "klink"
    link.symlink_to(_dir(tmp_path, "real"))
    with pytest.raises(Refused) as refused:
        _prepare(f"{link}/")
    assert "is a symbolic link" in str(refused.value)


def test_a_dangling_symlink_refuses_rather_than_reading_as_absent(tmp_path: Path) -> None:
    link = tmp_path / "dangling"
    link.symlink_to(tmp_path / "nothing-here")
    with pytest.raises(Refused) as refused:
        _prepare(link)
    assert "is a symbolic link" in str(refused.value)


# ---------------------------------------------------------------------------
# A directory the runtime user owns
# ---------------------------------------------------------------------------


def test_a_directory_already_owned_is_left_owned_and_set_to_the_right_mode(
    tmp_path: Path,
) -> None:
    key_dir = _dir(tmp_path, mode=0o755)
    _prepare(key_dir)
    after = key_dir.stat()
    assert after.st_uid == ME
    assert oct(after.st_mode & 0o777) == oct(entrypoint.KEY_DIR_MODE)


def test_the_mode_is_the_one_the_application_itself_enforces(tmp_path: Path) -> None:
    """Not a constant compared with itself. The application's value is an inline literal with no
    name to import, so this runs ``LocalFileMasterKey._ensure_directory`` and reads the mode it
    actually produces -- which goes red if either side moves."""
    from oaf_api.m03_vault.master import LocalFileMasterKey

    theirs = tmp_path / "theirs"
    LocalFileMasterKey(theirs)._ensure_directory()
    assert oct(theirs.stat().st_mode & 0o777) == oct(entrypoint.KEY_DIR_MODE)


def test_a_mode_the_owner_could_repair_is_repaired_rather_than_refused(tmp_path: Path) -> None:
    """REGRESSION, in the other direction. The previous version judged the mode and refused a
    directory at 0500 -- but the owner may always chmod, and the application chmods it to 0700 on
    the way past, so that refusal was false. Measured: oaf repaired its own 0500 directory."""
    key_dir = _dir(tmp_path, mode=0o500)
    _prepare(key_dir)
    assert oct(key_dir.stat().st_mode & 0o777) == "0o700"


def test_unprivileged_against_a_directory_it_does_not_own_refuses_with_the_remedy(
    tmp_path: Path,
) -> None:
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path), uid=SOMEONE_ELSE)
    assert f"owned by uid {ME}" in str(refused.value)
    assert 'user: "0:0"' in str(refused.value)


def test_a_chown_that_raises_refuses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def denied(*_a: object, **_k: object) -> None:
        raise OSError(errno.EROFS, "Read-only file system")

    monkeypatch.setattr(os, "fchown", denied)
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path), uid=SOMEONE_ELSE, priv=True)
    assert "cannot take ownership" in str(refused.value)
    assert "Read-only file system" in str(refused.value)


def test_a_chown_that_reports_success_without_changing_the_owner_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The owner is re-read from the descriptor rather than inferred from the call returning."""
    monkeypatch.setattr(os, "fchown", lambda *a, **k: None)
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path), uid=SOMEONE_ELSE, priv=True)
    assert "still owned by uid" in str(refused.value)


def test_a_mode_that_cannot_be_set_refuses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def read_only(*_a: object, **_k: object) -> None:
        raise OSError(errno.EROFS, "Read-only file system")

    monkeypatch.setattr(os, "fchmod", read_only)
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path))
    assert "cannot set the mode" in str(refused.value)


# ---------------------------------------------------------------------------
# Contents: named and refused, never adopted
# ---------------------------------------------------------------------------


def test_key_material_the_runtime_user_does_not_own_is_named_and_not_adopted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REGRESSION. The shell version chowned the directory only, so a root-owned key file inside it
    started the container and the application could not read the key.

    Called directly with a uid that is not this file's owner, because a non-root test cannot create
    a file owned by somebody else. ``test_a_symlink_inside_the_key_directory_refuses`` is what
    proves the call is wired into ``prepare_key_directory``.
    """
    key_dir = _dir(tmp_path)
    (key_dir / "master.key").write_text("")
    adopted: list[object] = []
    monkeypatch.setattr(os, "fchown", lambda *a, **k: adopted.append(a))
    monkeypatch.setattr(os, "chown", lambda *a, **k: adopted.append(a))
    fd = os.open(str(key_dir), os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(Refused) as refused:
            entrypoint._contents_belong_to_runtime_user(fd, str(key_dir), SOMEONE_ELSE)
    finally:
        os.close(fd)
    assert "master.key" in str(refused.value)
    assert f"owned by uid {ME}" in str(refused.value)
    assert "named rather than adopted" in str(refused.value)
    assert adopted == [], "key material is named, never chowned"


def test_a_symlink_inside_the_key_directory_refuses(tmp_path: Path) -> None:
    key_dir = _dir(tmp_path)
    (key_dir / "sneaky").symlink_to("/etc/shadow")
    with pytest.raises(Refused) as refused:
        _prepare(key_dir)
    assert "sneaky" in str(refused.value)
    assert "symbolic link" in str(refused.value)


# ---------------------------------------------------------------------------
# The create probe, and its third outcome
# ---------------------------------------------------------------------------


def test_the_probe_leaves_nothing_behind(tmp_path: Path) -> None:
    key_dir = _dir(tmp_path)
    _prepare(key_dir)
    assert list(key_dir.iterdir()) == [], "the probe file must be removed"


def test_a_probe_that_could_not_answer_is_not_read_as_unusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reason this is Python: "I could not determine" is its own outcome that refuses with its
    own sentence, never a falsy value standing in for "no"."""
    monkeypatch.setattr(entrypoint, "_can_create_in", lambda *a, **k: entrypoint._PROBE_FAILED)
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path))
    assert "could not test whether" in str(refused.value)
    assert "not the same as finding it unusable" in str(refused.value)


def test_a_denied_probe_says_the_directory_cannot_hold_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(entrypoint, "_can_create_in", lambda *a, **k: entrypoint._PROBE_DENIED)
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path))
    assert "cannot hold a file" in str(refused.value)


def test_a_probe_error_that_is_not_a_permission_answer_is_raised_not_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``os.access`` would have folded EIO and ESTALE into the same "no" as a denial. The probe
    raises for anything that is not a permission answer, so it cannot become a verdict."""
    real_open = os.open

    def flaky(path: object, *a: object, **k: object) -> int:
        if isinstance(path, str) and entrypoint._PROBE_PREFIX in path:
            raise OSError(errno.EIO, "Input/output error")
        return real_open(path, *a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", flaky)
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path))
    assert "could not test whether" in str(refused.value)
    assert "Input/output error" in str(refused.value)


def test_a_permission_answer_from_the_probe_is_a_denial_not_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mirror of the test above, so "raises for anything that is not a permission answer"
    cannot pass by raising for everything."""
    real_open = os.open

    def denied(path: object, *a: object, **k: object) -> int:
        if isinstance(path, str) and entrypoint._PROBE_PREFIX in path:
            raise OSError(errno.EACCES, "Permission denied")
        return real_open(path, *a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", denied)
    with pytest.raises(Refused) as refused:
        _prepare(_dir(tmp_path))
    assert "cannot hold a file" in str(refused.value)


# ---------------------------------------------------------------------------
# Identity and the drop
# ---------------------------------------------------------------------------


@_linux_identity_only
def test_privilege_is_judged_on_every_uid_not_only_the_real_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REGRESSION. ``getuid()`` alone is the real uid, so a process with real uid 10001 and
    effective uid 0 read as unprivileged, skipped the drop, and would have exec'd the application
    holding effective root."""
    monkeypatch.setattr(os, "getresuid", lambda: (EXPECTED_UID, 0, 0))
    assert holds_privilege() is True
    monkeypatch.setattr(os, "getresuid", lambda: (EXPECTED_UID,) * 3)
    assert holds_privilege() is False


def test_the_runtime_user_must_be_the_uid_the_install_prepares_mounts_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Drifted:
        pw_uid = EXPECTED_UID + 1
        pw_gid = 999

    monkeypatch.setattr(entrypoint.pwd, "getpwnam", lambda _name: Drifted())
    with pytest.raises(Refused) as refused:
        runtime_identity()
    assert f"uid {EXPECTED_UID + 1}" in str(refused.value)


def test_an_image_without_the_runtime_user_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(_name: str) -> object:
        raise KeyError(_name)

    monkeypatch.setattr(entrypoint.pwd, "getpwnam", missing)
    with pytest.raises(Refused) as refused:
        runtime_identity()
    assert "has no 'oaf' user" in str(refused.value)


@_linux_identity_only
def test_the_drop_sets_groups_before_the_uid_and_reads_the_result_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    monkeypatch.setattr(os, "setgroups", lambda _g: order.append("setgroups"))
    monkeypatch.setattr(os, "initgroups", lambda _u, _g: order.append("initgroups"))
    monkeypatch.setattr(os, "setgid", lambda _g: order.append("setgid"))
    monkeypatch.setattr(os, "setuid", lambda _u: order.append("setuid"))
    monkeypatch.setattr(os, "getresuid", lambda: (EXPECTED_UID,) * 3)
    monkeypatch.setattr(os, "getresgid", lambda: (999,) * 3)
    drop_privileges(EXPECTED_UID, 999)
    assert order == ["setgroups", "initgroups", "setgid", "setuid"]
    assert order[-1] == "setuid", "the uid goes last or the groups are stranded"


@_linux_identity_only
def test_a_drop_that_did_not_take_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("setgroups", "setgid", "setuid"):
        monkeypatch.setattr(os, name, lambda *_a: None)
    monkeypatch.setattr(os, "initgroups", lambda *_a: None)
    monkeypatch.setattr(os, "getresuid", lambda: (0, 0, 0))
    monkeypatch.setattr(os, "getresgid", lambda: (0, 0, 0))
    with pytest.raises(Refused) as refused:
        drop_privileges(EXPECTED_UID, 999)
    assert "privileges were not dropped" in str(refused.value)


@_linux_identity_only
def test_the_probe_and_the_drop_take_the_same_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    """They share ``become``, so the probe cannot test a different identity from the one that runs
    -- it was clearing the supplementary groups the drop then restored.

    The previous version of this test proved the probe half by reading ``__doc__``, which would
    have passed if the probe stopped calling ``become`` altogether."""
    calls: list[tuple[str, int, int]] = []
    monkeypatch.setattr(entrypoint, "become", lambda u, g: calls.append(("become", u, g)))
    monkeypatch.setattr(os, "getresuid", lambda: (EXPECTED_UID,) * 3)
    monkeypatch.setattr(os, "getresgid", lambda: (999,) * 3)
    monkeypatch.setattr(entrypoint, "_try_create", lambda _p: True)
    drop_privileges(EXPECTED_UID, 999)
    assert entrypoint._probe_child_status("/anywhere", EXPECTED_UID, 999) == entrypoint._PROBE_OK
    assert calls == [("become", EXPECTED_UID, 999), ("become", EXPECTED_UID, 999)]


def test_the_probe_child_turns_an_unexpected_failure_into_could_not_determine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An exception escaping the forked child makes the interpreter exit 1, which the parent reads
    as *denied* -- so the third outcome would be lost in the fork, which is the whole point."""
    monkeypatch.setattr(entrypoint, "become", lambda _u, _g: None)

    def broken(_path: str) -> bool:
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(entrypoint, "_try_create", broken)
    status = entrypoint._probe_child_status("/anywhere", ME, MY_GID)
    assert status == entrypoint._PROBE_FAILED
    assert status != entrypoint._PROBE_DENIED


def test_the_probe_child_reports_denied_separately_from_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(entrypoint, "become", lambda _u, _g: None)
    monkeypatch.setattr(entrypoint, "_try_create", lambda _p: False)
    assert entrypoint._probe_child_status("/anywhere", ME, MY_GID) == entrypoint._PROBE_DENIED


def test_the_probe_is_handed_the_path_not_the_parents_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The probe used to create through the descriptor the parent already held, which skips path
    traversal -- so a leaf the runtime user owns under a parent it cannot enter passed, and the
    application then got EACCES opening the same path by name after exec.

    This asserts the argument rather than staging the scenario: unprivileged, the leaf's own open
    fails on traversal before the probe is ever called, so a test built from that fixture passes
    whatever the probe does. The scenario itself is measured as root against the built image.
    """
    key_dir = _dir(tmp_path)
    handed: list[object] = []

    def record(target: object, *a: object, **k: object) -> int:
        handed.append(target)
        return entrypoint._PROBE_OK

    monkeypatch.setattr(entrypoint, "_can_create_in", record)
    _prepare(key_dir)
    assert handed == [str(key_dir)], "a descriptor here skips the traversal the application does"


def test_the_privileged_fork_maps_an_unknown_child_status_to_could_not_determine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The branch every real run takes, and it had no test at all: the one service that mounts the
    key volume starts as root, so production always forks. An unexpected child status must become
    "could not determine", never "not allowed"."""
    monkeypatch.setattr(entrypoint, "_probe_child_status", lambda *_a: 7)
    verdict = entrypoint._can_create_in(str(_dir(tmp_path)), ME, MY_GID, am_privileged=True)
    assert verdict == entrypoint._PROBE_FAILED
    assert verdict != entrypoint._PROBE_DENIED


def test_the_privileged_fork_carries_the_childs_verdicts_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mirror, so the mapping above cannot pass by returning FAILED for everything."""
    key_dir = str(_dir(tmp_path))
    for status in (entrypoint._PROBE_OK, entrypoint._PROBE_DENIED, entrypoint._PROBE_FAILED):
        monkeypatch.setattr(entrypoint, "_probe_child_status", lambda *_a, s=status: s)
        assert entrypoint._can_create_in(key_dir, ME, MY_GID, am_privileged=True) == status


def test_a_failed_drop_is_refused_as_the_drop_not_as_the_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``become`` raising used to escape to ``main``'s OSError handler, which printed "cannot run
    'uvicorn'" -- a true refusal blaming the command for something that happened to the identity."""

    def denied(_u: int, _g: int) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(entrypoint, "become", denied)
    monkeypatch.setattr(entrypoint, "runtime_identity", lambda: (EXPECTED_UID, 999))
    monkeypatch.setattr(entrypoint, "holds_privilege", lambda: True)
    monkeypatch.delenv(entrypoint.KEY_DIR_ENV, raising=False)
    assert main(["uvicorn"]) == 1
    err = capsys.readouterr().err
    assert "could not become oaf" in err
    assert "cannot run" not in err


def test_the_contents_are_checked_before_ownership_is_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Order matters: taking ownership first and refusing second leaves the directory writable by
    the runtime user, which could then unlink the material it was refused for."""
    key_dir = _dir(tmp_path)
    (key_dir / "sneaky").symlink_to("/etc/shadow")
    chowned: list[object] = []
    monkeypatch.setattr(os, "fchown", lambda *a, **k: chowned.append(a))
    with pytest.raises(Refused):
        _prepare(key_dir, uid=SOMEONE_ELSE, priv=True)
    assert chowned == [], "refused before the chown, not after it"


def test_a_live_intermediate_symlink_is_traversable_and_not_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``/var/run -> /run`` exists in this base image. Refusing a live link said "mkdir could not
    traverse it either", which is false -- and the present-leaf path follows intermediate links
    anyway, so refusing here was inconsistent as well."""
    real = _dir(tmp_path, "real")
    link = tmp_path / "live"
    link.symlink_to(real)
    monkeypatch.chdir(tmp_path)
    _prepare(link / "keys")
    assert not (real / "keys").exists(), "still left for the application"


def test_a_stale_probe_file_does_not_poison_the_directory(tmp_path: Path) -> None:
    """A fixed probe name is left behind by a process killed between the create and the unlink, and
    every later start then meets EEXIST. The name carries the pid and random bytes."""
    key_dir = _dir(tmp_path)
    # Exactly the name a fixed-name implementation would use, so the collision is real.
    (key_dir / entrypoint._PROBE_PREFIX).write_text("left behind by a killed process")
    _prepare(key_dir)
    _prepare(key_dir)
    # The stale file stays: deleting material in the key directory is not this entry point's
    # business. What must not happen is a refusal, or a second probe file piling up beside it.
    assert sorted(e.name for e in key_dir.iterdir()) == [entrypoint._PROBE_PREFIX]


# ---------------------------------------------------------------------------
# main()
#
# A case here whose subject is not the privilege branch pins ``holds_privilege`` rather than letting
# the real one run. That states the unprivileged assumption these cases already depended on
# silently, and it keeps a case about exec or the key directory from reaching a Linux-only identity
# call on the way through ``main``. The two cases that ARE about the branch pin it to the value they
# are testing.
# ---------------------------------------------------------------------------


def test_an_empty_command_refuses(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 1
    assert "no command to run" in capsys.readouterr().err


def test_a_command_that_cannot_be_run_says_so(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(entrypoint, "runtime_identity", lambda: (ME, MY_GID))
    monkeypatch.setattr(entrypoint, "holds_privilege", lambda: False)
    monkeypatch.delenv(entrypoint.KEY_DIR_ENV, raising=False)
    assert main(["/nonexistent/please"]) == 1
    assert "cannot run '/nonexistent/please'" in capsys.readouterr().err


def test_the_command_is_exec_ed_with_its_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    """The second documented entry point arrives as arguments and must be passed through whole."""
    seen: list[object] = []
    monkeypatch.setattr(entrypoint, "runtime_identity", lambda: (ME, MY_GID))
    monkeypatch.setattr(entrypoint, "holds_privilege", lambda: False)
    monkeypatch.delenv(entrypoint.KEY_DIR_ENV, raising=False)
    monkeypatch.setattr(os, "execvp", lambda f, a: seen.append((f, list(a))))
    auth = ["uvicorn", "oaf_api.auth_app:create_auth_app", "--factory", "--port", "8001"]
    main(auth)
    assert seen == [("uvicorn", auth)]


def test_an_unset_key_directory_prepares_nothing_and_still_runs_the_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``api-internal``, ``bootstrap`` and ``migrate-api`` run this image with no key volume. The
    command half is asserted too, so the test cannot pass for a ``main`` that returns early."""
    monkeypatch.setattr(entrypoint, "runtime_identity", lambda: (ME, MY_GID))
    monkeypatch.setattr(entrypoint, "holds_privilege", lambda: False)
    monkeypatch.delenv(entrypoint.KEY_DIR_ENV, raising=False)
    order: list[str] = []
    monkeypatch.setattr(entrypoint, "prepare_key_directory", lambda *a, **k: order.append("prep"))
    monkeypatch.setattr(os, "execvp", lambda _f, _a: order.append("exec"))
    main(["/bin/true"])
    assert order == ["exec"]


def test_a_configured_key_directory_is_actually_prepared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_dir = _dir(tmp_path)
    seen: list[tuple[object, ...]] = []
    monkeypatch.setattr(entrypoint, "runtime_identity", lambda: (ME, MY_GID))
    monkeypatch.setattr(entrypoint, "holds_privilege", lambda: False)
    monkeypatch.setenv(entrypoint.KEY_DIR_ENV, str(key_dir))
    monkeypatch.setattr(entrypoint, "prepare_key_directory", lambda *a, **k: seen.append(a))
    monkeypatch.setattr(os, "execvp", lambda _f, _a: None)
    main(["/bin/true"])
    assert seen == [(str(key_dir), ME, MY_GID)]


def test_starting_privileged_drops_before_the_command_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Skipping the drop is the worst thing the suite could miss: the whole point is that the
    application is never served as root."""
    order: list[str] = []
    monkeypatch.setattr(entrypoint, "runtime_identity", lambda: (EXPECTED_UID, 999))
    monkeypatch.delenv(entrypoint.KEY_DIR_ENV, raising=False)
    monkeypatch.setattr(entrypoint, "holds_privilege", lambda: True)
    monkeypatch.setattr(entrypoint, "drop_privileges", lambda _u, _g: order.append("drop"))
    monkeypatch.setattr(os, "execvp", lambda _f, _a: order.append("exec"))
    main(["/bin/true"])
    assert order == ["drop", "exec"]


def test_starting_unprivileged_does_not_try_to_drop(monkeypatch: pytest.MonkeyPatch) -> None:
    """The mirror, so the test above cannot pass by dropping unconditionally."""
    order: list[str] = []
    monkeypatch.setattr(entrypoint, "runtime_identity", lambda: (ME, MY_GID))
    monkeypatch.delenv(entrypoint.KEY_DIR_ENV, raising=False)
    monkeypatch.setattr(entrypoint, "holds_privilege", lambda: False)
    monkeypatch.setattr(entrypoint, "drop_privileges", lambda _u, _g: order.append("drop"))
    monkeypatch.setattr(os, "execvp", lambda _f, _a: order.append("exec"))
    main(["/bin/true"])
    assert order == ["exec"]


# ---------------------------------------------------------------------------
# REGRESSION: nothing on PATH participates in the decision
# ---------------------------------------------------------------------------


def test_a_hostile_path_cannot_change_the_decision(tmp_path: Path) -> None:
    """REGRESSION, and the one that demonstrates why this is Python.

    The shell version asked ``id -u`` for the current uid. A planted ``id`` that failed made the
    comparison merely false and the process **served as root**. Here every answer comes from a
    syscall.

    It drives ``prepare_key_directory`` rather than ``main`` on purpose: ``main`` resolves the
    runtime user first, and on a host with no ``oaf`` account both runs would refuse there and never
    reach the path logic -- which is how an earlier version of this test passed while proving
    nothing.
    """
    hostile = tmp_path / "hostile"
    hostile.mkdir()
    for tool in ("id", "stat", "chown", "chmod", "setpriv", "test", "ls", "sh"):
        planted = hostile / tool
        planted.write_text("#!/bin/sh\necho 0\nexit 1\n")
        planted.chmod(0o755)

    a_file = tmp_path / "not-a-dir"
    a_file.write_text("")
    src_root = str(Path(entrypoint.__file__).parents[1])  # .../src, where the package is
    program = (
        "from oaf_api.entrypoint import prepare_key_directory, Refused\n"
        "import sys\n"
        "try:\n"
        f"    prepare_key_directory({str(a_file)!r}, {ME}, {MY_GID}, am_privileged=False)\n"
        "except Refused as exc:\n"
        "    print(exc, file=sys.stderr); sys.exit(1)\n"
    )

    def run(path: str) -> tuple[int, str]:
        done = subprocess.run(
            [sys.executable, "-c", program],
            capture_output=True,
            text=True,
            env={"PATH": path, "PYTHONPATH": src_root},
            check=False,
        )
        return done.returncode, done.stderr

    poisoned = run(str(hostile))
    clean = run("/usr/bin:/bin")
    assert poisoned == clean, "something on PATH reached the decision"
    assert poisoned[0] == 1, poisoned
    assert "exists and is not a directory" in poisoned[1], poisoned


def test_a_fifo_refuses_rather_than_blocking_the_open(tmp_path: Path) -> None:
    """Measured: with ``O_DIRECTORY`` a FIFO gave the same ENOTDIR as a symlink and a file, and
    without ``O_NONBLOCK`` an ``O_RDONLY`` open on one blocks. Neither is acceptable in an entry
    point, so the flags are chosen to make this a distinct, prompt refusal."""
    fifo = tmp_path / "a-fifo"
    os.mkfifo(fifo)
    with pytest.raises(Refused) as refused:
        _prepare(fifo)
    assert "exists and is not a directory" in str(refused.value)


def test_a_path_whose_parent_is_a_file_refuses_distinctly(tmp_path: Path) -> None:
    """ENOTDIR from a component of the path is a different fault from the leaf being a file, and
    says so, rather than both arriving as one message."""
    a_file = tmp_path / "parent-is-a-file"
    a_file.write_text("")
    with pytest.raises(Refused) as refused:
        _prepare(a_file / "keys")
    assert "a component of the master-key directory path" in str(refused.value)


def test_a_dangling_intermediate_component_refuses_rather_than_reading_as_absent(
    tmp_path: Path,
) -> None:
    """``os.path.exists`` answered in a bool, so a dangling symlink in the middle of the path read
    as "not there", the parent probe succeeded one level up, and the container started -- while the
    application's own mkdir could not traverse the dangling link."""
    link = tmp_path / "dangling"
    link.symlink_to(tmp_path / "nothing-here")
    with pytest.raises(Refused) as refused:
        _prepare(link / "keys")
    assert "is a symbolic link" in str(refused.value)
    assert "mkdir could not traverse it either" in str(refused.value)


def test_a_relative_configured_path_is_not_judged_against_the_filesystem_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``dirname("keys")`` is the empty string, which was read as "/" -- so an ordinary relative
    configuration was refused for not being able to write the filesystem root."""
    monkeypatch.chdir(tmp_path)
    _prepare("keys")
    assert not (tmp_path / "keys").exists(), "still left for the application to create"


def test_a_parent_that_exists_and_is_not_a_directory_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Injected, because reaching this for real needs the path to change between the open and the
    walk: a parent that is already a file makes the leaf's own open fail with ENOTDIR first, which
    is a different and better-named refusal. The branch is kept for the racing case and pinned here
    so it is not dead weight."""
    real_lstat = os.lstat
    ancestor = str(tmp_path)

    def not_a_dir(path: object, *a: object, **k: object) -> object:
        if path == ancestor:
            return real_lstat(tmp_path / "pretend-file")
        return real_lstat(path, *a, **k)  # type: ignore[arg-type]

    (tmp_path / "pretend-file").write_text("")
    monkeypatch.setattr(os, "lstat", not_a_dir)
    with pytest.raises(Refused) as refused:
        _prepare(tmp_path / "keys")
    assert "is not a directory" in str(refused.value)
