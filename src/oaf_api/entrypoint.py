# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The api image's entry point: make the master-key directory usable by the runtime user, then run
the container's command as that user.

Why this exists. A fresh named volume is root-owned, and ``LocalFileMasterKey._ensure_directory``
(``oaf_api.m03_vault.master``) calls ``os.chmod`` on the directory it was given, which fails with
EPERM for a directory the process does not own -- and writing key files into it fails too. Taking
ownership is the one part only root can do; the *mode* the application sets itself. Before this,
``secrets-init`` held the whole master-key volume in order to do that chown, which handed a one-shot
image the key that unwraps the vault (OpenAgenticFramework#189, oaf-api#227).

The image keeps ``USER oaf``, so this normally runs unprivileged. Compose grants ``user: "0:0"`` to
the one service that holds the volume (OpenAgenticFramework#211), and only then is there any
privilege to drop.

**Why this is Python and not a shell script.** It was a shell script for two review rounds, and both
rounds found the same fault in different clothes: ``test`` and ``$(...)`` collapse *"I could not
determine"* into falsy. An unsearchable parent, a path spelled ``/a-file/``, a dangling link and a
trailing-slash symlink all read as "absent" and started the container; a broken ``id`` on ``PATH``
made the uid comparison merely false and the process **served as root**. Three patches to one
presence check is the signal to replace the mechanism rather than patch it again. Shell
cannot report
errno. Here ENOENT, EACCES and ENOTDIR reach three different outcomes, the uids come from
``getresuid`` and cannot come back as a falsy failure, and no decision consults ``PATH`` or parses
an option. (``execvp`` still searches ``PATH`` for the command, after the drop -- that is the
command's own resolution, not a decision this makes.)

The three states of the configured path are deliberately different, and only one of them is silent:

- **unset** -- this process builds no vault at all (``build_vault`` answers ``vault.unavailable``).
  Normal for ``api-internal``, ``bootstrap`` and ``migrate-api``, which run this image with no key
  volume.
- **absent** (ENOENT, and only ENOENT) -- the application creates it, with the right mode, as the
  running user. Creating it here would place key material in the container's writable layer rather
  than the volume, which is a silent success.
- **present, or unanswerable** -- prepare it, or refuse. A path that is not a directory, one we
  cannot look at, one holding material the runtime user does not own, and one the runtime user
  cannot create files in are all configured key directories that will not hold keys.

**The directory is mutated through one descriptor.** Resolving the path by name for each step is a
window: the volume can be held by a second container, which can replace what was checked between
the check and the action -- and ``chmod`` by name follows a symlink substituted in that window, so
a root entry point can be made to set the mode of something else entirely. So the leaf is opened
once with ``O_NOFOLLOW`` and the ownership and mode are set with ``fchown`` and ``fchmod`` against
that descriptor.

**Three limits of that, stated because they are real and this entry point cannot close them.**

- ``O_NOFOLLOW`` protects the **final** component only. A symlink substituted for an intermediate
  component is still followed, and closing that needs ``openat2(RESOLVE_NO_SYMLINKS)`` or a
  component-by-component descriptor walk. In this install the volume is mounted directly at the
  leaf (``compose.yaml`` mounts ``oaf-master-keys`` at ``/run/oaf/master-keys``), so the
  intermediate components are the container's own filesystem rather than shared storage, and
  writing them already requires being root inside this container.
- **The application re-resolves the path by name after ``execvp``.** Nothing an entry point checks
  can be guaranteed still true then. The checks narrow the ordinary failures -- a fresh root-owned
  volume, a misconfigured path, material the runtime user cannot read -- and are not a defence
  against a co-tenant racing the exec.
- A directory the runtime user owns at mode ``0000`` cannot be opened even by its owner, so it is
  refused rather than repaired. Repairing it would need a ``chmod`` by **name** as root, which is
  the hazard the descriptor exists to avoid; a fix that re-opens it is not a fix.
"""

from __future__ import annotations

import contextlib
import errno
import os
import pwd
import secrets
import stat
import sys
from collections.abc import Sequence

RUNTIME_USER = "oaf"
#: The Dockerfile pins ``useradd --system --uid 10001``, and the compose file chowns this image's
#: mounts to that number by hand in ``secrets-init``'s entry point. The uid is a contract between
#: the image and the compose file rather than an internal detail of either, so a drifted user is a
#: refusal: mounts prepared for 10001 would not reach it.
EXPECTED_UID = 10001
KEY_DIR_ENV = "OAF_MASTER_KEY_DIR"
KEY_DIR_MODE = 0o700
#: A fresh name each time. A fixed one is left behind by a process killed between the create and
#: the unlink, and every later start then meets EEXIST and refuses a directory that is fine.
_PROBE_PREFIX = ".oaf-entrypoint-probe."

#: Errnos that are a definite "the runtime user cannot use this". Anything else from the probe is
#: "I could not determine", which is a third outcome and not a verdict.
_DENIED = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})

_PROBE_OK = 0
_PROBE_DENIED = 1
_PROBE_FAILED = 2


class Refused(Exception):
    """Something the entry point cannot make right, so the container does not start.

    Every message names the path and what about it could not be fixed, because the alternative is an
    install that fails later somewhere that does not mention the key directory at all.
    """


def holds_privilege() -> bool:
    """Whether this process can act as root, by any of its three uids.

    ``getuid()`` alone is the real uid, so a process with real uid 10001 and **effective** uid 0 --
    which a privileged launcher can produce -- would read as unprivileged, skip the drop, and exec
    the application holding effective root. The guarantee is about what the process can do, not
    about which of its uids was asked.
    """
    return 0 in os.getresuid()


def runtime_identity() -> tuple[int, int]:
    """The uid and gid to run as, refusing an image whose runtime user is not the one the rest of
    the install prepares mounts for."""
    try:
        entry = pwd.getpwnam(RUNTIME_USER)
    except KeyError:
        raise Refused(
            f"the image has no {RUNTIME_USER!r} user, so there is no uid to run as"
        ) from None
    if entry.pw_uid != EXPECTED_UID:
        raise Refused(
            f"the image's {RUNTIME_USER!r} user is uid {entry.pw_uid}, not the {EXPECTED_UID} this "
            f"image and the compose file agree on; mounts prepared for {EXPECTED_UID} would not "
            f"reach it"
        )
    return entry.pw_uid, entry.pw_gid


def become(uid: int, gid: int) -> None:
    """Take on the runtime identity, groups first.

    Order is not recoverable: once the uid is dropped the groups can no longer be set, so a reversed
    order leaves supplementary groups in place while every call still returns normally. Used by both
    the real drop and the usability probe, so the identity that is tested is the identity that runs
    -- a probe that cleared the supplementary groups would refuse a directory reachable only
    through one of them.
    """
    os.setgroups([])
    os.initgroups(RUNTIME_USER, gid)
    os.setgid(gid)
    os.setuid(uid)


def drop_privileges(uid: int, gid: int) -> None:
    """Become `uid` and refuse unless it took. The result is read back rather than inferred.

    A failure to drop is refused *here*, naming the drop. Letting the ``OSError`` reach ``main``
    printed "cannot run 'uvicorn': Operation not permitted", which blames the command for something
    that happened to the identity -- a true refusal with a misleading cause.
    """
    try:
        become(uid, gid)
    except OSError as exc:
        raise Refused(
            f"could not become {RUNTIME_USER} (uid {uid}, gid {gid}): {exc.strerror}"
        ) from None
    if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid):
        raise Refused(
            f"privileges were not dropped: uids are {os.getresuid()} and gids are "
            f"{os.getresgid()}, not {RUNTIME_USER} (uid {uid}, gid {gid})"
        )


def _can_create_in(path: str, uid: int, gid: int, *, am_privileged: bool) -> int:
    """Whether the runtime user can create a file in `path`.

    Creating a file is the capability the application actually needs, so it is the thing tested --
    rather than ``os.access``, which answers in a bool and so folds EIO, ESTALE and a path that
    moved under it into the same "no" as a permission denial. From a privileged process the question
    has to be asked with the runtime user's credentials, so it is asked in a forked child.
    """
    if not am_privileged:
        return _PROBE_OK if _try_create(path) else _PROBE_DENIED

    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        os._exit(_probe_child_status(path, uid, gid))

    waited, status = os.waitpid(pid, 0)
    if waited != pid:
        return _PROBE_FAILED
    code = os.waitstatus_to_exitcode(status)
    return code if code in (_PROBE_OK, _PROBE_DENIED, _PROBE_FAILED) else _PROBE_FAILED


def _probe_child_status(path: str, uid: int, gid: int) -> int:
    """The probe, as the runtime user, resolved **by name**.

    By name and not through the descriptor the privileged parent already holds: creating through an
    inherited ``dir_fd`` skips path traversal entirely, so a leaf chowned to the runtime user under
    a parent it cannot enter would pass here while the application -- which opens the path by name
    after ``execvp`` -- gets EACCES.

    And every unexpected failure is ``_PROBE_FAILED``, not an exception. An exception escaping the
    child makes the interpreter exit 1, which the parent reads as *denied* -- so the third outcome
    this module exists to preserve would be lost in the fork.
    """
    try:
        become(uid, gid)
    except OSError:
        return _PROBE_FAILED
    try:
        return _PROBE_OK if _try_create(path) else _PROBE_DENIED
    except BaseException:  # noqa: BLE001 - any failure here means "could not determine"
        return _PROBE_FAILED


def _try_create(path: str) -> bool:
    """True if a file can be made and removed in `path`. Raises for anything that is not a
    permission answer, so "I could not determine" cannot be read as "not allowed"."""
    name = os.path.join(path, f"{_PROBE_PREFIX}{os.getpid()}.{secrets.token_hex(8)}")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, 0o600)
    except OSError as exc:
        if exc.errno in _DENIED:
            return False
        raise
    try:
        os.close(fd)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(name)
    return True


def _nearest_existing(path: str) -> str:
    """The closest ancestor of `path` that exists and is a usable directory.

    ``os.lstat`` and errno rather than ``os.path.exists``, which answers in a bool and so folds a
    dangling symlink and a permission error into "not there" -- the collapse this module exists to
    avoid. A component that exists and is **not** a usable directory is a refusal, not something to
    walk past: the application's own ``mkdir`` could not traverse it either.

    The path is made absolute first, because ``dirname`` of a relative leaf is ``""``, which would
    otherwise be read as the filesystem root and refuse an ordinary relative configuration.
    """
    here = os.path.dirname(os.path.abspath(path.rstrip("/") or "/")) or "/"
    while True:
        try:
            info = os.lstat(here)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                raise Refused(
                    f"cannot examine {here}, a parent of the master-key directory {path}: "
                    f"{exc.strerror}. This is not the same as it being absent"
                ) from None
            parent = os.path.dirname(here)
            if parent == here:
                raise Refused(
                    f"no existing parent of the master-key directory {path} could be found"
                ) from None
            here = parent
            continue
        if stat.S_ISLNK(info.st_mode):
            # A *live* link is traversable -- `mkdir` follows one without difficulty, and the
            # present-leaf path above follows intermediate links too, so refusing it here would be
            # both false and inconsistent. Only a dangling one stops anything.
            try:
                through = os.stat(here)
            except OSError as exc:
                raise Refused(
                    f"{here}, a parent of the master-key directory {path}, is a symbolic link that "
                    f"leads nowhere ({exc.strerror}); the application's own mkdir could not "
                    f"traverse it either"
                ) from None
            if not stat.S_ISDIR(through.st_mode):
                raise Refused(
                    f"{here}, a parent of the master-key directory {path}, is a symbolic link to "
                    f"something that is not a directory"
                )
            return here
        if not stat.S_ISDIR(info.st_mode):
            raise Refused(
                f"{here}, a parent of the master-key directory {path}, is not a directory"
            )
        return here


def _absent_is_fine(path: str, uid: int, gid: int, *, am_privileged: bool) -> None:
    """Refuse an absent leaf the application could not create either.

    ``mkdir(parents=True)`` still needs the nearest existing ancestor to be writable by the running
    user, so "the application creates it" is only true when it can.
    """
    ancestor = _nearest_existing(path)
    try:
        verdict = _can_create_in(ancestor, uid, gid, am_privileged=am_privileged)
    except OSError as exc:
        raise Refused(
            f"could not test whether {RUNTIME_USER} could create the master-key directory {path} "
            f"in {ancestor}: {exc.strerror}. This is not the same as finding it impossible"
        ) from None
    if verdict == _PROBE_FAILED:
        raise Refused(
            f"could not test whether {RUNTIME_USER} could create the master-key directory {path} "
            f"in {ancestor}. This is not the same as finding it impossible, and starting on an "
            f"unanswered question is what this entry point exists to avoid"
        )
    if verdict == _PROBE_DENIED:
        raise Refused(
            f"the master-key directory {path} does not exist and {RUNTIME_USER} cannot create it: "
            f"{ancestor} is not writable by it, so the application's own mkdir would fail too"
        )


def prepare_key_directory(path: str, uid: int, gid: int, *, am_privileged: bool) -> None:
    """Make `path` a directory `uid` can hold keys in, or refuse saying why."""
    # The trailing slash is stripped because `O_NOFOLLOW` applies to the final component, and with
    # a slash the final component is empty -- so `/link/` would be opened as its target.
    probe = path.rstrip("/") or "/"
    # `O_NOFOLLOW` without `O_DIRECTORY`, and the kind read from the descriptor afterwards.
    # Measured: with `O_DIRECTORY` set, a symlink, a dangling symlink, a plain file and a FIFO all
    # fail with the same ENOTDIR, which is the collapse this module exists to avoid. Without it,
    # a link gives ELOOP, a non-directory opens and is identified by `fstat`, and the four cases
    # stay distinct. `O_NONBLOCK` is what stops a FIFO blocking the open.
    try:
        dir_fd = os.open(probe, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            _absent_is_fine(path, uid, gid, am_privileged=am_privileged)
            return
        if exc.errno == errno.ELOOP:
            raise Refused(
                f"the master-key directory {path} is a symbolic link, which the application "
                f"refuses too, so this refuses it rather than preparing some other directory"
            ) from None
        if exc.errno == errno.ENOTDIR:
            raise Refused(
                f"a component of the master-key directory path {path} is not a directory"
            ) from None
        # EACCES, EIO, ESTALE, ENAMETOOLONG: the question was not answered, and none of them means
        # "there is nothing there".
        raise Refused(
            f"cannot open the master-key directory {path}: {exc.strerror}. This is not the same as "
            f"it being absent, so the container does not start"
        ) from None
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise Refused(f"the master-key directory {path} exists and is not a directory")
        _prepare_open_directory(dir_fd, probe, path, uid, gid, am_privileged=am_privileged)
    finally:
        os.close(dir_fd)


def _prepare_open_directory(
    dir_fd: int, probe: str, path: str, uid: int, gid: int, *, am_privileged: bool
) -> None:
    # Before the chown, not after. Taking ownership first and refusing second leaves the directory
    # writable by the runtime user, which could then unlink or rename the very material it was
    # refused for. Nothing in this check needs ownership.
    _contents_belong_to_runtime_user(dir_fd, path, uid)

    owner = os.fstat(dir_fd).st_uid
    if owner != uid:
        if not am_privileged:
            raise Refused(
                f"the master-key directory {path} is owned by uid {owner}, not by {RUNTIME_USER} "
                f"(uid {uid}), and this process cannot change it. Start this service with "
                f'user: "0:0" so the entry point can take ownership, or hand it a directory the '
                f"runtime user already owns"
            )
        try:
            os.fchown(dir_fd, uid, gid)
        except OSError as exc:
            raise Refused(
                f"cannot take ownership of the master-key directory {path}: {exc.strerror}"
            ) from None
        if os.fstat(dir_fd).st_uid != uid:
            raise Refused(
                f"took ownership of {path} and it is still owned by uid {os.fstat(dir_fd).st_uid}"
            )

    # Set the mode rather than judging it. The owner may always chmod, so a directory the runtime
    # user owns at 0500 is repairable and refusing it would be a false refusal -- the application
    # chmods it to the same value on the way past.
    try:
        os.fchmod(dir_fd, KEY_DIR_MODE)
    except OSError as exc:
        raise Refused(
            f"cannot set the mode of the master-key directory {path}: {exc.strerror}"
        ) from None

    try:
        verdict = _can_create_in(probe, uid, gid, am_privileged=am_privileged)
    except OSError as exc:
        raise Refused(
            f"could not test whether {RUNTIME_USER} can use the master-key directory {path}: "
            f"{exc.strerror}. This is not the same as finding it unusable"
        ) from None
    if verdict == _PROBE_FAILED:
        raise Refused(
            f"could not test whether {RUNTIME_USER} can use the master-key directory {path}. This "
            f"is not the same as finding it unusable, and starting on an unanswered question is "
            f"what this entry point exists to avoid"
        )
    if verdict == _PROBE_DENIED:
        raise Refused(
            f"the master-key directory {path} is owned by {RUNTIME_USER} (uid {uid}) and still "
            f"cannot hold a file: it needs write and search permission. A parent directory "
            f"{RUNTIME_USER} cannot enter reaches this; a read-only mount is refused earlier, at "
            f"the mode"
        )


def _contents_belong_to_runtime_user(dir_fd: int, path: str, uid: int) -> None:
    """Refuse key material the runtime user does not own, naming the file.

    The directory's **own entries**, one level. That is where the application puts both kinds of
    material -- a key file per id, and ``<key_id>.sealed`` beside it -- so there is no deeper tree
    in the layout this guards. A subdirectory's contents are not examined, and walking one would
    mean following whatever is inside it.

    **Deliberately not repaired.** Adopting material this process did not write is not the entry
    point's business: it exists to narrow privilege, and a root process that rewrites the ownership
    of whatever it finds on a volume is the opposite of that. The specific unsafe implementation
    being avoided is a chown that walks the tree by name, which follows a link planted in it and
    changes the owner of its target -- but even a descriptor-relative, no-follow version would be
    adopting somebody else's files, so this names them and stops.
    """
    try:
        names = sorted(os.listdir(dir_fd))
    except OSError as exc:
        raise Refused(f"cannot read the master-key directory {path}: {exc.strerror}") from None
    for name in names:
        try:
            found = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise Refused(f"cannot examine {path}/{name}: {exc.strerror}") from None
        if stat.S_ISLNK(found.st_mode):
            raise Refused(
                f"{path}/{name} is a symbolic link; the master-key directory holds key files and "
                f"sealed backups, and a link in it points somewhere this process should not follow"
            )
        if found.st_uid != uid:
            raise Refused(
                f"{path}/{name} is owned by uid {found.st_uid}, not by {RUNTIME_USER} (uid "
                f"{uid}), so the application could not read or replace it. It is named rather than "
                f"adopted: taking ownership of material this process did not write is not what an "
                f"entry point that exists to narrow privilege should do"
            )


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if not args:
            raise Refused("no command to run: the image's CMD was replaced with an empty one")
        uid, gid = runtime_identity()
        am_privileged = holds_privilege()
        key_dir = os.environ.get(KEY_DIR_ENV, "")
        if key_dir:
            prepare_key_directory(key_dir, uid, gid, am_privileged=am_privileged)
        if am_privileged:
            drop_privileges(uid, gid)
    except Refused as exc:
        print(f"oaf-entrypoint: {exc}", file=sys.stderr)
        return 1
    # Only the exec itself is allowed to report as "cannot run the command". Everything before it
    # raises Refused naming the path or the identity, so an OSError from a check cannot be
    # attributed to the command.
    try:
        os.execvp(args[0], args)
    except OSError as exc:
        print(f"oaf-entrypoint: cannot run {args[0]!r}: {exc.strerror}", file=sys.stderr)
        return 1
    return 0  # pragma: no cover - execvp replaced this process


if __name__ == "__main__":
    raise SystemExit(main())
