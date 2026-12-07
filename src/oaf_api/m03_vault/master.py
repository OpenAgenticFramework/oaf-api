# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The master key: one interface, a local key file (self-hosted) or a KMS key (hosted).

ADR 0016 Decision (``wrap``, ``unwrap``, ``create_key``, ``destroy``), points 3, 8 and 10. The
local store keeps each key in ``<dir>/<key_id>.key`` (mode ``0600``, directory ``0700``), on its own
volume, outside the database volume and the backup set. A key id is checked against
``mk-`` + 12 lowercase hex before it is used in any path. Neither store ever creates a key on its
own: only ``create_key`` does, and only the first-run step and a rotation call it.
"""

import hmac
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Protocol

from oaf_api.m03_vault.crypto import KEY_BYTES, NONCE_BYTES, Unopenable, open_sealed, seal

KEY_ID = re.compile(r"mk-[0-9a-f]{12}")


def valid_key_id(key_id: object) -> bool:
    return isinstance(key_id, str) and KEY_ID.fullmatch(key_id) is not None


class KeyFileDamaged(Exception):
    """The key file already on the volume is the problem, not the backup being restored over it.

    Raised by a restore that finds a file under the key id which is not a readable regular file of
    ``KEY_BYTES`` (or, in ``lifecycle``, one whose bytes fail that key's check while the backup
    passes it). The file is left exactly as it is: it may be the only copy of something, and only
    the operator can decide that. The message names the file and says what to do; it carries no
    key bytes.
    """

    def __init__(self, name: str, why: str) -> None:
        super().__init__(
            f"the key file {name} on the master-key volume is damaged ({why}); it was left as it "
            "is. Move it aside and run the restore again."
        )
        self.file = name


def entry_exists(path: Path) -> bool:
    """Whether anything is at ``path``, a dangling symlink included. Only "no such entry" is
    ``False``: ``os.path.lexists`` also answers ``False`` when the directory cannot be read, which
    would let a destruction that is still pending read as finished."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def write_all(fd: int, data: bytes) -> None:
    """Every byte of ``data`` to ``fd``: ``os.write`` may write fewer than it was given (a full
    disk, a signal), and a short key file linked into place is a damaged key file."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("a write to the master-key volume made no progress")
        view = view[written:]


class MasterKeyStore(Protocol):
    def create_key(self) -> str:
        """A new key, loadable at once by every process that shares the store; its id."""
        ...

    def restore_key(self, key_id: str, key: bytes) -> None:
        """``key`` written back under ``key_id`` from a sealed backup (ADR 0016 point 7), so a
        store that lost its key file holds it again. A store that already holds that key id must
        already hold exactly these bytes, else nothing is written and this is ``Unopenable``. A
        KMS key cannot be imported, so there it is always ``Unopenable``."""
        ...

    def has_key(self, key_id: str) -> bool:
        """Whether ``key_id`` is present and usable (the fail-closed boot check)."""
        ...

    def holds(self, key_id: str) -> bool:
        """Whether anything is still stored under ``key_id``, usable or not: what a destruction
        that the database has committed must still remove (a key file, damaged or whole; a KMS key
        not yet scheduled for deletion)."""
        ...

    def wrap(self, key_id: str, data_key: bytes, aad: bytes) -> bytes: ...

    def unwrap(self, key_id: str, blob: bytes, aad: bytes) -> bytes:
        """The data key, or ``Unopenable`` (a damaged row, a wrong key, a key that is gone)."""
        ...

    def destroy(self, key_id: str) -> None: ...

    def key_material(self, key_id: str) -> bytes:
        """The key's own bytes, for sealing its backup and matching an upload against it; a KMS
        key never leaves the KMS, so there it is always ``Unopenable``."""
        ...

    def key_file(self, key_id: str) -> str | None:
        """The file this key is kept in, for a refusal that has to say **which file** could not be
        used, and ``None`` where there is no file to name: a KMS key, or an id that is not a key
        id. It reads nothing and creates nothing, so a locked vault can name the file it needed
        even though loading it is exactly what failed (oaf-api#237)."""
        ...


class LocalFileMasterKey:
    """A key file per master key on the key volume."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def _path(self, key_id: str) -> Path:
        if not valid_key_id(key_id):
            raise Unopenable
        return self.directory / f"{key_id}.key"

    def _ensure_directory(self) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise OSError("the master-key directory is not a directory")
        os.chmod(self.directory, 0o700)

    def _load(self, key_id: str) -> bytes:
        """The key's bytes, or ``Unopenable`` **naming the file**: an unreadable, damaged or
        absent key file is the one vault fault an operator can fix, and they can only fix the file
        they are told about (oaf-api#237). ``_path`` has checked the key id, so the name here is
        ``mk-`` plus 12 hex and ``.key``, and never anything a caller chose."""
        path = self._path(key_id)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            raise Unopenable(key_file=path.name) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise Unopenable(key_file=path.name)
            data = os.read(fd, KEY_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) != KEY_BYTES:
            raise Unopenable(key_file=path.name)
        return data

    def create_key(self) -> str:
        self._ensure_directory()
        key_id = f"mk-{secrets.token_hex(6)}"
        path = self._path(key_id)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
                write_all(fd, os.urandom(KEY_BYTES))
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:
            # A key nobody was told about, possibly short: never left on the volume.
            path.unlink(missing_ok=True)
            raise
        self._fsync_directory()
        return key_id

    def restore_key(self, key_id: str, key: bytes) -> None:
        """The key file written back from a sealed backup, atomically and without ever replacing a
        key file that is already there: a wrong file is a different master key, and overwriting it
        would make every secret under it unreadable with no sign that anything was lost.

        ``_path`` checks the key id before it is used in any path, so this is safe to reach with an
        id that came from a sealed upload — though ``lifecycle`` has already checked it twice.
        """
        if len(key) != KEY_BYTES:
            raise Unopenable
        path = self._path(key_id)  # the id check first: before the directory, before any path
        self._ensure_directory()
        tmp = self.directory / f".{path.name}.{secrets.token_hex(6)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        # From here the temporary file holds the key in the clear, so every way out -- a failed
        # write, a failed fsync, a refusal below -- removes it.
        try:
            try:
                os.fchmod(fd, 0o600)
                write_all(fd, key)
                os.fsync(fd)
                if os.fstat(fd).st_size != KEY_BYTES:
                    raise OSError("the restored key file is not the length of a key")
            finally:
                os.close(fd)
            try:
                os.link(tmp, path)
            except FileExistsError:
                # Already restored, or never lost: it must be this same key. A file there that is
                # not a key at all is reported as what it is -- damaged -- rather than as a backup
                # that does not match, because the backup may be the genuine one.
                try:
                    present = self._load(key_id)
                except Unopenable:
                    raise KeyFileDamaged(
                        path.name, "not a readable regular file of the length of a key"
                    ) from None
                if not hmac.compare_digest(present, key):
                    raise Unopenable(key_file=path.name) from None
        finally:
            tmp.unlink(missing_ok=True)
        self._fsync_directory()

    def _fsync_directory(self) -> None:
        dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def has_key(self, key_id: str) -> bool:
        try:
            self._load(key_id)
        except Unopenable:
            return False
        return True

    def holds(self, key_id: str) -> bool:
        return entry_exists(self._path(key_id))

    def wrap(self, key_id: str, data_key: bytes, aad: bytes) -> bytes:
        nonce, wrapped = seal(self._load(key_id), data_key, aad)
        return nonce + wrapped

    def unwrap(self, key_id: str, blob: bytes, aad: bytes) -> bytes:
        if len(blob) <= NONCE_BYTES:
            raise Unopenable
        return open_sealed(self._load(key_id), blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad)

    def destroy(self, key_id: str) -> None:
        self._path(key_id).unlink(missing_ok=True)

    def key_material(self, key_id: str) -> bytes:
        return self._load(key_id)

    def key_file(self, key_id: str) -> str | None:
        return f"{key_id}.key" if valid_key_id(key_id) else None


class KmsClient(Protocol):
    """What the KMS adapter needs from a cloud KMS: encrypt and decrypt with an encryption
    context, and the key id each ciphertext blob names. Key material never leaves the KMS."""

    def create_key(self) -> str: ...

    def key_usable(self, key_id: str) -> bool: ...

    def encrypt(self, key_id: str, plaintext: bytes, context: bytes) -> bytes: ...

    def blob_key_id(self, blob: bytes) -> str | None: ...

    def decrypt(self, blob: bytes, context: bytes) -> bytes: ...

    def schedule_deletion(self, key_id: str) -> None:
        """Idempotent: a key already scheduled for deletion is not an error. ``MasterKeys``
        re-schedules any destroyed key the KMS still reports usable, so a scheduling call that
        failed after its destruction committed is completed by the next pass."""
        ...


class KmsMasterKey:
    """ADR 0016 point 8; point 3's blob check: the key id inside each ciphertext blob must be the
    row's ``master_key_id`` before anything is unwrapped, else the row is damaged."""

    def __init__(self, client: KmsClient) -> None:
        self.client = client

    def create_key(self) -> str:
        key_id = self.client.create_key()
        if not valid_key_id(key_id):
            raise ValueError("the KMS adapter must name keys mk- plus 12 lowercase hex")
        return key_id

    def restore_key(self, key_id: str, key: bytes) -> None:
        # Point 8: the key material never leaves the KMS, so there is nothing to import back.
        raise Unopenable

    def has_key(self, key_id: str) -> bool:
        return valid_key_id(key_id) and self.client.key_usable(key_id)

    def holds(self, key_id: str) -> bool:
        # A key scheduled for deletion is no longer usable; one still usable has not been.
        return self.has_key(key_id)

    def wrap(self, key_id: str, data_key: bytes, aad: bytes) -> bytes:
        return self.client.encrypt(key_id, data_key, aad)

    def unwrap(self, key_id: str, blob: bytes, aad: bytes) -> bytes:
        if self.client.blob_key_id(blob) != key_id:
            raise Unopenable
        try:
            return self.client.decrypt(blob, aad)
        except Exception:
            raise Unopenable from None

    def destroy(self, key_id: str) -> None:
        self.client.schedule_deletion(key_id)

    def key_material(self, key_id: str) -> bytes:
        raise Unopenable

    def key_file(self, key_id: str) -> str | None:
        # Point 8: the key material never leaves the KMS, so no file holds it here.
        return None
