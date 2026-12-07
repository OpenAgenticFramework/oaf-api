# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The installation root key (ADR 0018; contract M03 section 2 ``Signing``, amended 2026-11-13,
P3S-1; oaf-api#40).

An Ed25519 key that M5's phase 3 trust policy chains to: revocation lists and publisher key
certificates are signed with it through ``sign(scope="installation_root", ...)``, and its public
half is pinned through ``installation_root_public_key``. Its private half **never leaves M3**.

* **Where it lives.** An installation secret of purpose ``installation_root_key`` (section 1),
  so it is sealed under the installation key and carried by the installation-key and master-key
  rotations like every other installation secret. It is read and created only through its own two
  definers (``m03_vault/0023_minted_tokens``), never by id: the installation-secret readers M13,
  M18 and ``oaf-auth`` reach answer ``vault.secret_not_found`` for it, and the operator's
  ``store_installation_secret`` refuses the purpose, so no caller can read it or plant another.
* **When it is made.** On first use, by whichever of the two operations comes first. There is no
  credential on ``installation_root_public_key`` (installation scope), so the first-use write is
  M3's own, under its installation login, and the database admits exactly one such row.
* **Its id.** ``sgk_`` and the first 16 bytes of the SHA-256 of the raw public key: derived from the
  key, so it names that key and nothing else, and never the row id of the secret that holds it.
* **What ``sign`` admits.** Scope ``installation_root`` only (``publisher`` keys are phase 5, so
  that scope has no key yet: ``vault.signing_key_not_found``); a ``session`` or ``api_key`` of the
  **installation operator** (``auth.forbidden`` for anyone else, before the key id is looked at,
  so the answer says nothing about which keys exist); the root's own key id
  (``vault.signing_key_not_found`` otherwise); a message of 32 bytes to just over 1 MiB (the
  ``PAE`` the kernel verifier checks; oaf-api#41). It returns the bare 64-byte signature and is
  audited in the installation stream; the refused calls are not.
"""

import hashlib
import uuid
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr

#: ``installation_secrets.purpose`` of the root (contract M03 section 1).
ROOT_PURPOSE = "installation_root_key"
#: The one scope phase 3 signs with (P3S-1); ``publisher`` joins in phase 5.
ROOT_SCOPE = "installation_root"
KEY_ID_PREFIX = "sgk"
#: The secret's kind and its one field: the raw 32-byte private key, hex.
_KIND: Literal["key_value"] = "key_value"
_FIELD = "ed25519_private_key"
#: What ``sign`` admits. Ed25519 signs the message itself, and the one verifier
#: (``oaf_kernel.packages.verify``) checks a root's signature over DSSE's ``PAE`` of a
#: certificate or revocation list, which is always longer than a digest. So the root signs that
#: ``PAE`` as given (oaf-api#41 ruling 1): at least a SHA-256's 32 bytes, at most a DSSE
#: envelope's 1 MiB bound plus the ``PAE`` header. A message longer than a SHA-512 is audited by
#: its SHA-256, not in full.
MIN_DIGEST = 32
MAX_DIGEST = (1 << 20) + 1024
#: Up to this length the audit entry carries the message itself, as it always did for a digest.
AUDITED_IN_FULL = 64


class RootKey:
    """One loaded root. Holds the private key object; never formats it."""

    __slots__ = ("_key",)

    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key

    def __repr__(self) -> str:
        return f"RootKey({self.key_id})"

    @classmethod
    def generate(cls) -> "RootKey":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_value(cls, value: SecretValue) -> "RootKey":
        """The root a stored value holds; ``ValueError`` for any other shape."""
        if value.kind != _KIND or set(value.fields) != {_FIELD}:
            raise ValueError("not an installation root key")
        raw = bytes.fromhex(value.fields[_FIELD].get_secret_value())
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    def to_value(self) -> SecretValue:
        raw = self._key.private_bytes_raw()
        return SecretValue(kind=_KIND, fields={_FIELD: SecretStr(raw.hex())})

    def private_hex(self) -> str:
        """For the masking filter only."""
        return self._key.private_bytes_raw().hex()

    @property
    def public_bytes(self) -> bytes:
        return self._key.public_key().public_bytes_raw()

    @property
    def key_id(self) -> str:
        return key_id_of(self.public_bytes)

    def sign(self, digest: bytes) -> bytes:
        return self._key.sign(digest)


def key_id_of(public: bytes) -> str:
    """``sgk_`` and the first 16 bytes of the public key's SHA-256, as an id's 32 hex digits."""
    return from_uuid(uuid.UUID(bytes=hashlib.sha256(public).digest()[:16]), KEY_ID_PREFIX)
