# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""AES-256-GCM with the associated data of ADR 0016 point 2 and contract M03 section 1.

Every encryption takes a fresh random 96-bit nonce. The associated data binds each ciphertext to
its row, so a ciphertext moved to another row (or a wrapped key moved to another tenant or version)
does not open. Nothing here formats a key or a plaintext into a message or an exception.
"""

import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from oaf_kernel.contracts.m03_vault import SecretValue
from pydantic import SecretStr

NONCE_BYTES = 12
KEY_BYTES = 32


class Unopenable(Exception):
    """A ciphertext or wrapped key that will not open under the key and associated data given.

    ``key_file`` names the master-key file when **that file** is the reason nothing opened: it
    could not be read, it is not a key, or it is not there. It is ``None`` for everything else --
    a row that will not open, a wrong key, a KMS key -- where there is no file to name.

    It is a file name and never a byte of a key. It exists because **every** catch site
    suppresses this exception's cause with ``raise ... from None``, so carrying the detail here is
    not enough on its own: the one thing an operator can act on has to be copied onto the error
    that is emitted instead
    (``errors.key_file_detail``, oaf-api#237).
    """

    def __init__(self, *args: object, key_file: str | None = None) -> None:
        super().__init__(*args)
        self.key_file = key_file


def new_data_key() -> bytes:
    return os.urandom(KEY_BYTES)


def new_nonce() -> bytes:
    return os.urandom(NONCE_BYTES)


def seal(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """``(nonce, ciphertext)`` under ``key`` with ``aad``, with a fresh nonce."""
    nonce = new_nonce()
    return nonce, seal_at(key, nonce, plaintext, aad)


def seal_at(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """The ciphertext under a nonce the caller drew with ``new_nonce`` (used once)."""
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError):
        raise Unopenable from None


def _json_aad(data: dict[str, object]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def tenant_key_aad(tenant_id: str, key_version: int) -> bytes:
    """ADR 0016 point 2: ``{"purpose":"oaf/tenant-key/v1","tenant_id","key_version"}``."""
    return _json_aad(
        {"purpose": "oaf/tenant-key/v1", "tenant_id": tenant_id, "key_version": key_version}
    )


def installation_key_aad(key_version: int) -> bytes:
    """ADR 0006 rule 7: ``{"purpose":"oaf/installation-key/v1","key_version"}``."""
    return _json_aad({"purpose": "oaf/installation-key/v1", "key_version": key_version})


def _nul(*parts: str) -> bytes:
    return "\0".join(parts).encode()


def secret_aad(tenant_id: str, secret_id: str, key_version: int) -> bytes:
    """``oaf/secret/v1 \\0 tenant \\0 secret \\0 version``."""
    return _nul("oaf/secret/v1", tenant_id, secret_id, str(key_version))


def file_key_aad(tenant_id: str, file_id: str, key_version: int) -> bytes:
    """``oaf/file-key/v1 \\0 tenant \\0 file \\0 version`` (contract M03 section 1)."""
    return _nul("oaf/file-key/v1", tenant_id, file_id, str(key_version))


def minted_token_aad(tenant_id: str, record_id: str, key_version: int) -> bytes:
    """``oaf/minted-token/v1 \\0 tenant \\0 record \\0 version`` (contract M03 section 1)."""
    return _nul("oaf/minted-token/v1", tenant_id, record_id, str(key_version))


def installation_secret_aad(secret_id: str, key_version: int) -> bytes:
    """``oaf/installation-secret/v1 \\0 secret \\0 version``."""
    return _nul("oaf/installation-secret/v1", secret_id, str(key_version))


def installation_value_aad(purpose: str, context: str, key_version: int) -> bytes:
    """``oaf/installation-value/v1 \\0 purpose \\0 context \\0 version``."""
    return _nul("oaf/installation-value/v1", purpose, context, str(key_version))


# --- secret values -------------------------------------------------------------------------------

# The field names the contract states for a kind; other kinds take any non-empty field names.
KIND_FIELDS: dict[str, frozenset[str]] = {
    "api_key": frozenset({"api_key"}),
    "username_password": frozenset({"username", "password"}),
    "aws_access_key": frozenset({"access_key_id", "secret_access_key"}),
}
MAX_FIELDS = 32
MAX_FIELD_BYTES = 64 * 1024


class InvalidValue(Exception):
    """The value does not match its kind (``vault.invalid_secret_value``)."""


def normalise(value: SecretValue) -> dict[str, str]:
    """Each field trimmed of surrounding whitespace and trailing newlines (Review Focus 3).

    Refuses an empty field, an empty name, more fields than ``MAX_FIELDS``, an oversized field,
    and field names other than the kind's own.
    """
    fields = {k.strip(): v.get_secret_value().strip() for k, v in value.fields.items()}
    if not fields or len(fields) != len(value.fields) or len(fields) > MAX_FIELDS:
        raise InvalidValue
    for name, text in fields.items():
        if not name or not text or len(text.encode()) > MAX_FIELD_BYTES:
            raise InvalidValue
    required = KIND_FIELDS.get(value.kind)
    if required is not None and set(fields) != required:
        raise InvalidValue
    return fields


def encode_value(kind: str, fields: dict[str, str]) -> bytes:
    return json.dumps({"kind": kind, "fields": fields}, sort_keys=True).encode()


def decode_value(plaintext: bytes) -> SecretValue:
    data = json.loads(plaintext)
    return SecretValue(
        kind=data["kind"], fields={k: SecretStr(v) for k, v in data["fields"].items()}
    )
