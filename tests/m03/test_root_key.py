# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The installation root key beyond the contract suite's names (oaf-api#40, P3S-1): ``sign``'s
refusals in order, the root's absence from every other reader, its one row, and its survival
across both rotations and a restart.

Every refusal is paired with the same call admitted, so a door that refused everybody could not
pass.
"""

import asyncio
import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.db.scope import maintenance_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m03_vault.root_key import MAX_DIGEST, key_id_of
from tests.dbsupport import admin
from tests.m03.harness import RealVaultHarness

DIGEST = hashlib.sha256(b"revocation list v7").digest()
# A random 12-byte nonce and a 32-byte blob in plain SQL (no pgcrypto on the cluster).
_NONCE_SQL = "substring(sha256(random()::text::bytea) from 1 for 12)"
_BLOB_SQL = "sha256(random()::text::bytea)"


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _signed_entries(harness: RealVaultHarness) -> list[object]:
    return [e for e in harness.audit() if e.action == "vault.signed"]


def _root_rows(harness: RealVaultHarness) -> list[tuple[object, ...]]:
    with admin(harness.database) as c:
        return [
            tuple(r)
            for r in c.execute(
                "SELECT id, name, key_version FROM m03_vault.installation_secrets "
                "WHERE purpose = 'installation_root_key'"
            ).fetchall()
        ]


async def test_installation_root_sign_is_operator_only_and_never_returns_key(
    harness: RealVaultHarness,
) -> None:
    vault = harness.real
    key_id, public = await vault.installation_root_public_key()
    assert key_id == key_id_of(public) and len(public) == 32
    tenant = await harness.tenant_with_key()
    refused = {
        "a tenant owner": (await harness.context(tenant, "session", "owner"), "auth.forbidden"),
        "a tenant api key": (await harness.context(tenant, "api_key"), "auth.forbidden"),
        "a run": (await harness.context(tenant, "run"), "auth.credential_kind_not_accepted"),
        "a job": (await harness.context(tenant, "job"), "auth.credential_kind_not_accepted"),
        "a delegation": (
            await harness.context(tenant, "delegation"),
            "auth.credential_kind_not_accepted",
        ),
    }
    for name, (ctx, code) in refused.items():
        assert await _code(vault.sign(ctx, "installation_root", key_id, DIGEST)) == code, name
    # A non-operator gets the same answer for a key id that does not exist: no oracle.
    owner = refused["a tenant owner"][0]
    assert await _code(vault.sign(owner, "installation_root", "sgk_planted", DIGEST)) == (
        "auth.forbidden"
    )
    op = await harness.operator()
    assert await _code(vault.sign(op, "publisher", key_id, DIGEST)) == (
        "vault.signing_key_not_found"
    )
    assert await _code(vault.sign(op, "installation_root", new_id("sgk"), DIGEST)) == (
        "vault.signing_key_not_found"
    )
    # oaf-api#41 ruling 1: the root signs a DSSE ``PAE`` as given, so the upper bound is an
    # envelope's, not a digest's; one byte past it is still refused.
    for digest in (b"", b"\x01" * 31, b"\x01" * (MAX_DIGEST + 1)):
        assert await _code(vault.sign(op, "installation_root", key_id, digest)) == (
            "request.validation"
        )
    assert _signed_entries(harness) == []  # the refused calls are not audited
    # Admitted: the operator, the root's id, a digest. A bare signature, and nothing else.
    signature = await vault.sign(op, "installation_root", key_id, DIGEST)
    assert isinstance(signature, bytes) and len(signature) == 64
    Ed25519PublicKey.from_public_bytes(public).verify(signature, DIGEST)
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(public).verify(signature, DIGEST[::-1])
    [entry] = _signed_entries(harness)
    assert (entry.scope, entry.tenant_id, entry.target_id) == ("installation", None, key_id)  # type: ignore[attr-defined]
    # The private half is in no audit entry, no event, no log line.
    [(secret_id, _, _)] = _root_rows(harness)
    with admin(harness.database) as c:
        [(nonce,)] = c.execute(
            "SELECT nonce FROM m03_vault.installation_secrets WHERE id = %s", (secret_id,)
        ).fetchall()
    assert bytes(nonce).hex() not in repr(harness.audit())
    private_hex = _private_hex(harness)
    assert private_hex not in repr(harness.audit()) and private_hex not in repr(harness.events())
    assert private_hex not in await harness.captured_logs()


def _private_hex(harness: RealVaultHarness) -> str:
    """The root's private key, opened here the way M3 opens it, for the absence checks."""
    from oaf_api.m03_vault import crypto

    with admin(harness.database) as c:
        row = c.execute(
            "SELECT s.id, s.key_version, s.nonce, s.ciphertext, k.master_key_id, k.wrapped_dek "
            "FROM m03_vault.installation_secrets s JOIN m03_vault.installation_keys k "
            "ON k.key_version = s.key_version WHERE s.purpose = 'installation_root_key'"
        ).fetchone()
    assert row is not None
    secret_id, version, nonce, ciphertext, master, wrapped = row
    key = harness.master.unwrap(master, bytes(wrapped), crypto.installation_key_aad(version))
    value = crypto.decode_value(
        crypto.open_sealed(
            key,
            bytes(nonce),
            bytes(ciphertext),
            crypto.installation_secret_aad(str(secret_id), version),
        )
    )
    return value.fields["ed25519_private_key"].get_secret_value()


async def test_root_is_absent_from_every_other_reader(harness: RealVaultHarness) -> None:
    """The installation-secret readers M13, M18 and ``oaf-auth`` reach answer for the root exactly
    as for an id that does not exist, and the operator's store refuses its purpose."""
    await harness.real.installation_root_public_key()
    [(secret_id, _, _)] = _root_rows(harness)
    vault = harness.real
    missing = str(to_uuid(new_id("sec"), "sec"))
    for sid in (str(secret_id), missing):
        assert await _code(vault.read_installation_secret(sid)) == "vault.secret_not_found"
        for purpose in ("installation_root_key", "sign_in_provider"):
            assert await _code(vault.read_installation_secret_for(sid, purpose)) == (
                "vault.secret_not_found"
            )
    op = await harness.operator()
    value = SecretValue(kind="key_value", fields={"ed25519_private_key": SecretStr("00" * 32)})
    assert await _code(
        vault.store_installation_secret(op, "planted root", "installation_root_key", value)
    ) == ("request.validation")
    # Admitted: the same operator storing any other purpose, and reading it back.
    stored = await vault.store_installation_secret(op, "smtp", "email_delivery", value)
    assert (await vault.read_installation_secret(stored)).kind == "key_value"
    assert len(_root_rows(harness)) == 1


async def test_root_has_one_row_whoever_races_or_writes(harness: RealVaultHarness) -> None:
    vault = harness.real
    answers = await asyncio.gather(*(vault.installation_root_public_key() for _ in range(4)))
    assert len(set(answers)) == 1
    assert len(_root_rows(harness)) == 1
    # The definers themselves: a second root is refused by the index whoever asks, A36 included.
    with pytest.raises(DBAPIError, match="installation_secrets_one_root"):
        async with harness.rooted() as conn:
            await conn.execute(
                text(
                    "INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, "
                    "nonce, ciphertext) VALUES (gen_random_uuid(), 'x', 'installation_root_key', "
                    "1, substring(sha256(random()::text::bytea) from 1 for 12), '\\x00'::bytea)"
                )
            )
    async with maintenance_transaction(harness.notify) as conn:  # the login M3's code uses
        made = (
            await conn.execute(
                text(f"SELECT oaf.create_installation_root_key(1, {_NONCE_SQL}, {_BLOB_SQL})")
            )
        ).scalar_one()
    assert made is None and len(_root_rows(harness)) == 1


async def test_root_definers_refuse_every_login_but_the_vaults(harness: RealVaultHarness) -> None:
    """``oaf_app`` holds no ``EXECUTE`` on either; ``oaf_notify`` does, and the bodies refuse any
    other ``session_user`` (the cluster administrator, who bypasses ``EXECUTE``, included)."""
    for role in ("oaf_app", "oaf_files", "oaf_auth"):
        for fn in (
            "oaf.installation_root_key()",
            "oaf.create_installation_root_key(integer, bytea, bytea)",
        ):
            assert not await harness.role_can_execute(role, fn), (role, fn)
    assert await harness.role_can_execute("oaf_notify", "oaf.installation_root_key()")
    with pytest.raises(DBAPIError, match="caller not admitted"):
        async with harness.rooted() as conn:
            await conn.execute(text("SELECT * FROM oaf.installation_root_key()"))
    with pytest.raises(DBAPIError, match="caller not admitted"):
        async with harness.rooted() as conn:
            await conn.execute(
                text(f"SELECT oaf.create_installation_root_key(1, {_NONCE_SQL}, {_BLOB_SQL})")
            )


async def test_root_key_survives_master_key_rotation(harness: RealVaultHarness) -> None:
    vault = harness.real
    before = await vault.installation_root_public_key()
    op = await harness.operator()
    first_master = await harness.active_master_key()
    await harness.vault.start_master_rotation(op)
    await harness.vault.rotate_installation_key(op)
    # A new master key, every installation key wrapped under it, the root re-encrypted under the
    # new installation key, and the vault restarted cold.
    active_master = await harness.active_master_key()
    assert active_master != first_master
    with admin(harness.database) as c:
        masters = {m for (m,) in c.execute("SELECT master_key_id FROM m03_vault.installation_keys")}
        [(versions,)] = c.execute("SELECT count(*) FROM m03_vault.installation_keys").fetchall()
        [(key_version,)] = c.execute(
            "SELECT key_version FROM m03_vault.installation_secrets "
            "WHERE purpose = 'installation_root_key'"
        ).fetchall()
        [(active,)] = c.execute(
            "SELECT active_installation_key_version FROM m03_vault.vault_state"
        ).fetchall()
    assert masters == {active_master}
    assert key_version == active and key_version > 1, (versions, key_version)
    await harness._reboot()
    after = await harness.real.installation_root_public_key()
    assert after == before
    signature = await harness.real.sign(op, "installation_root", after[0], DIGEST)
    Ed25519PublicKey.from_public_bytes(before[1]).verify(signature, DIGEST)
    assert len(_root_rows(harness)) == 1
