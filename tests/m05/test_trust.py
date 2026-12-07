# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The trust policy (oaf-api#41; M05 sections 2 and 3 *Trust policy*; R15, R5; ADR 0018).

Beyond the kernel suite's three trust names: the published list verifies against
``installation_root_public_key()``, an unverifiable list distrusts its whole root, the default
roots cannot be removed, concurrent revocations keep both keys, every change lands in the
installation stream, and the database refuses a non-operator by itself.
"""

import asyncio
import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from oaf_kernel.contracts.m05_tools import PLATFORM_PUBLISHER, TrustRoot
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.packages.verify import (
    REVOCATION_PAYLOAD_TYPE,
    pae,
    revoked_key_ids,
    root_fingerprint,
)
from oaf_kernel.testing.m05_packages import (
    OTHER_ROOT,
    TEST_ROOT,
    TestKey,
    revocation_list,
    sample_manifest,
    signed_package,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m05_tools.trust import lock_policy
from tests.m05.harness import RealToolsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def test_revocation_list_verifies_against_installation_root_public_key(
    tools: RealToolsHarness,
) -> None:
    op = await tools.operator_context()
    empty = await tools.trust.get_revocation_list()
    assert empty.envelope is None  # nothing revoked yet: nothing signed
    await tools.trust.revoke_key(op, "globex-1", "compromised")
    published = await tools.trust.get_revocation_list()
    assert published.envelope is not None
    _, public = await tools.vault.installation_root_public_key()
    assert published.root_fingerprint == root_fingerprint(public)
    envelope = json.loads(published.envelope)
    payload = base64.b64decode(envelope["payload"])
    [entry] = envelope["signatures"]
    assert entry["keyid"] == root_fingerprint(public)
    Ed25519PublicKey.from_public_bytes(public).verify(
        base64.b64decode(entry["sig"]), pae(REVOCATION_PAYLOAD_TYPE, payload)
    )
    assert json.loads(payload)["revoked_key_ids"] == ["globex-1"]


async def test_unverifiable_revocation_list_distrusts_its_root(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    op = await tools.operator_context()
    first = signed_package(tmp_path / "a", sample_manifest())
    await tools.install_package(op, first.archive, [first.signature], [first.certificate])
    # A list filed under the kit's root that the root did not sign: what it revokes cannot be
    # known, so no key of that root is trusted any more (fail closed).
    tools.su.execute(
        "INSERT INTO m05_tools.revocation_lists (root_fingerprint, envelope) VALUES (%s, %s)",
        (TEST_ROOT.fingerprint, '{"payloadType": "x", "payload": "", "signatures": []}'),
    )
    second = signed_package(tmp_path / "b", sample_manifest(version="1.0.1"))
    refused = tools.install_package(op, second.archive, [second.signature], [second.certificate])
    assert await _code(refused) == "package.untrusted_publisher"
    policy = await tools.trust.get_trust_policy()
    assert TEST_ROOT.fingerprint in revoked_key_ids(policy)[1]


async def test_default_roots_and_platform_approval_cannot_be_removed(
    tools: RealToolsHarness,
) -> None:
    op = await tools.operator_context()
    own = await tools.own_root_fingerprint()
    assert await _code(tools.trust.unpin_trust_root(op, own)) == "request.validation"
    assert await _code(tools.trust.unpin_trust_root(op, tools.platform_root)) == (
        "request.validation"
    )
    refused = tools.trust.revoke_publisher_approval(op, PLATFORM_PUBLISHER)
    assert await _code(refused) == "request.validation"
    policy = await tools.trust.get_trust_policy()
    assert {own, tools.platform_root} <= policy.pinned_roots


async def test_concurrent_revocations_keep_both_keys(tools: RealToolsHarness) -> None:
    op = await tools.operator_context()
    await asyncio.gather(
        tools.trust.revoke_key(op, "one-1", ""), tools.trust.revoke_key(op, "two-1", "")
    )
    own = await tools.own_root_fingerprint()
    policy = await tools.trust.get_trust_policy()
    revoked, broken = revoked_key_ids(
        TrustRoot(pinned_roots=frozenset({own}), revocation_lists=policy.revocation_lists)
    )
    assert not broken and {"one-1", "two-1"} <= revoked[own]


async def test_every_trust_change_is_in_the_installation_stream(tools: RealToolsHarness) -> None:
    op = await tools.operator_context()
    other = "sha256:" + "1" * 64
    await tools.trust.pin_trust_root(op, other, "Partner root")
    await tools.trust.approve_publisher(op, "globex", other)
    await tools.trust.revoke_publisher_approval(op, "globex")
    await tools.trust.unpin_trust_root(op, other)
    await tools.trust.revoke_key(op, "globex-1", "")
    actions = [(e.action, e.target_id) for e in await tools.audit(None) if e.target_id != ""]
    for expected in (
        ("tools.trust.root_pinned", other),
        ("tools.trust.publisher_approved", "globex"),
        ("tools.trust.publisher_approval_revoked", "globex"),
        ("tools.trust.root_unpinned", other),
        ("tools.trust.key_revoked", "globex-1"),
    ):
        assert expected in actions, expected
    assert await tools.audit("t1") == []
    # The refusals of the definers each name their code.
    assert await _code(tools.trust.unpin_trust_root(op, other)) == "trust.root_not_found"
    assert await _code(tools.trust.revoke_publisher_approval(op, "globex")) == (
        "trust.publisher_not_found"
    )
    await tools.trust.pin_trust_root(op, other, "Partner root")
    assert await _code(tools.trust.pin_trust_root(op, other, "Again")) == (
        "trust.root_already_pinned"
    )


@pytest.mark.parametrize(
    "call",
    [
        "SELECT m05_tools.ensure_trust_root('sha256:' || repeat('2', 64), 'x', true, 'u')",
        "SELECT m05_tools.pin_trust_root('sha256:' || repeat('2', 64), 'x', 'u')",
        "SELECT m05_tools.unpin_trust_root('sha256:' || repeat('2', 64))",
        "SELECT m05_tools.approve_publisher('globex', 'sha256:' || repeat('2', 64), 'u')",
        "SELECT m05_tools.revoke_publisher_approval('globex')",
        "SELECT m05_tools.store_revocation_list('sha256:' || repeat('2', 64), NULL, '{}')",
    ],
)
async def test_trust_definers_refuse_a_non_operator_at_the_database(
    tools: RealToolsHarness, call: str
) -> None:
    owner = await tools.context("t1", "session", "owner")
    with pytest.raises(DBAPIError) as raised:
        async with scoped_transaction(tools.engine, owner) as conn:
            await conn.execute(text(call))
    assert getattr(raised.value.orig, "sqlstate", None) == "P0001"
    assert "auth.forbidden" in str(raised.value.orig)
    assert tools.su.execute("SELECT count(*) FROM m05_tools.trust_roots").fetchone() == (0,)


async def test_api_login_cannot_write_installation_tables_directly(
    tools: RealToolsHarness,
) -> None:
    """The first wall: the API login holds no write privilege on the installation tables, so the
    definers above are the only way in -- even for the operator's own credential."""
    op = await tools.operator_context()
    with pytest.raises(DBAPIError) as raised:
        async with scoped_transaction(tools.engine, op) as conn:
            await conn.execute(
                text(
                    "INSERT INTO m05_tools.trust_roots (fingerprint, name, pinned_by) "
                    "VALUES ('sha256:' || repeat('3', 64), 'x', 'u')"
                )
            )
    assert getattr(raised.value.orig, "sqlstate", None) == "42501"


async def test_a_withdrawal_of_trust_waits_for_a_transaction_holding_the_trust_lock(
    tools: RealToolsHarness,
) -> None:
    """oaf-api#466 review: an install registers inside a transaction holding the trust policy's
    lock, and every withdrawal of trust -- revocation, approval removal, unpin -- takes the same
    lock in its definer, so none can commit until that transaction ends."""
    op = await tools.operator_context()
    other = "sha256:" + "4" * 64
    await tools.trust.pin_trust_root(op, other, "Partner root")
    await tools.trust.approve_publisher(op, "globex", other)
    withdrawals = {
        "revocation": lambda: tools.trust.revoke_key(op, "globex-1", ""),
        "approval removal": lambda: tools.trust.revoke_publisher_approval(op, "globex"),
        "unpin": lambda: tools.trust.unpin_trust_root(op, other),
    }
    for name, withdraw in withdrawals.items():
        locked = asyncio.Event()

        async def after_lock(go: asyncio.Event = locked, call: object = withdraw) -> object:
            await go.wait()
            return await call()  # type: ignore[operator]

        # Created before the transaction binds its credential, so the withdrawal runs in a
        # context of its own, as a request from another session would.
        pending = asyncio.ensure_future(after_lock())
        async with scoped_transaction(tools.engine, op) as conn:
            await lock_policy(conn)
            locked.set()
            await asyncio.sleep(1.0)
            assert not pending.done(), f"{name} committed while the trust lock was held"
        await asyncio.wait_for(pending, timeout=30)


async def test_a_partner_roots_revocation_refuses_a_package_signed_by_the_revoked_key(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    """oaf-api#466 round 2: a pinned partner root revokes one of its publisher keys through the
    operator's revocation path; a package signed by that key is then refused at install. A list
    the root did not sign, and an older list replayed over a newer one, are refused."""
    op = await tools.operator_context()
    partner = TestKey("partner-root")
    await tools.trust.pin_trust_root(op, partner.fingerprint, "Partner root")
    await tools.trust.approve_publisher(op, "globex", partner.fingerprint)
    tool = dict(sample_manifest()["tools"][0], name="globex.echo")

    def package(version: str) -> Any:
        return signed_package(
            tmp_path / version,
            sample_manifest(name="globex/echo", version=version, tools=[tool]),
            key_id="globex-1",
            publisher="globex",
            root=partner,
        )

    first = package("1.0.0")
    await tools.install_package(op, first.archive, [first.signature], [first.certificate])
    forged = revocation_list(OTHER_ROOT, ["globex-1"], datetime(2026, 6, 1, tzinfo=UTC))
    refused = tools.trust.file_revocation_list(op, partner.fingerprint, forged)
    assert await _code(refused) == "request.validation"
    signed = revocation_list(partner, ["globex-1"], datetime(2026, 6, 1, tzinfo=UTC))
    filed = await tools.trust.file_revocation_list(op, partner.fingerprint, signed)
    assert filed.envelope == signed
    older = revocation_list(partner, [], datetime(2026, 3, 1, tzinfo=UTC))
    replay = tools.trust.file_revocation_list(op, partner.fingerprint, older)
    assert await _code(replay) == "request.validation"
    second = package("1.0.1")
    refused = tools.install_package(op, second.archive, [second.signature], [second.certificate])
    assert await _code(refused) == "package.untrusted_publisher"
    actions = [e.action for e in await tools.audit(None)]
    assert "tools.trust.revocation_list_filed" in actions
