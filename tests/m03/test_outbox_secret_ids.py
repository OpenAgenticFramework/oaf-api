# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m03_vault.read_outbox`` hands over the secret id of a ``vault.secret.*`` event and never a
value, and reads whole finished transactions only (oaf-api#393; A76 as amended 2026-11-14).

The broker drops its cached credential for a secret on ``vault.secret.changed`` and
``vault.secret.deleted`` (ADR 0019 rule 7), reading "only the id fields the outbox read returns"
(contract M10 section 4). These tests read the reader as ``oaf_app``, the login that holds
``EXECUTE`` on it, over events the real vault wrote.
"""

import uuid
from typing import Any

import psycopg
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.db import create_engine
from oaf_kernel.ids import to_uuid
from pydantic import SecretStr
from sqlalchemy import text

from tests.dbsupport import admin
from tests.m03.harness import RealVaultHarness

PLANT = "sk-PLANT-outbox-3f9a1c"
PLANT_ROTATED = "sk-PLANT-outbox-rotated-77d2e0"
SECRET_TYPES = (
    "vault.secret.created",
    "vault.secret.changed",
    "vault.secret.deleted",
    "vault.secret.mint_failed",
)


def api_key(value: str) -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


async def _read(harness: RealVaultHarness, after: int = 0) -> list[Any]:
    """As the event worker, the reader's one grantee since oaf-api#460."""
    engine = create_engine(harness.install.url("oaf_worker", harness.database))
    try:
        async with engine.connect() as conn:
            result = await conn.execute(
                text("SELECT * FROM m03_vault.read_outbox(:after, 1000)"), {"after": after}
            )
            rows = result.all()
            await conn.rollback()
    finally:
        await engine.dispose()
    return list(rows)


def _plant(conn: psycopg.Connection, tenant: str, type_: str, payload: str) -> None:
    conn.execute(
        "INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (%s, %s, %s, 'system', 'planted', %s::jsonb)",
        (uuid.uuid4(), to_uuid(tenant, "ten"), type_, payload),
    )


async def test_read_outbox_returns_the_secret_id_on_each_secret_event_and_never_a_value(
    harness: RealVaultHarness,
) -> None:
    """Created, value changed, metadata changed and deleted: each answers its own secret's id; the
    columns carry no payload, and neither the value nor the rotated value appears anywhere in the
    rows. The control for the value scan is that the vault was handed both values in this test."""
    tenant = await harness.tenant_with_key()
    ctx = await harness.context(tenant, "session", "admin")
    secret = await harness.vault.create_secret(ctx, "openai", api_key(PLANT))
    other = await harness.vault.create_secret(ctx, "anthropic", api_key(PLANT))
    await harness.vault.replace_secret_value(ctx, secret.id, api_key(PLANT_ROTATED))
    await harness.vault.delete_secret(ctx, secret.id)

    rows = await _read(harness)
    assert rows, "the vault wrote no events, so this test asserts nothing"
    columns = set(rows[0]._fields)
    assert columns == {"seq", "event_id", "event_type", "secret_id", "subject_id", "xact"}, sorted(
        columns
    )

    by_type: dict[str, list[str | None]] = {}
    for row in rows:
        by_type.setdefault(row.event_type, []).append(row.secret_id)
    assert by_type["vault.secret.created"] == [secret.id, other.id]
    assert secret.id in by_type["vault.secret.changed"]
    assert by_type["vault.secret.deleted"] == [secret.id]
    # Every other event type carries no secret id at all.
    for type_, ids in by_type.items():
        if type_ not in SECRET_TYPES:
            assert set(ids) == {None}, (type_, ids)

    dumped = repr([tuple(r) for r in rows])
    assert PLANT not in dumped
    assert PLANT_ROTATED not in dumped


async def test_only_a_listed_type_with_a_string_secret_id_hands_one_over(
    harness: RealVaultHarness,
) -> None:
    """The allowlist is by event type and by shape, planted to break each: a ``secret_id`` string
    in a payload of a type outside the four, and a non-string ``secret_id`` on a listed type, both
    answer NULL -- and so does a payload key that merely resembles it. The control is a listed
    type with a string id, planted the same way, which answers it."""
    tenant = await harness.tenant_with_key()
    with admin(harness.database) as conn:
        _plant(conn, tenant, "vault.tenant_key.rotated", '{"secret_id": "sec_planted_one"}')
        _plant(conn, tenant, "vault.secret.changed", '{"secret_id": {"value": "sk-nested"}}')
        _plant(conn, tenant, "vault.secret.deleted", '{"secretId": "sec_planted_two"}')
        _plant(conn, tenant, "vault.secret.changed", '{"secret_id": "sec_planted_ok"}')
    rows = [(r.event_type, r.secret_id) for r in await _read(harness)]
    planted = rows[-4:]
    assert planted == [
        ("vault.tenant_key.rotated", None),
        ("vault.secret.changed", None),
        ("vault.secret.deleted", None),
        ("vault.secret.changed", "sec_planted_ok"),
    ]
    assert "sk-nested" not in repr(rows)


async def test_a_secret_event_committed_out_of_order_is_deferred_never_skipped(
    harness: RealVaultHarness,
) -> None:
    """A writer holds its transaction open across another's commit. While it is open, the later
    commit is not returned either (the horizon is the open transaction), so a consumer's cursor
    cannot move past the late row; once it commits, a read from that cursor returns both.

    The negative control against ``0001``'s reader: a ``seq`` cursor read between the commits
    returned the early-committed, higher-numbered row and moved past the late one for good.
    """
    tenant = await harness.tenant_with_key()
    cursor = max((r.xact for r in await _read(harness)), default=0)

    late = admin(harness.database)
    late.autocommit = False
    try:
        # Allocated first (lower seq, older transaction), committed last.
        _plant(late, tenant, "vault.secret.changed", '{"secret_id": "sec_late"}')
        with admin(harness.database) as early:
            _plant(early, tenant, "vault.secret.deleted", '{"secret_id": "sec_early"}')
        between = await _read(harness, cursor)
        assert [r.secret_id for r in between] == [], "nothing past an open writer"
        late.commit()
    finally:
        late.close()

    after = await _read(harness, cursor)
    assert [r.secret_id for r in after] == ["sec_late", "sec_early"]
    assert all(r.xact > cursor for r in after)
