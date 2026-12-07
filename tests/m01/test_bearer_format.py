# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The bearer value format and the resolver that reads it (M01 section 2, *Bearer value format*;
contracts C73; oaf-api#12 G1), and the delegation's publisher actor (G2), on a real database.

Each value here is presented the way a client presents it: as the one ``Authorization: Bearer``
value of a request to the real routes, or through ``resolve_value``, never as a hash and tenant the
test already knows.
"""

import hashlib
import re
import secrets
import uuid
from datetime import timedelta
from typing import Any

import psycopg
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from pydantic import SecretStr

from oaf_api.m01_identity.bearer import new_value, parse_value
from tests.m01.harness import RealM01Harness, sha256

_FORMAT = re.compile(r"oaf[skrdjal]_ten_[0-9a-f]{32}_[0-9a-f]{64}")


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _without_request_id(body: Any) -> Any:
    if isinstance(body, dict):
        return {k: _without_request_id(v) for k, v in body.items() if k != "request_id"}
    return body


async def _list_members(harness: RealM01Harness, value: str) -> tuple[int, Any]:
    reply = await harness.http("listMembers", headers={"Authorization": f"Bearer {value}"})
    return reply.status, _without_request_id(reply.body)


async def test_every_minted_credential_value_has_its_kind_prefix_and_row_tenant(
    harness: RealM01Harness,
) -> None:
    """One value per minting path built so far; each resolves to its own tenant and kind."""
    await harness.member("owner@example.com", "A", "owner")
    await harness.member("pub@example.com", "P", "admin")
    owner = await harness.member_context("owner@example.com", "A")
    publisher = await harness.member_context("pub@example.com", "P")
    _, key = await harness.create_api_key(owner, "viewer", harness.now() + timedelta(days=1))
    installation = await harness.installation("A", "P")
    delegation = await harness.mint_delegation(
        publisher, installation_id=installation, expires_at=harness.now() + timedelta(minutes=5)
    )
    harness.su.execute(
        "INSERT INTO oaf.jobs (tenant_id, kind) VALUES (%s, 'tenant_job')",
        (to_uuid(harness.tenant("A"), "ten"),),
    )
    with psycopg.connect(harness.install.url("oaf_worker", harness.database)) as worker:
        row = worker.execute("SELECT credential FROM oaf.dequeue_job()").fetchone()
        worker.commit()
    assert row is not None
    job = SecretStr(row[0])
    for value, kind, tenant in (
        (key, "api_key", "A"),
        (delegation, "delegation", "A"),  # the buyer, not the publisher
        (job, "job", "A"),
        ((await harness.login("pub@example.com", "P")).access_token, "session", "P"),
    ):
        raw = value.get_secret_value()
        assert _FORMAT.fullmatch(raw) and len(raw) == 106, kind
        assert parse_value(raw) == (kind, harness.tenant(tenant)), kind
        stored = harness.su.execute(
            "SELECT tenant_id, kind FROM oaf.credentials WHERE hash = %s", (sha256(raw),)
        ).fetchone()
        assert stored == (to_uuid(harness.tenant(tenant), "ten"), kind)
        ctx = await harness.resolve_bearer(value)
        assert (ctx.tenant_id, ctx.credential) == (harness.tenant(tenant), kind), kind


async def test_tenant_part_edited_or_malformed_is_unauthenticated_with_no_oracle(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "builder")
    await harness.member("bea@example.com", "B", "builder")
    raw = (await harness.login("ana@example.com", "A")).access_token.get_secret_value()
    prefix, _, rest = raw.partition("_ten_")
    tenant_hex, _, secret = rest.partition("_")
    other_tenant = harness.tenant("B")
    assert (await _list_members(harness, raw))[0] == 200  # the control
    refused = {
        "another tenant's id": f"{prefix}_{other_tenant}_{secret}",
        "a tenant nobody has": f"{prefix}_ten_{uuid.uuid4().hex}_{secret}",
        "uppercase hex": f"{prefix}_ten_{tenant_hex.upper()}_{secret}",
        "uppercase secret": f"{prefix}_ten_{tenant_hex}_{secret.upper()}",
        "no tenant part": f"{prefix}_{secret}",
        "the secret alone": secret,
        "an unknown secret": f"{prefix}_ten_{tenant_hex}_{secrets.token_hex(32)}",
        "a trailing newline": raw + "\n",
        "a short secret": raw[:-1],
        "another prefix": "oafx" + raw[4:],
        "empty": "",
    }
    answers = {name: await _list_members(harness, value) for name, value in refused.items()}
    first = next(iter(answers.values()))
    assert first[0] == 401 and first[1]["error"]["code"] == "auth.unauthenticated"
    assert {name: a for name, a in answers.items() if a != first} == {}
    # An edited tenant part changes the hash: the edited value names no row at all.
    edited = sha256(refused["another tenant's id"])
    assert harness.su.execute(
        "SELECT count(*) FROM oaf.credentials WHERE hash = %s", (edited,)
    ).fetchone() == (0,)


async def test_credential_hash_covers_the_whole_presented_value(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "builder")
    raw = (await harness.login("ana@example.com", "A")).access_token.get_secret_value()
    secret = raw.rsplit("_", 1)[1]
    assert harness.su.execute(
        "SELECT count(*) FROM oaf.credentials WHERE hash = %s",
        (hashlib.sha256(raw.encode("utf-8")).hexdigest(),),
    ).fetchone() == (1,)
    for part in (secret, raw[5:], raw[: -len(secret)]):
        digest = SecretStr(sha256(part))
        assert harness.su.execute(
            "SELECT count(*) FROM oaf.credentials WHERE hash = %s", (digest.get_secret_value(),)
        ).fetchone() == (0,)
        refused = harness.resolver.resolve_credential(digest, harness.tenant("A"))
        assert await _code(refused) == "auth.unauthenticated"
    ctx = await harness.resolve_bearer(SecretStr(raw))
    assert ctx.credential_hash.get_secret_value() == sha256(raw)


async def test_kind_prefix_must_match_the_row_kind(harness: RealM01Harness) -> None:
    """A live row whose kind is not the prefix's: refused, as an unknown value is."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    tenant = harness.tenant("A")
    for presented, stored in (("api_key", "session"), ("session", "job"), ("run", "session")):
        value = new_value(presented, tenant)  # type: ignore[arg-type]
        harness.su.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_time, "
            "expires_at) VALUES (%s, %s, %s, %s, now(), now() + interval '15 minutes')",
            (sha256(value.get_secret_value()), to_uuid(tenant, "ten"), stored, to_uuid(ana, "usr")),
        )
        assert await _code(harness.resolve_bearer(value)) == "auth.unauthenticated", presented
        status, body = await _list_members(harness, value.get_secret_value())
        assert (status, body["error"]["code"]) == (401, "auth.unauthenticated")
        # The same row is admitted under its own prefix's value (the control).
        matching = new_value(stored, tenant)  # type: ignore[arg-type]
        harness.su.execute(
            "UPDATE oaf.credentials SET hash = %s WHERE hash = %s",
            (sha256(matching.get_secret_value()), sha256(value.get_secret_value())),
        )
        assert (await harness.resolve_bearer(matching)).credential == stored


async def test_refresh_setup_service_and_broker_tokens_never_resolve_as_bearer(
    harness: RealM01Harness,
) -> None:
    """Values that carry no tenant part fail the format before any lookup, and other schemes
    never reach the resolver's admission."""
    await harness.member("ana@example.com", "A", "builder")
    session = await harness.login("ana@example.com", "A")
    good = session.access_token.get_secret_value()
    # Even a value of another kind that has an oaf.credentials-shaped hash in the table.
    planted = secrets.token_hex(32)
    harness.su.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
        "VALUES (%s, %s, 'session', now() + interval '15 minutes')",
        (sha256(planted), to_uuid(harness.tenant("A"), "ten")),
    )
    for value in (
        session.refresh_token.get_secret_value(),  # refresh token: 64 hex, no tenant part
        secrets.token_urlsafe(32),  # setup and runner registration tokens
        planted,
        (await harness.bearer("broker", "A")).get_secret_value(),
    ):
        status, body = await _list_members(harness, value)
        assert (status, body["error"]["code"]) == (401, "auth.unauthenticated")
        assert await _code(harness.resolve_bearer(SecretStr(value))) == "auth.unauthenticated"
    for header in (f"Setup {good}", f"Basic {good}", good, f"Bearer {good} {good}"):
        reply = await harness.http("listMembers", headers={"Authorization": header})
        assert (reply.status, reply.error_code) == (401, "auth.unauthenticated"), header
    assert (await _list_members(harness, good))[0] == 200  # the control


async def test_resolver_cache_keyed_on_hash_and_tenant(harness: RealM01Harness) -> None:
    harness.resolver._ttl = 60.0  # a long-lived cache: a hit must still be keyed on both
    await harness.member("ana@example.com", "A", "builder")
    harness.tenant("B")
    raw = (await harness.login("ana@example.com", "A")).access_token.get_secret_value()
    digest = SecretStr(sha256(raw))
    admitted = await harness.resolver.resolve_value(SecretStr(raw))
    assert admitted.tenant_id == harness.tenant("A")
    assert (digest.get_secret_value(), harness.tenant("A")) in harness.resolver._cache
    refused = harness.resolver.resolve_credential(digest, harness.tenant("B"))
    assert await _code(refused) == "auth.unauthenticated"
    assert all(key[1] == harness.tenant("A") for key in harness.resolver._cache)
    # A cached admission of one kind is not served for a value of another prefix and same row.
    assert (
        await _code(
            harness.resolver.resolve_credential(digest, harness.tenant("A"), kind="api_key")
        )
        == "auth.unauthenticated"
    )


async def test_delegation_actor_is_the_minting_publisher(harness: RealM01Harness) -> None:
    """G2: every delegation mint records its caller's subject; the actor is that publisher."""
    await harness.member("pub@example.com", "P", "admin")
    await harness.member("buyer@example.com", "A", "admin")
    publisher = await harness.member_context("pub@example.com", "P")
    harness.su.execute(
        "UPDATE oaf.tenant_links SET parent_id = %s WHERE tenant_id = %s",
        (to_uuid(harness.tenant("P"), "ten"), to_uuid(harness.tenant("A"), "ten")),
    )
    installation = await harness.installation("A", "P")
    grant = new_id("sgr")
    harness.su.execute(
        "INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state, expires_at) "
        "VALUES (%s, %s, %s, 'approved', now() + interval '5 minutes')",
        (
            to_uuid(grant, "sgr"),
            to_uuid(harness.tenant("A"), "ten"),
            to_uuid(harness.tenant("P"), "ten"),
        ),
    )
    soon = harness.now() + timedelta(minutes=5)
    by_installation = await harness.mint_delegation(
        publisher, installation_id=installation, expires_at=soon
    )
    by_grant = await harness.mint_delegation(publisher, support_grant_id=grant, expires_at=soon)
    install_value = new_value("delegation", harness.tenant("A"))
    await harness.credentials.mint_install_delegation(
        publisher, sha256(install_value.get_secret_value()), harness.tenant("A"), soon
    )
    user_row = harness.su.execute(
        "SELECT id FROM m01_identity.users WHERE email = 'pub@example.com'"
    ).fetchone()
    assert user_row is not None
    for value in (by_installation, by_grant, install_value):
        ctx = await harness.resolve_bearer(value)
        assert (ctx.source, ctx.actor.kind, ctx.actor.id) == (
            "publisher",
            "publisher",
            from_uuid(user_row[0], "usr"),
        )
        assert ctx.actor.id == publisher.actor.id
        assert ctx.tenant_id == harness.tenant("A")


async def test_kind_mismatch_is_refused_before_the_tenants_state_is_read(
    harness: RealM01Harness,
) -> None:
    """A mismatched kind in a suspended tenant is still auth.unauthenticated, never the tenant
    state an admitted credential would get."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    tenant = harness.tenant("A")
    value = new_value("api_key", tenant)
    harness.su.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_time, expires_at) "
        "VALUES (%s, %s, 'session', %s, now(), now() + interval '15 minutes')",
        (sha256(value.get_secret_value()), to_uuid(tenant, "ten"), to_uuid(ana, "usr")),
    )
    await harness.set_tenant("A", state="suspended")
    assert await _code(harness.resolve_bearer(value)) == "auth.unauthenticated"
    session = (await harness.login("ana@example.com", "A")).access_token
    assert await _code(harness.resolve_bearer(session)) == "tenant.suspended"  # the control
