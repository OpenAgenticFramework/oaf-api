# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The API-key routes over HTTP, Review Focus 2 against a warm admission cache (oaf-api#16), and
the one-year cap on a minted key's life (oaf-api#223).

The contract suite already drives the service through ``M01IdentitySuite``. These tests exist
because none of the things below is reachable from it:

* the suite calls ``create_api_key`` in process, so it never sees what the **route serialises**;
* the suite's ``test_lowered_api_key_role_applies_at_once`` resolves the key once and then lowers
  it, so a cached admission never has a chance to be stale;
* the suite takes its expiries from ``harness.now()``, which reads the database's clock
  (oaf-api#316), so the suite alone never runs with the two clocks apart and cannot tell a cap
  measured on this process's clock from one measured on the database's.

``_skew_process_clock`` skews this process's ``datetime.now`` as ``service.py`` sees it. Nothing
there decides a key's expiry window any more -- ``oaf.mint_api_key`` does, against ``now()`` -- and
a test that skews it and still passes is the assertion that nothing does.
"""

from datetime import datetime, timedelta, tzinfo

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m01_identity import ACTIONS
from pydantic import SecretStr

from oaf_api.m01_identity import service as service_module
from tests.m01.harness import RealM01Harness

# Past ruling R39's one year in either direction, so a process-clock comparison is wrong about
# every expiry below rather than only about the boundary ones.
SKEW = timedelta(days=366)


def _skew_process_clock(monkeypatch: pytest.MonkeyPatch, offset: timedelta) -> None:
    class _Skewed(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return datetime.now(tz) + offset

    monkeypatch.setattr(service_module, "datetime", _Skewed)


def _database_now(harness: RealM01Harness) -> datetime:
    """``now()`` through the cluster administrator's own autocommit connection, so the expected
    value is never one the code under test computed."""
    row = harness.su.execute("SELECT now()").fetchone()
    assert row is not None
    expected: datetime = row[0]
    return expected


async def test_the_created_key_is_returned_usable_and_not_masked(
    harness: RealM01Harness,
) -> None:
    """``createApiKey``'s response carries the bearer in clear, and it resolves.

    This is the one response in the module that may carry a credential, and it is returned once.
    ``ApiKeyCreated.value`` is a ``SecretStr``, which serialises to ``**********``, so for a while
    both handlers answered with a masked value: the hash of one string was stored and the caller
    was handed a different, unusable one. Found by review round 1, after the identical defect had
    already been found and fixed once in M2's buyer-key route.

    **The assertion is that the value works, not that it is absent from the mask.** Checking the
    string is not ``"**********"`` would pass against any other wrong value; resolving it is what
    shows the caller received the key whose hash was stored.
    """
    await harness.member("owner@example.com", "A", "owner")
    session = await harness.login("owner@example.com")
    expires = harness.now() + timedelta(days=1)

    reply = await harness.http(
        "createApiKey",
        session=session,
        body={"name": "a key", "role": "builder", "expires_at": expires.isoformat()},
    )
    assert reply.status == 201, reply.body
    value = reply.body["value"]
    assert value != "**********"
    # The real assertion: it is the key whose hash was stored.
    resolved = await harness.resolve_bearer(SecretStr(value))
    assert resolved.actor.id == reply.body["api_key_id"]
    assert resolved.tenant_id == harness.tenant("A")


async def test_a_lowered_api_key_role_applies_even_to_a_warm_admission(
    harness: RealM01Harness,
) -> None:
    """Review Focus 2, against the case the contract suite cannot reach.

    The suite lowers the role and immediately re-checks, which passes whether or not anything
    caches authority. The hazard is the **admission cache**: M1 holds an admission per
    ``(hash, tenant)`` for a few seconds, so a key whose role was lowered while its admission is
    warm is the shape that would still be allowed.

    It is safe by construction rather than by invalidation -- ``_Admission`` holds the kind, the
    actor and the source and **no authority at all**, and every permission check reads the role
    again inside its own transaction. This test is what makes that a measured property instead of
    an argument from reading the dataclass, and it is the one that would fail if somebody ever put
    a role in that cache.
    """
    await harness.declare_actions(ACTIONS)
    await harness.member("owner@example.com", "A", "owner")
    owner = await harness.member_context("owner@example.com", "A")
    info, value = await harness.create_api_key(owner, "admin", harness.now() + timedelta(days=1))

    key = await harness.resolve_bearer(value)
    assert await harness.can(key, "tenant.settings")
    # Resolve again so the admission is certainly cached, then lower the role underneath it.
    await harness.resolve_bearer(value)
    await harness.update_api_key(owner, info.api_key_id, "viewer")

    assert not await harness.can(key, "tenant.settings"), "a warm admission kept the old role"
    assert await harness.can(await harness.resolve_bearer(value), "agent.read")


@pytest.mark.parametrize(
    "skew",
    [SKEW, -SKEW, timedelta()],
    ids=["process-clock-ahead", "process-clock-behind", "process-clock-in-step"],
)
async def test_the_minted_key_cap_is_measured_on_the_database_clock(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch, skew: timedelta
) -> None:
    """A skewed process clock changes no part of ``createApiKey``'s expiry window (oaf-api#223).

    ``oaf.mint_api_key`` already refused an expiry outside ``(now(), now() + interval '1 year']``;
    what this module held beside it was a second copy of that limit, compared against
    ``datetime.now(UTC)``. A copy of a limit can only disagree with the limit, and on a process
    clock it did, in both directions:

    * **behind** by more than a day, it refused ``request.validation`` for expiries the database
      would have accepted -- an ordinary year-long key, declined by whichever replica served the
      request;
    * **ahead** by d, it read a key due in a day as *already expired* and refused it, and at the
      same time accepted one due in ``1 year + d``, which the definer then refused with a 22023
      this module did not map -- so the caller got a 500 where the answer was a 422.

    All three assertions are measured against ``now()`` read through the administrator's
    connection, and every one of them fails under one of the two skews if the comparison comes
    back to this process. The unskewed case is the control: it must pass for the same reasons, not
    because the skew hid something.
    """
    await harness.member("owner@example.com", "A", "owner")
    owner = await harness.member_context("owner@example.com", "A")
    _skew_process_clock(monkeypatch, skew)

    now = _database_now(harness)
    created = await harness.identity.create_api_key(
        owner, "within the cap", "viewer", now + timedelta(days=1)
    )
    assert created.expires_at == now + timedelta(days=1), "the caller's expiry, stored as asked"

    for label, expires in (
        ("already past", now - timedelta(seconds=1)),
        ("beyond the year", now + timedelta(days=400)),
    ):
        with pytest.raises(ApiError) as refused:
            await harness.identity.create_api_key(owner, label, "viewer", expires)
        assert (refused.value.code, refused.value.status) == ("request.validation", 422), label

    assert [k.name for k in await harness.identity.list_api_keys(owner)] == ["within the cap"], (
        "a refused expiry minted no key and left no row"
    )
