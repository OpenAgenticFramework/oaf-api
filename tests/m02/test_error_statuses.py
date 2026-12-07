# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One error code, one HTTP status, whoever raises it.

M1 and M2 both answer ``tenant.suspended``: M1's resolver when it refuses a credential, M2's
service when a definer refuses a change. They each hold their own code-to-status table, which is
right -- neither module should import the other's -- and that is exactly how the two come to
disagree. A caller that has to know *which module* refused it to know what a status meant has no
usable retry rule.

The first two tests here are that guard and need no database. The third does: an existence oracle
is a statement about what the definers answer, so it has to ask them.
"""

from typing import Any

import pytest
from oaf_kernel.errors import ApiError, assert_known_code
from oaf_kernel.ids import to_uuid
from sqlalchemy.exc import DBAPIError

from oaf_api.m01_identity.common import STATUS as M01_STATUS
from oaf_api.m02_tenancy.service import (
    ANSWERED_STATUS,
    DEFINER_CODES,
    DEFINER_REASONS,
    NOT_MINE,
    NOT_MINE_STATUS,
    _definer_error,
)
from tests.m02.harness import RealM02Harness


def test_shared_codes_carry_the_same_status_in_m1_and_m2() -> None:
    """Over every code this module answers, not only the ones a definer raises.

    ``DEFINER_CODES`` alone left ``tenant.deleted`` and ``auth.forbidden`` outside the guard --
    both answered from this module, both in M1's table, and neither compared -- while the comment
    beside them said the two tables agree. ``ANSWERED_STATUS`` is the whole set.
    """
    shared = sorted(set(ANSWERED_STATUS) & set(M01_STATUS))
    assert shared, "nothing shared: this guard has stopped guarding anything"
    assert {code: ANSWERED_STATUS[code] for code in shared} == {
        code: M01_STATUS[code] for code in shared
    }
    # And every code a definer raises is answered from somewhere, so the wider set cannot drift
    # into covering less than the narrower one did.
    assert set(DEFINER_CODES) <= set(ANSWERED_STATUS)


def test_the_definer_table_covers_only_codes_with_a_message() -> None:
    """Every code M2 turns a definer refusal into is a real user-facing code.

    A code with no message in the kernel's catalogue reaches the caller as an untranslated string,
    and the kernel's error handler is the only place that would notice. Checked here, where the
    list lives, rather than waiting for the one request that raises it.
    """
    for code in ANSWERED_STATUS:
        assert_known_code(code)


async def test_a_publisher_cannot_tell_a_stranger_from_a_nonexistent_workspace(
    harness: RealM02Harness,
) -> None:
    """One answer per operation for every target that is not the caller's child.

    The definers distinguish "no authority row" (``tenant.not_found``) from "a row that is not
    your child" (``tenant.not_parent``), and a caller that can see the difference has an existence
    oracle: it learns whether a workspace it may not see exists at all.

    **Per-operation uniformity is what closes it**, which is the scheme the suite's fixed choices
    describe: one code for both cases, chosen per operation. Comparing across operations leaks
    nothing, because each is uniform in itself. So the two suspension operations are checked
    against ``NOT_MINE`` and the read against its own answer, and each is checked over every shape
    of target rather than over the one that was easy to seed:

    * the caller itself;
    * an active stranger;
    * a **suspended** stranger and one an operator suspended -- A60 checks parentage before state,
      so these must not surface ``tenant.invalid_state`` or ``tenant.suspended_by_operator`` and
      say "this workspace exists, and here is what state it is in";
    * a well-formed id naming nothing;
    * a spelling the id parser refuses, which must not fall out as a 500 or a parse error.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    operator = await harness.operator()
    active = await harness.seed_tenant("Active")
    suspended = await harness.seed_tenant("Suspended")
    await harness.suspend(suspended, "publisher")
    by_operator = await harness.seed_tenant("ByOperator")
    await harness.tenancy.suspend_as_operator(operator, by_operator, None)

    targets = {
        "self": publisher.tenant_id,
        "active stranger": active,
        "suspended stranger": suspended,
        "operator-suspended stranger": by_operator,
        "no such id": "ten_0192f0aa4c3b7d6e8f9a0b1c2d3e4f50",
        "malformed": "not-an-id",
        "wrong case": "ten_0192F0AA4C3B7D6E8F9A0B1C2D3E4F50",
    }

    async def answers(call: Any) -> tuple[str, int]:
        try:
            await call
        except ApiError as exc:
            return exc.code, exc.status
        return "no refusal", 200

    for name, expected in (
        ("suspend_buyer", (NOT_MINE, NOT_MINE_STATUS)),
        ("reactivate_buyer", (NOT_MINE, NOT_MINE_STATUS)),
        ("get_buyer_tenant", ("tenant.not_found", 404)),
    ):
        got = {}
        for label, target in targets.items():
            operation = getattr(harness.tenancy, name)
            call = (
                operation(publisher, target, None)
                if name == "suspend_buyer"
                else operation(publisher, target)
            )
            got[label] = await answers(call)
        assert set(got.values()) == {expected}, (name, got)


async def test_an_operator_may_not_target_its_own_workspace(harness: RealM02Harness) -> None:
    """A64 and A65 refuse it with a privilege fault, which must not reach a caller as a 500.

    The operator has a workspace like anybody else, and all three of its mutations refuse that
    workspace as a target. Nothing translated that: the fault propagated and the caller got an
    unmapped database error. ``auth.forbidden`` because it is a statement about the caller --
    there is nothing to hide about a workspace an operator can already list.
    """
    operator = await harness.operator()
    other = await harness.seed_tenant("Other")

    for call in (
        harness.tenancy.suspend_as_operator(operator, operator.tenant_id, None),
        harness.tenancy.reactivate_as_operator(operator, operator.tenant_id),
        harness.tenancy.set_publisher_status_as_operator(operator, operator.tenant_id, True),
    ):
        with pytest.raises(ApiError) as refused:
            await call
        assert (refused.value.code, refused.value.status) == ("auth.forbidden", 403)

    # And the operator can still act on somebody else's workspace, so the guard is not a blanket
    # refusal of the three operations.
    assert (await harness.tenancy.suspend_as_operator(operator, other, None)).state == "suspended"


async def test_a_deleted_caller_is_told_it_is_deleted_and_not_that_it_is_suspended(
    harness: RealM02Harness,
) -> None:
    """Two different answers, and the caller can act on the difference.

    A suspension is lifted by the publisher or the operator; a deletion is undone only by the
    owner's restore inside the grace, and the kernel gives the two different statuses -- 403 and
    410. Reporting a deleted workspace as suspended sends its owner to the wrong party.

    The state is planted: ``delete_current_tenant`` is oaf-api#125's and answers 503 here, so the
    only way to reach this branch today is to write the state the deletion transaction will write.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    buyer = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    harness.su.execute(
        "UPDATE m02_tenancy.tenants SET state = 'deleted', deleted_at = now(), "
        "purge_after = now() + interval '30 days' WHERE id = %s",
        (to_uuid(publisher.tenant_id, "ten"),),
    )
    harness.su.execute(
        "UPDATE oaf.tenant_links SET state = 'deleted' WHERE tenant_id = %s",
        (to_uuid(publisher.tenant_id, "ten"),),
    )
    with pytest.raises(ApiError) as refused:
        await harness.tenancy.suspend_buyer(publisher, buyer.tenant.id, None)
    assert (refused.value.code, refused.value.status) == ("tenant.deleted", 410)


class _Diag:
    def __init__(self, primary: str, detail: str | None) -> None:
        self.message_primary = primary
        self.message_detail = detail


class _Orig(Exception):
    def __init__(self, primary: str, detail: str | None, sqlstate: str = "P0001") -> None:
        super().__init__(primary)
        self.sqlstate = sqlstate
        self.diag = _Diag(primary, detail)


def _refusal(primary: str, detail: str | None, sqlstate: str = "P0001") -> Any:
    return _definer_error(DBAPIError("SELECT 1", {}, _Orig(primary, detail, sqlstate)))


def test_only_an_allowlisted_detail_reaches_the_caller() -> None:
    """The DETAIL of a database error is database text, so ``DEFINER_REASONS`` is what decides
    whether any of it is answered -- the same rule ``DEFINER_CODES`` applies to the code.

    Three directions, because an allowlist that lets everything through and one that lets nothing
    through both pass a one-sided test: the allowlisted reason is answered, a reason nobody
    allowlisted is dropped while its refusal still arrives, and a refusal with no DETAIL answers
    an empty ``details``. The last one matters because every other m02 definer raises without one.
    """
    assert DEFINER_REASONS, "nothing allowlisted: the first assertion below would prove nothing"
    reason = next(iter(DEFINER_REASONS))

    answered = _refusal("tenant.invalid_state", reason)
    assert (answered.code, answered.status) == ("tenant.invalid_state", 409)
    assert answered.details == {"reason": reason}

    for dropped in ('relation "oaf.credentials" does not exist', "Key (id)=(...) is duplicated"):
        refused = _refusal("tenant.invalid_state", dropped)
        assert refused.code == "tenant.invalid_state", dropped
        assert refused.details == {}, dropped

    assert _refusal("tenant.not_found", None).details == {}
    # And a sqlstate that is not a definer refusal is still not turned into one.
    assert _refusal("tenant.invalid_state", reason, sqlstate="42501") is None
