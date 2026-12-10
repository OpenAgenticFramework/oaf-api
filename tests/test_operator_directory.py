# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The operator's directory: the order of the checks and the join of the two modules' rows.

The definers themselves, and their refusals, are measured against a real database in
``tests/db/test_m02_definers.py``; this file holds what the route layer adds on top of them.
"""

import uuid
from datetime import UTC, datetime

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from oaf_api.m01_identity.user_directory import DirectoryUser
from oaf_api.m02_tenancy.directory import DirectoryWorkspace
from oaf_api.operator_directory import OperatorDirectory


def _ctx(kind: str = "session") -> TenantContext:
    return TenantContext(
        tenant_id=str(uuid.UUID(int=1)),
        actor=Actor(kind="user", id="usr_00000000000000000000000000000001"),
        credential=kind,  # type: ignore[arg-type]
        credential_hash=SecretStr("not-a-credential"),
        source="ui",
        request_id="req_operator_directory",
    )


NOW = datetime(2026, 12, 9, tzinfo=UTC)
ALICE, BOB = uuid.UUID(int=0xA), uuid.UUID(int=0xB)
WS1, WS2, WS3 = uuid.UUID(int=0x11), uuid.UUID(int=0x12), uuid.UUID(int=0x13)

USERS = [
    DirectoryUser(
        ALICE, "Alice", "alice@example.test", "active", NOW, True, NOW, ((WS1, "owner"),)
    ),
    DirectoryUser(
        BOB,
        "Bob",
        "bob@example.test",
        "unverified",
        NOW,
        False,
        None,
        ((WS1, "viewer"), (WS2, "owner")),
    ),
]
WORKSPACES = [
    DirectoryWorkspace(WS1, "One", "standard", "active", NOW, 2, (ALICE,)),
    DirectoryWorkspace(WS2, "Two", "standard", "suspended", NOW, 1, (BOB,)),
    DirectoryWorkspace(WS3, "Three", "standard", "active", NOW, 0, ()),
]


class Operator:
    def __init__(self, allow: bool = True) -> None:
        self.allow = allow
        self.calls: list[bool] = []

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        self.calls.append(recent_second_factor)
        if not self.allow:
            raise ApiError("auth.operator_required", status=403)


class Users:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    async def list_users(self, ctx, *, after, limit, search=None, ids=None):  # type: ignore[no-untyped-def]
        self.calls.append({"after": after, "limit": limit, "search": search, "ids": ids})
        rows = [
            u for u in USERS if (after is None or u.id > after) and (ids is None or u.id in ids)
        ]
        return rows[:limit]


class Workspaces:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    async def list_workspaces(self, ctx, *, after, limit, search=None, ids=None):  # type: ignore[no-untyped-def]
        self.calls.append({"after": after, "limit": limit, "search": search, "ids": ids})
        rows = [
            w
            for w in WORKSPACES
            if (after is None or w.id > after) and (ids is None or w.id in ids)
        ]
        return rows[:limit]


async def test_workspaces_carry_member_count_and_owner_names() -> None:
    users, workspaces = Users(), Workspaces()
    directory = OperatorDirectory(Operator(), users, workspaces)
    page = await directory.workspaces(_ctx(), PageParams(limit=2), "o")
    assert [w.name for w in page.items] == ["One", "Two"]
    assert page.items[0].member_count == 2
    assert [(p.name, p.email) for p in page.items[0].owners] == [("Alice", "alice@example.test")]
    assert page.next_cursor == str(WS2)
    assert workspaces.calls[0] == {"after": None, "limit": 3, "search": "o", "ids": None}
    # One lookup of the owners on the page, by id, and nothing else from M1.
    assert users.calls == [{"after": None, "limit": 2, "search": None, "ids": [ALICE, BOB]}]
    last = await directory.workspaces(_ctx(), PageParams(limit=2, cursor=page.next_cursor), None)
    assert [w.name for w in last.items] == ["Three"] and last.next_cursor is None


async def test_users_carry_workspace_names_and_roles() -> None:
    users, workspaces = Users(), Workspaces()
    directory = OperatorDirectory(Operator(), users, workspaces)
    page = await directory.users(_ctx(), PageParams(limit=50), None)
    bob = page.items[1]
    assert (bob.state, bob.two_factor_enrolled, bob.last_sign_in_at) == ("unverified", False, None)
    assert [(w.workspace_name, w.role) for w in bob.workspaces] == [
        ("One", "viewer"),
        ("Two", "owner"),
    ]
    assert workspaces.calls == [{"after": None, "limit": 2, "search": None, "ids": [WS1, WS2]}]
    assert page.next_cursor is None


@pytest.mark.parametrize("method", ["workspaces", "users"])
async def test_a_non_operator_is_refused_before_anything_is_read(method: str) -> None:
    users, workspaces = Users(), Workspaces()
    operator = Operator(allow=False)
    directory = OperatorDirectory(operator, users, workspaces)
    with pytest.raises(ApiError) as caught:
        # A malformed cursor too: the caller is told it is not the operator, not about its input.
        await getattr(directory, method)(_ctx(), PageParams(limit=10, cursor="nope"), None)
    assert caught.value.code == "auth.operator_required"
    assert operator.calls == [True]
    assert users.calls == [] and workspaces.calls == []


@pytest.mark.parametrize("kind", ["api_key", "run", "delegation"])
async def test_only_a_session_is_admitted(kind: str) -> None:
    operator = Operator()
    directory = OperatorDirectory(operator, Users(), Workspaces())
    with pytest.raises(ApiError) as caught:
        await directory.users(_ctx(kind), PageParams(), None)
    assert caught.value.code == "auth.credential_kind_not_accepted"
    assert operator.calls == []


async def test_a_malformed_cursor_is_refused_for_the_operator() -> None:
    directory = OperatorDirectory(Operator(), Users(), Workspaces())
    with pytest.raises(ApiError) as caught:
        await directory.workspaces(_ctx(), PageParams(cursor="not-a-cursor"), None)
    assert caught.value.code == "request.bad_cursor"
