# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The status of every audit-writer refusal, against section 5 of the M13 contract (oaf-api#283).

Section 5 gives ``400`` for ``audit.tenant_mismatch``, ``audit.context_mismatch`` and
``audit.scope_mismatch``. Four raise sites returned ``403`` with CI green, because the only status
check in the repository compares the contract with itself, never with the code. So each code is
named here with its expected status written out, one test per raise site: a table read from the
code under test would agree with whatever the code holds.

Every refusal here is raised before the writer touches the database, so these run without one:
the engine and the authorizer are sentinels that would fail loudly if anything reached them.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection
from pydantic import SecretStr

from oaf_api.m13_observability.audit import PostgresAuditLog

# Section 5 of the M13 contract, written out rather than imported from anything under test.
CONTRACT_STATUS_TENANT_MISMATCH = 400
CONTRACT_STATUS_CONTEXT_MISMATCH = 400
CONTRACT_STATUS_SCOPE_MISMATCH = 400


class _Untouchable:
    """Stands in for the engine, the authorizer and a joined connection: any use is a failure."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"the refusal reached {name!r} before refusing")


def _ctx(tenant: str = "ten_" + "a" * 32) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="user", id="usr_" + "b" * 32),
        credential="session",
        credential_hash=SecretStr("c" * 64),
        source="ui",
        request_id="req_" + "d" * 32,
    )


def _entry(ctx: TenantContext, **update: Any) -> AuditEntry:
    entry = AuditEntry(
        scope="tenant",
        tenant_id=ctx.tenant_id,
        actor=ctx.actor,
        source=ctx.source,
        action="identity.team.created",
        target_kind="team",
        target_id="tem_" + "e" * 32,
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id=ctx.request_id,
    )
    return entry.model_copy(update=update)


def _log() -> PostgresAuditLog:
    return PostgresAuditLog(_Untouchable(), _Untouchable())  # type: ignore[arg-type]


async def test_record_audit_entry_for_another_tenant_is_400() -> None:
    ctx = _ctx()
    with pytest.raises(ApiError) as refused:
        await _log().record_audit(ctx, _entry(ctx, tenant_id="ten_" + "f" * 32))
    assert refused.value.code == "audit.tenant_mismatch"
    assert refused.value.status == CONTRACT_STATUS_TENANT_MISMATCH


async def test_record_audit_on_a_joined_connection_bound_to_no_tenant_is_400() -> None:
    """The joined-connection guard: a published connection with no tenant context bound to it."""
    ctx = _ctx()
    token = current_connection.set(_Untouchable())  # type: ignore[arg-type]
    try:
        with pytest.raises(ApiError) as refused:
            await _log().record_audit(ctx, _entry(ctx))
    finally:
        current_connection.reset(token)
    assert refused.value.code == "audit.tenant_mismatch"
    assert refused.value.status == CONTRACT_STATUS_TENANT_MISMATCH


async def test_record_audit_entry_with_another_actor_is_400() -> None:
    ctx = _ctx()
    impostor = Actor(kind="user", id="usr_" + "9" * 32)
    with pytest.raises(ApiError) as refused:
        await _log().record_audit(ctx, _entry(ctx, actor=impostor))
    assert refused.value.code == "audit.context_mismatch"
    assert refused.value.status == CONTRACT_STATUS_CONTEXT_MISMATCH


async def test_record_installation_audit_entry_with_another_source_is_400() -> None:
    ctx = _ctx()
    entry = _entry(ctx, scope="installation", tenant_id=None, source="api")
    with pytest.raises(ApiError) as refused:
        await _log().record_installation_audit(ctx, entry)
    assert refused.value.code == "audit.context_mismatch"
    assert refused.value.status == CONTRACT_STATUS_CONTEXT_MISMATCH


async def test_record_audit_installation_scoped_entry_is_400() -> None:
    ctx = _ctx()
    with pytest.raises(ApiError) as refused:
        await _log().record_audit(ctx, _entry(ctx, scope="installation", tenant_id=None))
    assert refused.value.code == "audit.scope_mismatch"
    assert refused.value.status == CONTRACT_STATUS_SCOPE_MISMATCH
