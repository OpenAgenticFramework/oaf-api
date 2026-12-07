# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's internal listener: a run's start, its broker token and its end, over HTTP, against the real
module (the thin slice, OpenAgenticFramework#246).

``/internal/m01/v1/...`` (ADR 0020). As for M03, M06 and M13: no probe contract and no local
Protocol -- these tests import the declaration, and ``test_every_declared_operation_is_mounted``
walks ``declared_operations`` rather than listing paths. The production ``mount`` is what is
exercised, over the harness's real credentials, directory and authorizer, behind the real resolver.

Refusals asserted here are named by code, and each says whose it is: the caller set and the
credential kinds are the adapter's (``auth.forbidden``, ``auth.credential_kind_not_accepted``),
everything else is M1's own.
"""

import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, IdentityInternalV1
from oaf_kernel.ids import new_id
from oaf_kernel.internal.contract import contract_id, declared_operations
from oaf_kernel.internal.identity import AUTHORIZATION, IDEMPOTENCY_KEY, ON_BEHALF_OF, SOURCE

from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m01_identity import internal as m01_internal
from oaf_api.m01_identity.approval_links import APPROVAL_LINK_ACTION
from oaf_api.m01_identity.bearer import bearer_hash
from oaf_api.settings import Settings
from tests.m01.harness import RealM01Harness

IDENTITY = contract_id(IdentityInternalV1)
BASE = f"/internal/{IDENTITY.module}/v{IDENTITY.major}"

# Bare service identities (ADR 0020 point 3), as ``oaf.service_identities`` stores them.
TOKENS = {
    "orchestrator": "probe-orch-service-token-0123456789",
    "runner": "probe-runner-service-token-0123456789",
    "auth": "probe-auth-service-token-0123456789",
}

# An action declared for these tests: the slice's own, ``agent.run``, with M06's spec.
AGENT_RUN = ActionSpec(name="agent.run", min_role="operator", shareable=True)
BOX = {"box_address": "10.4.0.7"}
# M9's answer check (min role builder, as the kernel suite declares it) and the pending action a
# link is minted for.
ANSWER = ActionSpec(name=APPROVAL_LINK_ACTION, min_role="builder")
PENDING = f"pact_{1:032x}"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Listener:
    """The real internal app with M1 mounted by the production ``mount``."""

    def __init__(self, harness: RealM01Harness) -> None:
        self.harness = harness
        self.app = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=harness.engine,
            context_resolver=m01_context_resolver(harness.http_resolver),
            cache_refresh_for=None,
        )
        m01_internal.mount(
            self.app.state.internal,
            credentials=harness.credentials,
            directory=harness.directory,
            authorizer=harness.authorizer,
        )

    async def post(
        self,
        operation: str,
        body: dict[str, Any],
        *,
        service: str = "orchestrator",
        behalf: TenantContext | None = None,
        mutating: bool = False,
    ) -> httpx.Response:
        headers = {AUTHORIZATION: f"Service {TOKENS[service]}"}
        if behalf is not None:
            hashed = behalf.credential_hash.get_secret_value()
            headers[ON_BEHALF_OF] = f"{hashed};{behalf.tenant_id}"
            headers[SOURCE] = behalf.source
        else:
            headers[SOURCE] = "system"
        if mutating:
            headers[IDEMPOTENCY_KEY] = uuid.uuid4().hex
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://internal.test"
        ) as client:
            return await client.post(f"{BASE}/{operation}", json=body, headers=headers)


def _code(response: httpx.Response) -> str:
    body = response.json()
    return str(body.get("error", {}).get("code", body))


@pytest.fixture
async def listener(harness: RealM01Harness) -> AsyncIterator[Listener]:
    for service, token in TOKENS.items():
        harness.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, _sha256(token)),
        )
    await harness.declare_actions([AGENT_RUN])
    yield Listener(harness)


def _scope(started_by: str, provider: str) -> dict[str, Any]:
    return {
        "version_ref": f"agent:{new_id('agt')}:1",
        "started_by": started_by,
        "bound_connection_ids": [],
        "providers": [provider],
        "child_refs": [],
    }


async def _started(listener: Listener) -> tuple[str, str, TenantContext]:
    """A run as ``oaf-orchestrator`` starts it, over the listener: the session that started it is
    authorised for ``agent.run`` and records the run's scope. Then the run credential the claim
    mints, seeded (A13 is M9's to call): the run id, its pinned provider, its context."""
    h = listener.harness
    session = await h.context("A", "session", "operator")
    allowed = await listener.post("authorize", {"action": AGENT_RUN.name}, behalf=session)
    assert allowed.status_code == 200, allowed.text
    run_id, provider = new_id("run"), new_id("prv")
    recorded = await listener.post(
        "record_run_scope",
        {"run_id": run_id, "scope": _scope(session.actor.id, provider)},
        behalf=session,
        mutating=True,
    )
    assert recorded.status_code == 200, recorded.text
    run = await h.resolve_bearer(await h.bearer("run", "A", subject=run_id))
    return run_id, provider, run


async def test_every_declared_operation_is_mounted(listener: Listener) -> None:
    """Walk the contract rather than listing the paths; a 404 is a declared operation unserved."""
    for operation in declared_operations(IdentityInternalV1):
        response = await listener.post(operation.name, {}, mutating=True)
        assert response.status_code != 404, f"{operation.name} is declared and not mounted"


async def test_authorize_answers_for_the_forwarded_credential(listener: Listener) -> None:
    """Both halves: the role ``agent.run`` needs is admitted, a role below it is refused by M1."""
    operator = await listener.harness.context("A", "session", "operator")
    viewer = await listener.harness.context("A", "session", "viewer")
    allowed = await listener.post("authorize", {"action": AGENT_RUN.name}, behalf=operator)
    assert allowed.status_code == 200, allowed.text
    refused = await listener.post("authorize", {"action": AGENT_RUN.name}, behalf=viewer)
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden")


async def test_record_run_scope_is_once_and_the_orchestrators_alone(listener: Listener) -> None:
    session = await listener.harness.context("A", "session", "operator")
    run_id = new_id("run")
    body = {"run_id": run_id, "scope": _scope(session.actor.id, new_id("prv"))}
    first = await listener.post("record_run_scope", body, behalf=session, mutating=True)
    assert first.status_code == 200, first.text
    again = await listener.post("record_run_scope", body, behalf=session, mutating=True)
    assert _code(again) == "auth.run_scope_exists"
    # ``runner`` is a caller of other M1 operations and not of this one (the adapter's refusal).
    foreign = await listener.post(
        "record_run_scope",
        {"run_id": new_id("run"), "scope": body["scope"]},
        service="runner",
        behalf=session,
        mutating=True,
    )
    assert (foreign.status_code, _code(foreign)) == (403, "auth.forbidden")


async def test_the_broker_token_path_issue_bind_resolve_revoke(listener: Listener) -> None:
    """The box's broker token as ``oaf-runner`` handles it, and the broker's lookup.

    The token travels unmasked (the operation returns a secret), the grant names the run and
    carries the run credential's hash unmasked -- it is what the broker forwards next -- and after
    the revocation the same token resolves to nothing.
    """
    run_id, provider, run = await _started(listener)
    issued = await listener.post(
        "issue_broker_token", {"run_id": run_id}, service="runner", behalf=run, mutating=True
    )
    assert issued.status_code == 200, issued.text
    token = issued.json()["token"]
    assert len(token) == 64 and "*" not in token, "the token is sent unmasked, once"

    lookup = {"token_hash": bearer_hash(token), "source": BOX}
    unbound = await listener.post("resolve_broker_token", lookup, service="runner")
    # Unusable until bound, with the contract's own code since oaf-api#26.
    assert (unbound.status_code, _code(unbound)) == (403, "auth.broker_token_unbound")

    bound = await listener.post(
        "bind_broker_token",
        {"run_id": run_id, "binding": BOX},
        service="runner",
        behalf=run,
        mutating=True,
    )
    assert bound.status_code == 200, bound.text

    grant = await listener.post("resolve_broker_token", lookup, service="runner")
    assert grant.status_code == 200, grant.text
    granted = grant.json()
    assert granted["run_id"] == run_id
    assert granted["tenant_id"] == run.tenant_id
    assert granted["providers"] == [provider]
    same_hash = granted["run_credential_hash"] == run.credential_hash.get_secret_value()
    assert same_hash, "the grant carries the run credential's hash, unmasked"

    wrong_source = await listener.post(
        "resolve_broker_token",
        {"token_hash": bearer_hash(token), "source": {"box_address": "10.4.0.8"}},
        service="runner",
    )
    assert _code(wrong_source) == "auth.broker_token_invalid"
    # ``orchestrator`` is not a caller of the broker's lookup.
    foreign = await listener.post("resolve_broker_token", lookup, service="orchestrator")
    assert (foreign.status_code, _code(foreign)) == (403, "auth.forbidden")

    revoked = await listener.post(
        "revoke_broker_tokens", {"run_id": run_id}, behalf=run, mutating=True
    )
    assert revoked.status_code == 200, revoked.text
    after = await listener.post("resolve_broker_token", lookup, service="runner")
    assert _code(after) == "auth.broker_token_invalid"


async def test_issue_broker_token_is_refused_for_another_run(listener: Listener) -> None:
    mine, _, run = await _started(listener)
    theirs, _, _ = await _started(listener)
    refused = await listener.post(
        "issue_broker_token", {"run_id": theirs}, service="runner", behalf=run, mutating=True
    )
    assert _code(refused) == "auth.forbidden"
    assert mine != theirs


async def test_is_credential_live_for_the_forwarded_run_credential(listener: Listener) -> None:
    _, _, run = await _started(listener)
    live = await listener.post("is_credential_live", {}, service="runner", behalf=run)
    assert live.status_code == 200, live.text
    assert live.json() == {"live": True}


async def test_revoke_run_credential_ends_the_forwarded_credential(listener: Listener) -> None:
    """The effect, whatever the answer: after the call the run credential is admitted nowhere.

    Asserted apart from the status, which the next test holds, so the one can be read without
    the other.
    """
    _, _, run = await _started(listener)
    revoked = await listener.post("revoke_run_credential", {}, behalf=run, mutating=True)
    assert revoked.status_code == 200, revoked.text
    assert await listener.harness.is_live(run) is False
    after = await listener.post("is_credential_live", {}, service="runner", behalf=run)
    assert (after.status_code, _code(after)) == (401, "auth.unauthenticated")


async def test_revoke_run_credential_answers_ok(listener: Listener) -> None:
    _, _, run = await _started(listener)
    # oaf-kernel v0.5.1 declares it deduplicated=False: the revocation removes the credential the
    # idempotency row's tenant wall reads, so no row is written and the call answers 200.
    revoked = await listener.post("revoke_run_credential", {}, behalf=run, mutating=True)
    assert revoked.status_code == 200, revoked.text
    again = await listener.post("revoke_run_credential", {}, behalf=run, mutating=True)
    assert again.status_code == 401  # a repeat is refused at admission: the credential is gone


async def test_list_members_with_role_in_the_derived_tenant(listener: Listener) -> None:
    h = listener.harness
    await h.user("owner@example.com")
    await h.member("owner@example.com", "A", "owner")
    session = await h.member_context("owner@example.com", "A")
    answer = await listener.post("list_members_with_role", {"roles": ["owner"]}, behalf=session)
    assert answer.status_code == 200, answer.text
    assert [m["email"] for m in answer.json()["members"]] == ["owner@example.com"]


async def test_record_run_scope_passes_a_firings_trigger_through(listener: Listener) -> None:
    """A triggered start records over the listener under the webhook firing's bound ``job``, naming
    the firing's trigger (oaf-api#420, oaf-api#422). The adapter hands ``trigger_id`` to M1: a call
    naming it records; the same firing naming no trigger, or another trigger, is refused by M1 and
    writes nothing, so the run id is still free for the call that names the right one."""
    h = listener.harness
    trigger = new_id("trg")
    firing = await h.bound_job("A", "webhook_firing", {"trigger_id": trigger})
    scope = _scope(firing.actor.id, new_id("prv"))

    run_id = new_id("run")
    for named in (None, new_id("trg")):
        refused = await listener.post(
            "record_run_scope",
            {"run_id": run_id, "scope": scope, "trigger_id": named},
            behalf=firing,
            mutating=True,
        )
        assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), named

    recorded = await listener.post(
        "record_run_scope",
        {"run_id": run_id, "scope": scope, "trigger_id": trigger},
        behalf=firing,
        mutating=True,
    )
    assert recorded.status_code == 200, recorded.text
    run = await h.resolve_bearer(await h.bearer("run", "A", subject=run_id))
    assert (await h.credentials.run_scope(run, run_id)).providers == frozenset(scope["providers"])


async def test_authorize_judges_an_approval_link_under_the_operation_named(
    listener: Listener,
) -> None:
    """M9 asks ``authorize`` for ``pending_action.answer`` under the link while it serves
    ``approvePendingAction`` and names that operation (``operation_id``, oaf-kernel#212). M1 must
    run the check under it: a link is admitted only for its own action while an answer operation
    is served. Naming none, or another operation, is refused; named, it is admitted. The refusals
    come first, since an admitted answer is what spends a link."""
    h = listener.harness
    await h.declare_actions([ANSWER])
    await h.member("owner@example.com", "A", "owner")
    await h.member("ana@example.com", "A", "builder")
    owner = await h.member_context("owner@example.com", "A")
    ana = (await h.member_context("ana@example.com", "A")).actor.id
    link = await h.resolve_bearer(
        await h.issue_approval_link(owner, PENDING, ana, h.now() + timedelta(hours=1))
    )
    assert link.credential == "approval_link"
    body: dict[str, Any] = {
        "action": ANSWER.name,
        "target": {"ref": {"kind": "pending_action", "id": PENDING}},
    }

    unnamed = await listener.post("authorize", body, behalf=link)
    assert (unnamed.status_code, _code(unnamed)) == (403, "auth.forbidden"), unnamed.text
    for other in ("startRun", "listPendingActions"):
        refused = await listener.post("authorize", {**body, "operation_id": other}, behalf=link)
        assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), other

    admitted = await listener.post(
        "authorize", {**body, "operation_id": "approvePendingAction"}, behalf=link
    )
    assert admitted.status_code == 200, admitted.text
