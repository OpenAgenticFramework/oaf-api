# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M9's ``run.start_diagnostic``, decided by M1 (contract M9 *The diagnostic task*).

A person's start needs admin; a diagnostic run's own child start is admitted only by its scope's
``child_refs {"diagnostic:1"}``. Over the real internal listener and the real authorizer, with
the spec this image registers (``ORCHESTRATOR_ACTIONS``), so a spec that drifted from the contract
fails here.
"""

from typing import Any

import pytest
from oaf_kernel.ids import new_id

from oaf_api.app import served_actions
from oaf_api.m01_identity.orchestrator_actions import ORCHESTRATOR_ACTIONS, START_DIAGNOSTIC
from tests.m01.harness import RealM01Harness
from tests.m01.test_internal import TOKENS, Listener, _code, _sha256

DIAGNOSTIC_TARGET = {"ref": {"kind": "diagnostic", "id": "diagnostic:1"}}


@pytest.fixture
async def listener(harness: RealM01Harness) -> Listener:
    for service, token in TOKENS.items():
        harness.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, _sha256(token)),
        )
    await harness.declare_actions(list(ORCHESTRATOR_ACTIONS))
    return Listener(harness)


def test_this_image_registers_the_diagnostic_start() -> None:
    names = [spec.name for spec in served_actions()]
    assert names.count(START_DIAGNOSTIC) == 1


async def test_a_person_needs_admin_to_start_a_diagnostic_run(listener: Listener) -> None:
    admin = await listener.harness.context("A", "session", "admin")
    builder = await listener.harness.context("A", "session", "builder")
    allowed = await listener.post("authorize", {"action": START_DIAGNOSTIC}, behalf=admin)
    assert allowed.status_code == 200, allowed.text
    refused = await listener.post("authorize", {"action": START_DIAGNOSTIC}, behalf=builder)
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden")


async def _run_with_children(listener: Listener, child_refs: list[str]) -> Any:
    h = listener.harness
    admin = await h.context("A", "session", "admin")
    run_id = new_id("run")
    scope = {
        "version_ref": "diagnostic:1",
        "started_by": admin.actor.id,
        "bound_connection_ids": [],
        "providers": [],
        "child_refs": child_refs,
    }
    recorded = await listener.post(
        "record_run_scope", {"run_id": run_id, "scope": scope}, behalf=admin, mutating=True
    )
    assert recorded.status_code == 200, recorded.text
    return await h.resolve_bearer(await h.bearer("run", "A", subject=run_id))


async def test_a_run_starts_a_diagnostic_child_only_when_its_scope_pins_one(
    listener: Listener,
) -> None:
    pinned = await _run_with_children(listener, ["diagnostic:1"])
    allowed = await listener.post(
        "authorize", {"action": START_DIAGNOSTIC, "target": DIAGNOSTIC_TARGET}, behalf=pinned
    )
    assert allowed.status_code == 200, allowed.text
    # The same run with no target, and a run whose scope pins nothing, are refused.
    bare = await listener.post("authorize", {"action": START_DIAGNOSTIC}, behalf=pinned)
    assert (bare.status_code, _code(bare)) == (403, "auth.forbidden")
    unpinned = await _run_with_children(listener, [])
    refused = await listener.post(
        "authorize", {"action": START_DIAGNOSTIC, "target": DIAGNOSTIC_TARGET}, behalf=unpinned
    )
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden")


async def test_the_diagnostic_start_admits_no_other_pinned_reference(listener: Listener) -> None:
    """A scope that pins an agent child beside ``diagnostic:1``: the agent's reference, or
    ``diagnostic:1`` under another kind, is refused for ``run.start_diagnostic``."""
    agent_id = new_id("agt")
    run = await _run_with_children(listener, ["diagnostic:1", agent_id, f"agent:{agent_id}:1"])
    for target in (
        {"ref": {"kind": "agent", "id": agent_id}},
        {"ref": {"kind": "diagnostic", "id": agent_id}},
        {"ref": {"kind": "agent", "id": "diagnostic:1"}},
    ):
        refused = await listener.post(
            "authorize", {"action": START_DIAGNOSTIC, "target": target}, behalf=run
        )
        assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), target
    allowed = await listener.post(
        "authorize", {"action": START_DIAGNOSTIC, "target": DIAGNOSTIC_TARGET}, behalf=run
    )
    assert allowed.status_code == 200, allowed.text


def test_the_listener_registry_holds_m9s_answer_action() -> None:
    """M9 asks M1 over the listener under ``pending_action.answer`` for every link read and
    answer (R16); an action the registry does not know is refused whoever asks, so without it no
    chat or email approval could ever be answered (oaf-api#63)."""
    from oaf_kernel.contracts.m09_orchestrator import ANSWER_ACTION

    from oaf_api.app import served_actions

    assert ANSWER_ACTION in served_actions()
