# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's ``trigger.read``, ``trigger.edit`` and ``trigger.test``, decided by M1 (M11 section 3).

``oaf-triggers`` asks M1's ``authorize`` for every trigger operation, and an action M1's registry
does not know is refused whoever asks. These run over the real internal listener and the real
authorizer, with the actions this image registers (``served_actions()``, filtered to M11's), so an
action missing from the image, or a spec that drifted from the contract, fails here.
"""

from typing import Literal

import pytest
from oaf_kernel.contracts.m01_identity import ActionSpec, Role
from oaf_kernel.ids import new_id

from oaf_api.app import served_actions
from tests.m01.harness import RealM01Harness
from tests.m01.test_internal import TOKENS, Listener, _code, _sha256

TRIGGER_NAMES = ("trigger.edit", "trigger.read", "trigger.test")

#: M11 section 3's table: (min_role, reads_only); none shareable, none job_ok, no run scope.
CONTRACT: dict[str, tuple[Role, bool]] = {
    "trigger.read": ("viewer", True),
    "trigger.edit": ("builder", False),
    "trigger.test": ("operator", False),
}

#: Exactly the trigger actions each tenant role is allowed (design 6.1's role table).
GRANTS = {
    "viewer": {"trigger.read"},
    "operator": {"trigger.read", "trigger.test"},
    "builder": {"trigger.read", "trigger.test", "trigger.edit"},
    "admin": set(TRIGGER_NAMES),
    "owner": set(TRIGGER_NAMES),
}


def _registered() -> list[ActionSpec]:
    return [spec for spec in served_actions() if spec.name.startswith("trigger.")]


def _target(trigger_id: str) -> dict[str, object]:
    return {"ref": {"kind": "trigger", "id": trigger_id}}


#: ``oaf-triggers``' own service identity: the real caller of these checks (M01 ``authorize``).
TRIGGERS_TOKEN = "probe-triggers-service-token-0123456789"


@pytest.fixture
async def listener(harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch) -> Listener:
    monkeypatch.setitem(TOKENS, "triggers", TRIGGERS_TOKEN)
    for service, token in TOKENS.items():
        harness.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, _sha256(token)),
        )
    await harness.declare_actions(_registered())
    return Listener(harness)


def test_this_image_registers_each_trigger_action_once_as_the_contract_gives_it() -> None:
    specs = _registered()
    assert sorted(spec.name for spec in specs) == list(TRIGGER_NAMES)
    for spec in specs:
        min_role, reads_only = CONTRACT[spec.name]
        assert spec == ActionSpec(name=spec.name, min_role=min_role, reads_only=reads_only), spec


@pytest.mark.parametrize("kind", ["session", "api_key"])
@pytest.mark.parametrize("role", list(GRANTS))
async def test_each_role_gets_exactly_its_trigger_actions(
    listener: Listener, role: str, kind: str
) -> None:
    caller = await listener.harness.context("A", kind, role)  # type: ignore[arg-type]
    trigger_id = new_id("trg")
    allowed = set()
    for action in TRIGGER_NAMES:
        for target in (None, _target(trigger_id)):
            body: dict[str, object] = {"action": action}
            if target is not None:
                body["target"] = target
            response = await listener.post("authorize", body, service="triggers", behalf=caller)
            if response.status_code == 200:
                allowed.add(action)
            else:
                assert (response.status_code, _code(response)) == (403, "auth.forbidden")
    assert allowed == GRANTS[role]


async def test_a_job_gets_no_trigger_action(listener: Listener) -> None:
    """A plain ``job``, and a webhook firing's bound ``job`` on its own trigger: none of the three.
    A firing's steps run through M11's and M1's definers, never through these actions."""
    h = listener.harness
    trigger_id = new_id("trg")
    plain = await h.resolve_bearer(await h.bearer("job", "A", subject=new_id("job")))
    firing = await h.bound_job("A", "webhook_firing", {"trigger_id": trigger_id})
    for job in (plain, firing):
        for action in TRIGGER_NAMES:
            for body in ({"action": action}, {"action": action, "target": _target(trigger_id)}):
                response = await listener.post("authorize", body, service="triggers", behalf=job)
                assert (response.status_code, _code(response)) == (403, "auth.forbidden"), (
                    job.source,
                    body,
                )


async def test_a_file_link_gets_no_trigger_action(listener: Listener) -> None:
    h = listener.harness
    await h.member("ana@example.com", "A", "owner")
    issuer = await h.member_context("ana@example.com", "A")
    trigger_id = new_id("trg")
    methods: tuple[Literal["GET", "PUT"], ...] = ("GET", "PUT")
    for method in methods:
        link = await h.file_link_credential(issuer, new_id("fil"), method)
        for action in TRIGGER_NAMES:
            for body in ({"action": action}, {"action": action, "target": _target(trigger_id)}):
                response = await listener.post("authorize", body, service="triggers", behalf=link)
                assert (response.status_code, _code(response)) == (403, "auth.forbidden"), (
                    method,
                    body,
                )
