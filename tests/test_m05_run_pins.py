# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m05_tools.run_packages``: the one authority for which packages a run's box may mount
(oaf-kernel#185), without a database.

Three things, each paired with its admitted case:

* ``OrchestratorRunPins`` asks oaf-orchestrator for the **credential's own** run, with that
  credential bound, and only a successful answer is a pin list: every failure, a refusal and a
  not-found included, is ``platform.unavailable``;
* without a service token the pins are ``platform.unavailable``, never an empty list -- "could not
  look" is not "pins nothing";
* ``RunPackageMounts`` asks M5's catalogue nothing until every asked package equals a pin of the
  run, digest included.
"""

from collections.abc import Sequence
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m05_tools import CertifiedPackageMount
from oaf_kernel.contracts.m09_orchestrator import GetRunPinsRequest, PackagePin
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_api.m05_tools.run_packages import (
    OrchestratorRunPins,
    RunPackageMounts,
    RunPinsUnavailable,
)

DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
PIN = PackagePin(package="acme/echo", version="1.0.0", identity_digest=DIGEST)


def _ctx(kind: str = "run") -> TenantContext:
    actor = Actor(kind="run", id=new_id("run")) if kind == "run" else Actor(kind="user", id="usr_x")
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=actor,
        credential=kind,  # type: ignore[arg-type]
        credential_hash=SecretStr("0" * 64),
        source="system",
        request_id=new_id("req"),
    )


def _pins(packages: list[PackagePin]) -> Any:
    """``GetRunPinsResponse`` as far as the reader reads it: its packages."""
    return SimpleNamespace(packages=packages)


class _Client:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.asked: list[tuple[str, TenantContext | None]] = []

    async def get_run_pins(self, request: GetRunPinsRequest) -> Any:
        self.asked.append((request.run_id, current_tenant_context.get()))
        if isinstance(self.answer, ApiError):
            raise self.answer
        return self.answer


async def test_orchestrator_pins_are_the_credentials_own_run_asked_under_its_credential() -> None:
    ctx = _ctx()
    client = _Client(_pins([PIN]))
    assert await OrchestratorRunPins(client).packages(ctx) == [PIN]
    [(run_id, bound)] = client.asked
    assert run_id == ctx.actor.id
    assert bound is not None and bound.credential_hash == ctx.credential_hash


#: Every way ``get_run_pins`` can fail to answer. Only a successful answer is a pin list
#: (oaf-api#475 review): a refusal or a not-found for the credential's own, just-admitted run is
#: the two services disagreeing, and is the platform's to report.
FAILURES = [
    pytest.param(ApiError("auth.forbidden", status=403), id="forbidden"),
    pytest.param(ApiError("run.not_found", status=404), id="not_found"),
    pytest.param(ApiError("platform.unavailable", status=503), id="unavailable"),
    pytest.param(ApiError("platform.internal", status=500), id="internal"),
    pytest.param(httpx.ReadTimeout("planted"), id="timeout"),
    pytest.param(httpx.ConnectError("planted"), id="refused"),
    pytest.param(TimeoutError(), id="deadline"),
    pytest.param(ValueError("an answer that does not parse"), id="malformed"),
]


@pytest.mark.parametrize("failure", FAILURES)
async def test_every_get_run_pins_failure_is_unavailable_never_no_pins(failure: Exception) -> None:
    with pytest.raises(ApiError) as raised:
        await OrchestratorRunPins(_Client(failure)).packages(_ctx())
    assert (raised.value.code, raised.value.status) == ("platform.unavailable", 503)


@pytest.mark.parametrize("failure", FAILURES)
async def test_both_package_operations_answer_unavailable_when_the_pins_fail(
    failure: Exception,
) -> None:
    """``package_mounts`` (``mounts``) and the package-object read (``pinned_mount``) both answer
    503, never ``package.not_found``, ``None`` (-> ``installation_object.not_pinned``) or an empty
    success; and M5's catalogue is asked nothing."""
    catalogue = _Catalogue()
    reader: Any = catalogue
    mounts = RunPackageMounts(OrchestratorRunPins(_Client(failure)), reader)
    for call in (mounts.mounts(_ctx(), [PIN]), mounts.pinned_mount(_ctx(), DIGEST)):
        with pytest.raises(ApiError) as raised:
            await call
        assert raised.value.code == "platform.unavailable"
    assert catalogue.asked == []
    # The control: the same reader over a client that answers admits the run's own pin.
    answering = RunPackageMounts(OrchestratorRunPins(_Client(_pins([PIN]))), reader)
    assert [m.identity_digest for m in await answering.mounts(_ctx(), [PIN])] == [DIGEST]


async def test_without_a_service_token_the_pins_are_unavailable_not_empty() -> None:
    with pytest.raises(ApiError) as raised:
        await RunPinsUnavailable().packages(_ctx())
    assert raised.value.code == "platform.unavailable"


async def test_only_a_run_credential_has_run_pins() -> None:
    client = _Client(_pins([PIN]))
    for reader in (OrchestratorRunPins(client), RunPinsUnavailable()):
        with pytest.raises(ApiError) as raised:
            await reader.packages(_ctx("session"))
        assert raised.value.code == "auth.credential_kind_not_accepted"
    assert client.asked == []


class _Pins:
    def __init__(self, packages: list[PackagePin]) -> None:
        self._packages = packages

    async def packages(self, ctx: TenantContext) -> list[PackagePin]:
        return list(self._packages)


class _Catalogue:
    def __init__(self) -> None:
        self.asked: list[list[PackagePin]] = []

    async def mounts_of_packages(
        self, ctx: TenantContext, packages: Sequence[PackagePin]
    ) -> list[CertifiedPackageMount]:
        self.asked.append(list(packages))
        return [
            CertifiedPackageMount(
                package=p.package,
                package_version=p.version,
                identity_digest=p.identity_digest or "",
                archive_object=p.identity_digest or "",
                signature_objects=("sha256:" + "c" * 64,),
                certificate_objects=("sha256:" + "d" * 64,),
            )
            for p in packages
        ]


def _mounts(pins: list[PackagePin]) -> tuple[RunPackageMounts, _Catalogue]:
    catalogue = _Catalogue()
    reader: Any = catalogue
    return RunPackageMounts(_Pins(pins), reader), catalogue


async def test_mounts_of_a_runs_own_pins_are_answered() -> None:
    mounts, catalogue = _mounts([PIN])
    [mount] = await mounts.mounts(_ctx(), [PIN])
    assert mount.identity_digest == DIGEST
    assert catalogue.asked == [[PIN]]


async def test_a_package_the_run_does_not_pin_refuses_the_whole_answer_unasked() -> None:
    forged = PIN.model_copy(update={"identity_digest": OTHER})
    sibling = PackagePin(package="acme/other", version="1.0.0", identity_digest=OTHER)
    for asked in ([forged], [PIN, sibling], [PIN.model_copy(update={"version": "1.0.1"})]):
        mounts, catalogue = _mounts([PIN])
        with pytest.raises(ApiError) as raised:
            await mounts.mounts(_ctx(), asked)
        assert raised.value.code == "package.not_found", asked
        assert catalogue.asked == []


async def test_pinned_mount_is_none_for_a_package_the_run_does_not_pin() -> None:
    mounts, catalogue = _mounts([PIN])
    assert await mounts.pinned_mount(_ctx(), OTHER) is None
    assert catalogue.asked == []
    found = await mounts.pinned_mount(_ctx(), DIGEST)
    assert found is not None and found.identity_digest == DIGEST


def _assistant_ctx(source: str = "assistant") -> TenantContext:
    """An assistant run's credential as M1 resolves it: ``run``, acting as its user."""
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="user", id="usr_x"),
        credential="run",
        credential_hash=SecretStr("0" * 64),
        source=source,  # type: ignore[arg-type]
        request_id=new_id("req"),
    )


async def test_an_assistant_runs_pins_come_from_m15_never_from_m9() -> None:
    """oaf-api#559: an assistant run's credential names a user, so M9 is not asked for its pins;
    M15's frozen ``tool_pins`` are, and only those admit a package."""
    agent = _Client(_pins([PIN]))
    catalogue = _Catalogue()
    reader: Any = catalogue
    mounts = RunPackageMounts(OrchestratorRunPins(agent), reader, _Pins([PIN]))
    [mount] = await mounts.mounts(_assistant_ctx(), [PIN])
    assert mount.identity_digest == DIGEST
    assert (await mounts.pinned_mount(_assistant_ctx(), DIGEST)) is not None
    assert await mounts.pinned_mount(_assistant_ctx(), OTHER) is None
    sibling = PackagePin(package="acme/other", version="1.0.0", identity_digest=OTHER)
    with pytest.raises(ApiError) as raised:
        await mounts.mounts(_assistant_ctx(), [sibling])
    assert raised.value.code == "package.not_found"
    assert agent.asked == []


async def test_a_user_acting_run_is_refused_without_m15() -> None:
    catalogue = _Catalogue()
    reader: Any = catalogue
    without = RunPackageMounts(_Pins([PIN]), reader)
    for call in (
        without.mounts(_assistant_ctx(), [PIN]),
        without.pinned_mount(_assistant_ctx(), DIGEST),
    ):
        with pytest.raises(ApiError) as raised:
            await call
        assert raised.value.code == "auth.credential_kind_not_accepted"
    assert catalogue.asked == []


async def test_the_forwarded_source_does_not_decide_an_assistant_runs_pins() -> None:
    """Over the internal listener ``ctx.source`` is the calling service's (the runner forwards
    ``system``), so M15, not the source, decides: the E2E box start was refused on the source."""
    catalogue = _Catalogue()
    reader: Any = catalogue
    mounts = RunPackageMounts(_Pins([]), reader, _Pins([PIN]))
    [mount] = await mounts.mounts(_assistant_ctx("system"), [PIN])
    assert mount.identity_digest == DIGEST
