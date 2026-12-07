# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The packages a run may mount: its own pins, digest included (oaf-kernel#185; ADR 0002 rule 5).

``oaf-runner``'s box start asks two listeners about a run's packages, and both must answer from the
same authority: M5's ``package_mounts`` (the mounts) and M18's ``get_installation_object_for_run``
(each object a mount names). That authority is **M9's pins for the caller's own run**, read under
the run's forwarded credential (``M09.get_run_pins``), never a list the caller sends. So the one
check lives here, and both listeners take it from here.

* ``mounts`` answers the mount of each asked package only when every one equals a pin of the
  caller's run -- package, version and identity digest -- and is installed so. Any other is
  ``package.not_found``, the one answer whether it is another run's pin, another tenant's, the same
  name and version under another digest, or not installed, and **nothing** is answered for the
  rest (glue#344 ruling 2).
* ``pinned_mount`` answers the mount of the package with this identity digest when the caller's
  run pins it, and ``None`` otherwise. M18 then serves only that mount's own objects.

**The run is the credential's.** ``ctx.actor.id`` of a ``run`` credential, the same subject M1
admitted; no request field names a run.

**An assistant run's credential** (oaf-api#559) resolves to the user it acts for (``actor.kind``
``user``), not to a run, so ``ctx.actor.id`` names no run for it. Its pins
are read from M15 instead (``AssistantRunPins``): the ``oaf/assistant`` ``tool_pins`` fixed on the
conversation row of the credential's own run, found from the credential's run scope in the
database, never from the request. Nothing else that credential could name is a pin: not another
run's, not an agent version's, not a package outside those ``tool_pins``. A run credential acting
for a user whose scope is not an assistant run's is refused (``auth.credential_kind_not_accepted``).

**When the pins cannot be read** -- this process has no service token, or oaf-orchestrator answers
anything but a pin list (a refusal, a not-found, a timeout) -- the reader raises
``platform.unavailable`` (503). It never answers an empty pin list for that: "I could not look" is
not "the run pins nothing", and a box start that read it as the second would report the package as
missing rather than the platform as down.
"""

import logging
from collections.abc import Sequence
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import CertifiedPackageMount
from oaf_kernel.contracts.m09_orchestrator import GetRunPinsRequest, PackagePin
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError

from oaf_api.m05_tools.catalogue import PostgresToolCatalogue

logger = logging.getLogger(__name__)

__all__ = [
    "AssistantRunPins",
    "OrchestratorRunPins",
    "RunPackageMounts",
    "RunPins",
    "RunPinsUnavailable",
]


class RunPins(Protocol):
    """``M09.get_run_pins`` for the caller's own run: the packages its version pins."""

    async def packages(self, ctx: TenantContext) -> list[PackagePin]: ...


class AssistantRunPins(Protocol):
    """M15's frozen ``oaf/assistant`` pins of the assistant run whose credential is in scope
    (M15's ``AssistantRunPackagePins``)."""

    async def packages(self, ctx: TenantContext) -> list[PackagePin]: ...


def _not_found() -> ApiError:
    return ApiError("package.not_found", status=404)


def _own_run(ctx: TenantContext) -> str:
    if ctx.credential != "run" or ctx.actor.kind != "run":
        # Both declarations admit ``run`` alone and the adapter refuses anything else first.
        raise ApiError("auth.credential_kind_not_accepted", status=403)
    return ctx.actor.id


class OrchestratorRunPins:
    """``get_run_pins`` over oaf-orchestrator's internal listener (caller ``api``), under the
    run's own credential, for the run that credential names.

    **Only a successful answer is a pin list.** Every failure of the call -- ``auth.forbidden``,
    ``run.not_found``, ``platform.unavailable``, a timeout, a refused connection, an answer that
    does not parse -- is ``platform.unavailable`` (503) for both package operations. The run asked
    about is the credential's own, which M1 has just admitted, so a refusal or a not-found from
    oaf-orchestrator says the two services disagree about a live run: that is the platform's fault
    to report, never "this run pins nothing" (which would become ``package.not_found`` or an empty
    success). The cause is logged by its code or exception type, never with the request."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def packages(self, ctx: TenantContext) -> list[PackagePin]:
        run_id = _own_run(ctx)
        try:
            with bind_credential(ctx):
                pins = await self._client.get_run_pins(GetRunPinsRequest(run_id=run_id))
            return list(pins.packages)
        except Exception as exc:  # noqa: BLE001 - every failure is the same answer, by design
            cause = exc.code if isinstance(exc, ApiError) else type(exc).__name__
            logger.warning("get_run_pins did not answer for a box start (%s); 503", cause)
            raise ApiError("platform.unavailable", status=503) from None


class RunPinsUnavailable:
    """No service token: this process cannot ask oaf-orchestrator, so it cannot know any run's
    pins. ``platform.unavailable``, never an empty list (module docstring)."""

    async def packages(self, ctx: TenantContext) -> list[PackagePin]:
        _own_run(ctx)
        raise ApiError("platform.unavailable", status=503)


def _key(pin: PackagePin) -> tuple[str, str, str | None]:
    return (pin.package, pin.version, pin.identity_digest)


class RunPackageMounts:
    """The caller's run's pins (``RunPins``, or ``AssistantRunPins`` for an assistant run's
    credential) checked before M5's catalogue is asked anything."""

    def __init__(
        self,
        pins: RunPins,
        catalogue: PostgresToolCatalogue,
        assistant: AssistantRunPins | None = None,
    ) -> None:
        self._pins = pins
        self._catalogue = catalogue
        self._assistant = assistant

    async def _run_pins(self, ctx: TenantContext) -> list[PackagePin]:
        """The pins of the credential's own run: M9's for a run acting as itself, M15's frozen
        ``tool_pins`` for an assistant run acting for its user (module docstring). Any other
        credential is refused before anything is read."""
        if ctx.credential == "run" and ctx.actor.kind == "run":
            return await self._pins.packages(ctx)
        # Not ``ctx.source``: over the internal listener it is the calling service's forwarded
        # source, not the resolver's ``assistant``. M15 decides from the credential's run scope
        # in the database whether this is an assistant run, and refuses any other.
        if ctx.credential == "run" and ctx.actor.kind == "user" and self._assistant is not None:
            return await self._assistant.packages(ctx)
        raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def mounts(
        self, ctx: TenantContext, packages: Sequence[PackagePin]
    ) -> list[CertifiedPackageMount]:
        """The mounts of ``packages``, in the order asked, or ``package.not_found`` for all of
        them when any one is not a pin of the caller's run (digest included) or not installed."""
        pinned = {_key(p) for p in await self._run_pins(ctx) if p.identity_digest}
        if any(_key(p) not in pinned for p in packages):
            raise _not_found()
        return await self._catalogue.mounts_of_packages(ctx, packages)

    async def pinned_mount(
        self, ctx: TenantContext, package_digest: str
    ) -> CertifiedPackageMount | None:
        """The mount of the package whose identity digest is ``package_digest``, when the caller's
        run pins it and it is installed so; ``None`` for every other case, told apart by
        nobody."""
        pin = next(
            (p for p in await self._run_pins(ctx) if p.identity_digest == package_digest),
            None,
        )
        if pin is None:
            return None
        try:
            [mount] = await self._catalogue.mounts_of_packages(ctx, [pin])
        except ApiError as exc:
            if exc.code == "package.not_found":
                return None
            raise
        return mount
