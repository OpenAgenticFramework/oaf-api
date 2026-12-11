# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""First-run step 6: ``runRunnerCheck`` over ``M10.runner_check`` (contract M17 section 3).

**What M10 serves, and where the declaration comes from.** The kernel declares ``RunnerHealth``
(the M10 contract module, *Health (no tenant)*) as a plain Protocol with no wire declaration,
and ``RunnerInternalV1`` does not carry its two operations. ``oaf-runner`` serves them on its
internal listener under ``/internal/m10/v1/runner_check`` and ``/internal/m10/v1/capacity``, with
no credential and caller ``api`` only (``oaf_runner/health_internal.py``, oaf-runner#50). The
declaration below is that one, operation for operation: the paths come from the module, the major
and the operation names, and the answers are the kernel's own ``RunnerCheck`` and
``RunnerCapacity``, so nothing else needs to be shared. ``capacity`` and ``running_images`` are
declared because they are the rest of the same contract and M13's platform health is their caller;
nothing in this module calls them.

**The key, never the text.** M10 answers ``RunnerProblem``, whose ``message`` is resolved into one
language. M17 serves ``runner.problem.<code>`` instead (``RunnerCheckProblem``), so the UI picks the
language, and the codes keep M10's order.

**A check that could not be made is never a pass.** No service token, the runner unreachable, a
refusal from its listener, an answer that does not validate, or the deadline running out: each is
503 ``platform.unavailable``, logged by type and status only, and nothing is recorded for step 6.
An answer of "no problems" is accepted only from a ``RunnerCheck`` that validated, whose own model
holds ``ok`` true exactly when the list is empty.
"""

import logging
import time
from typing import Any, Protocol

import httpx
from oaf_kernel.contracts.m10_runner import (
    RunnerCapacity,
    RunnerCheck,
    RunningImages,
    RunningImagesQuery,
)
from oaf_kernel.contracts.m17_setup import RunnerCheckProblem, RunnerCheckReport
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import call_deadline, contract, operation
from oaf_kernel.runner_problems import runner_problem_key
from pydantic import BaseModel, ConfigDict, ValidationError

__all__ = [
    "RUNNER_CHECK_DEADLINE_S",
    "HealthQuery",
    "NoRunnerCheck",
    "RunnerCheckOverM10",
    "RunnerChecks",
    "RunnerHealthInternalV1",
    "report_of",
]

logger = logging.getLogger(__name__)

# How long ``runRunnerCheck`` waits for M10. The check starts two test boxes and probes each
# guarantee with a bounded connect, which on a loaded host is more than the internal client's
# 30 s default; the bound is sent as ``OAF-Deadline`` so the runner stops at the same moment.
RUNNER_CHECK_DEADLINE_S = 120.0


class HealthQuery(BaseModel):
    """Neither operation takes an argument: the body is ``{}``, and anything in it is refused."""

    model_config = ConfigDict(extra="forbid", frozen=True)


@contract(module="m10", major=1)  # /internal/m10/v1/{runner_check, capacity, running_images}
class RunnerHealthInternalV1(Protocol):
    """``oaf-runner``'s declaration of ``RunnerHealth`` on its internal listener, verbatim."""

    @operation(callers=frozenset({"api"}), kinds=None, mutating=False, errors=())
    async def runner_check(self, request: HealthQuery) -> RunnerCheck:
        """As ``RunnerHealth.runner_check``."""
        ...

    @operation(callers=frozenset({"api"}), kinds=None, mutating=False, errors=())
    async def capacity(self, request: HealthQuery) -> RunnerCapacity:
        """As ``RunnerHealth.capacity``."""
        ...

    @operation(
        callers=frozenset({"api"}),
        kinds=None,
        mutating=False,
        errors=("platform.unavailable",),
    )
    async def running_images(self, request: RunningImagesQuery) -> RunningImages:
        """As ``RunnerHealth.running_images`` (oaf-api#83): what each service runs, by digest."""
        ...


class RunnerChecks(Protocol):
    """What step 6 needs of M10: one check, answered as M17 serves it."""

    async def run(self) -> RunnerCheckReport: ...


def report_of(check: RunnerCheck) -> RunnerCheckReport:
    """M10's answer as M17 serves it: each problem's code and its catalogue key, in M10's order."""
    problems = [
        RunnerCheckProblem(code=p.code, message_key=runner_problem_key(p.code))
        for p in check.problems
    ]
    return RunnerCheckReport(ok=not problems, problems=problems)


class RunnerCheckOverM10:
    """``RunnerChecks`` over the internal client for ``RunnerHealthInternalV1``."""

    def __init__(self, client: Any, *, deadline_s: float = RUNNER_CHECK_DEADLINE_S) -> None:
        # ``Any`` because the client is built from a Protocol, which is abstract to the type
        # checker (the same reason ``build_providers`` types M4's client that way).
        self._client = client
        self._deadline_s = deadline_s

    async def run(self) -> RunnerCheckReport:
        token = call_deadline.set(time.time() + self._deadline_s)
        failure: str | None = None
        try:
            check = await self._client.runner_check(HealthQuery())
        except ApiError as exc:
            failure = f"the runner answered {exc.status} {exc.code}"
        except (httpx.HTTPError, ValidationError) as exc:
            failure = f"the call failed with {type(exc).__name__}"
        finally:
            call_deadline.reset(token)
        if failure is not None:
            # Raised outside the handlers so no exception is chained: the answer says the check
            # could not be made, and the log line says why, by type and status only.
            logger.error("runner check not made: %s", failure)
            raise ApiError("platform.unavailable", status=503)
        if not isinstance(check, RunnerCheck):  # pragma: no cover - the client validates
            raise ApiError("platform.unavailable", status=503)
        return report_of(check)


class NoRunnerCheck:
    """``RunnerChecks`` for a process with no service token: every check is unavailable.

    Not a failing report and not a pass. Without the token this process cannot authenticate to
    ``oaf-runner``'s internal listener at all, so nothing about the runner is known; 503 says that,
    where a report with a problem in it would blame the runner for an installation setting.
    """

    async def run(self) -> RunnerCheckReport:
        raise ApiError("platform.unavailable", status=503)
