# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's ``require_operator``: the authorisation every operator operation goes through (oaf-api#16).

This replaces ``RefusesOperator``, the placeholder that refused everyone until this ticket. That
class was injected in five places -- the gateway, M2's service, M2's operator routes, M13's module
health and M13's operator routes -- deliberately as **one** object, so the three could not come to
disagree about who the operator is.

**The real check keeps the property but not the mechanism, and the difference is worth stating**
(review round 1 caught the overclaim): ``app.py`` constructs a separate instance for M2's service,
for the gateway's identity, for M2's route installation and for M1's operator routes. They cannot
disagree because this class is **stateless over the engine** and there is one engine per process --
not because one object is shared. What the placeholder's "one object" comment guarded against was a
*stub* replaced in one place and not the others; there is no stub now and no second implementation
to diverge from.

**Three refusals, and they are not interchangeable.**

* ``auth.operator_required`` -- the session's user is not the installation operator.
* ``auth.two_factor_enrolment_required`` -- the operator has not confirmed two-factor enrolment:
  the first-admin gate (M01 section 2, the first-admin exception; oaf-api#242). Its remedy is to
  enrol, and it is the kernel fake's answer for this caller, which refuses an un-enrolled
  operator's session everything but the enrolment operations before it asks anything else.
* ``auth.step_up_required`` -- an enrolled operator who has not presented a second factor inside
  the window.

**A NULL second-factor time alone is still a step-up, not an enrolment prompt** (oaf-api#225,
folded in from oaf-api#260). A129 answers ``NULL`` for an operator who never enrolled **and** for an
enrolled one whose family has no presentation recorded, so deciding the enrolment code from that
NULL told an operator the console already shows as enrolled to go and enrol -- a dead end, and a
403 where the right answer is 401. The enrolment code is now decided from **enrolment** instead:
A139's ``two_factor_enrolled``, which ``oaf_app`` reads through that definer and which is what the
console itself shows. An enrolled operator with a NULL or stale factor is still told to step up.

**The recency comparison happens in SQL, against the database clock**, and so does the window read.
Comparing a timestamp from the database against this process's clock would make the gate depend on
two clocks agreeing, and the window itself lives in ``installation_auth_settings`` -- so both sides
of the comparison are read in the same statement as the value being compared.

**The window is inclusive**: ``now() - at <= window``, so a factor presented exactly one window ago
is still recent. The strict form this held before admitted one tick less than the setting says, and
the only input that can tell the two apart is exact equality -- which is why
``tests/m01/test_operator.py::test_the_window_is_inclusive_at_its_own_edge`` plants the timestamp
and evaluates this statement inside **one** transaction. Across two, ``now()`` has already moved on
and an inclusive ``<=`` correctly refuses, so the test would fail against correct code and the
obvious repair -- a margin -- stops it being a boundary test at all.

**The window is the installation's** ``operator_step_up_window``, default 15 minutes. The operation
that writes it, ``updateAuthSettings``, is trimmed out of this ticket, so today the column holds its
created default and nothing can change it. The ruling that ``/v1/operator/auth-settings`` is gated
by a **fixed** 15 minutes rather than by this column stands and belongs with that endpoint when it
is built (OpenAgenticFramework#151): an operation gated by the setting it writes would widen its own
gate.

**The credential kind is checked by the ROUTE, not here**, and that placement was measured rather
than chosen. ADR 0020 point 4 makes an operator operation a person's decision, so an ``api_key``, a
``run``, a ``job`` or a ``delegation`` must be refused -- and M2's four operator routes already do
it in their own ``admit_operator``, with the definer checking again. Putting the check in here as
well looked like defence in depth and was a behaviour change in somebody else's module: it turned
``getVaultStatus``'s answer to an API key from ``auth.operator_required`` into
``auth.credential_kind_not_accepted``, which the tenant isolation suite caught because that
operation is its positive control for *admitted, then refused*.

So the kind is left to the route, and the gate still refuses every non-session credential: A46
``oaf.current_credential_is_operator()`` is false for anything that is not a live ``session``, so
an API key reaching this check gets ``auth.operator_required``. A restore session is refused too,
by both A46 and A129 -- it is admitted to the restore and to reads, never to an operator action
(ruling R16).
"""

from oaf_kernel.context import TenantContext
from oaf_kernel.db import scoped_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m01_identity.common import err

# One statement: the identity, and whether a second factor was presented recently enough. ``f`` is
# a CTE so A129 is called once. The time itself is deliberately **not** selected: NULL and stale
# are one refusal, so a column that told them apart would invite a branch that tells them apart.
#
# ``enrolled`` is the first-admin gate's half (M01 section 2, the first-admin exception): an
# operator who has not confirmed enrolment is told to enrol, not to step up, because a step-up is
# impossible for them. A139's ``two_factor_enrolled`` tells the two cases apart, which A129's NULL
# cannot -- the reason oaf-api#225 stopped answering the enrolment code from NULL alone.
_OPERATOR = text(
    "WITH f AS (SELECT oaf.current_session_second_factor_at() AS at) "
    "SELECT oaf.current_credential_is_operator() AS is_operator, "
    "       COALESCE((SELECT p.two_factor_enrolled FROM oaf.my_profile() p), false) AS enrolled, "
    "       f.at IS NOT NULL AND now() - f.at <= ("
    "           SELECT operator_step_up_window FROM m01_identity.installation_auth_settings"
    "       ) AS recent "
    "  FROM f"
)


class PostgresOperatorCheck:
    """``require_operator`` over this process's engine.

    **``engine`` may be ``None``, and then everything is refused.** A process handed its own
    gateway and no engine -- the shape the gateway's own tests use over fakes -- has no database to
    ask, and "I could not establish that you are the operator" is a refusal, never a pass. That is
    also exactly what the ``RefusesOperator`` placeholder did on that path before this ticket, so
    the fake-backed apps keep the behaviour they had; what changes is only that a process **with**
    an engine now gets a real answer instead of a refusal.
    """

    def __init__(self, engine: AsyncEngine | None) -> None:
        self._engine = engine

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        """Refuse unless the caller is the installation operator, and (when asked) presented a
        second factor inside the step-up window.

        M01 has every operator route pass ``recent_second_factor=True``. The parameter stays only
        because the kernel signature keeps it, and a test in ``tests/m01/test_operator.py``
        (``test_no_call_site_passes_recent_second_factor_false``) holds every call site to it.
        """
        if self._engine is None:
            raise err("auth.operator_required")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_OPERATOR)).one()
        if not row.is_operator:
            raise err("auth.operator_required")
        if not row.enrolled:
            raise err("auth.two_factor_enrolment_required")
        if recent_second_factor and not row.recent:
            raise err("auth.step_up_required")
