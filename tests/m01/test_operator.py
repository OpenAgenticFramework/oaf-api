# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's operator gate in both directions: who it admits, who it refuses, and with which code
(oaf-api#225).

**A gate is only measured by its admissions.** Every test here that refuses is paired with one
that gets in, because a refusal assertion passes just as well against a check that raises
unconditionally -- the placeholder this module replaced did exactly that, and a file of refusal
assertions could not have told it from a working gate. The first test below is the one that fails
the moment anything restores that behaviour.

**Two defects this file fixes rather than records**, both found by trying to write the admitting
half:

* A NULL second-factor time answered ``auth.two_factor_enrolment_required``. That code belongs to
  the first-admin gate -- a session with no enrolment at all, admitted only to enrolling -- and
  the kernel's own fake answers ``auth.step_up_required`` for NULL and stale alike. An enrolled
  operator whose access token outlived its step-up was being told to set up two-factor, which is a
  dead end in a console that already shows them as enrolled, and was told it as a **403 where the
  answer is 401** (``common.STATUS``), so the re-auth prompt a 401 drives never fired.
* The window is **inclusive**: a factor presented exactly one window ago is still recent.
  ``test_the_window_is_inclusive_at_its_own_edge`` is the only shape that can see the difference,
  and it has to be one transaction -- see its docstring.

**A third defect is named here and fixed elsewhere.** ``SessionService._INSERT_SUCCESSOR`` does not
carry ``second_factor_at`` forward, so on ``main`` every refresh rotation resets the family's second
factor to NULL -- and the access-token lifetime and the step-up window are both fifteen minutes, so
a console refreshing on schedule loses the step-up it has just completed. That column's writers are
oaf-api#228's, whose branch already makes the identical fix, so nothing here touches ``sessions.py``
and nothing here refreshes a session: every test below ages ``second_factor_at`` in place instead,
which is also the only way to tell a *stale* factor from an *absent* one.

The first two are measured against ``oaf_kernel.fakes.m01_identity``'s ``require_operator``, which
is the contract. The fake and the real module answer the same operations and the contract suite
compares codes rather than statuses, so a divergence of exactly this kind is one neither suite
would have reported.

``harness.login`` records a second factor for an enrolled user, so "an operator who is enrolled and
signed in" is admitted without further seeding, and "an operator with no factor presented" is an
operator who is **not** enrolled -- which is what A129 cannot tell apart from one who never
presented a code, and deliberately so.
"""

from datetime import timedelta
from typing import Any

import psycopg
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m01_identity import error_code

from oaf_api.m01_identity.operator import _OPERATOR, PostgresOperatorCheck
from tests.dbsupport import admin
from tests.m01.harness import RealM01Harness

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
# The installation's own window, read in the same statement that uses it: never a literal here,
# or the test would measure 15 minutes rather than the column the gate reads.
WINDOW = "(SELECT s.operator_step_up_window FROM m01_identity.installation_auth_settings s)"
LIVE_FAMILY = (
    "UPDATE m01_identity.refresh_tokens r SET second_factor_at = {at} "
    " WHERE NOT r.revoked AND r.superseded_at IS NULL "
    "   AND r.user_id = (SELECT u.id FROM m01_identity.users u "
    "                     WHERE lower(u.email) = lower(%s))"
)


async def _operator_session(harness: RealM01Harness, email: str, *, enrolled: bool = True) -> Any:
    await harness.user(email, operator=True, two_factor=enrolled)
    await harness.member(email, "A", "owner")
    return await harness.login(email)


async def test_an_operator_with_a_recent_second_factor_is_admitted(
    harness: RealM01Harness,
) -> None:
    """The admit direction, and the mutation guard for the whole gate.

    Restore the unconditional ``raise ApiError("auth.operator_required")`` the placeholder had and
    this test fails on its first assertion, naming the defect: a caller who satisfies every
    condition the gate states was refused anyway. Measured, five of the eight tests here fail on
    that mutation and three do not -- the three whose expected outcome *is* a refusal
    (``...is_refused_whatever_its_role``, ``...never_the_operator``, the inclusive edge). A file
    made only of those three would be green against a brick, which is why this one is written
    first and why nothing below asserts a refusal without an admission beside it.
    """
    session = await _operator_session(harness, "op@example.com")

    assert await error_code(harness.require_operator(session)) is None

    # And again with the identity question alone, which is the same answer by a shorter path.
    ctx = await harness.resolve(session)
    assert await error_code(harness.operator_check.require_operator(ctx)) is None
    assert (
        await error_code(harness.operator_check.require_operator(ctx, recent_second_factor=False))
        is None
    )


async def test_a_session_that_is_not_the_operator_is_refused_whatever_its_role(
    harness: RealM01Harness,
) -> None:
    """``auth.operator_required``, and not one of the second-factor codes.

    A tenant owner with a second factor of their own is the shape that would be admitted by a gate
    that checked recency and forgot the identity, so the owner here is enrolled and freshly signed
    in: the only thing missing is the ``operators`` row.
    """
    await harness.user("owner@example.com", two_factor=True)
    await harness.member("owner@example.com", "A", "owner")
    owner = await harness.login("owner@example.com")

    assert await error_code(harness.require_operator(owner)) == "auth.operator_required"
    ctx = await harness.resolve(owner)
    assert (
        await error_code(harness.operator_check.require_operator(ctx, recent_second_factor=False))
        == "auth.operator_required"
    ), "the identity question is asked before the recency question, not instead of it"


async def test_an_operator_who_presented_no_factor_is_asked_to_step_up_not_to_enrol(
    harness: RealM01Harness,
) -> None:
    """An **enrolled** operator with a NULL second-factor time is ``auth.step_up_required``, never
    ``auth.two_factor_enrolment_required``; an operator who never enrolled is the first-admin gate's
    (oaf-api#242) and is told to enrol.

    This is the defect oaf-api#260 named. A129 answers NULL for "never enrolled" and "never
    presented" alike, so deciding the enrolment code from that NULL guessed, and guessed wrong for
    the enrolled operator whose token outlived its window -- a 403 dead end where the answer is the
    401 that drives the re-auth prompt. The enrolment code is now decided from enrolment itself
    (A139's ``two_factor_enrolled``), which is what the kernel's fake does: its ``require_operator``
    refuses an un-enrolled operator's session with the enrolment code before it reads any factor.
    """
    # Both ways of arriving at NULL, because the console's case is the second one and the first is
    # the one that is easy to seed.
    never = await _operator_session(harness, "never@example.com", enrolled=False)
    assert await error_code(harness.require_operator(never)) == "auth.two_factor_enrolment_required"

    enrolled = await _operator_session(harness, "enrolled@example.com")
    harness.su.execute(
        "UPDATE m01_identity.refresh_tokens"
        " SET second_factor_at = NULL, second_factor_method = NULL"
    )
    assert _live_factor(harness, "enrolled@example.com") is None
    assert await error_code(harness.require_operator(enrolled)) == "auth.step_up_required", (
        "an enrolled operator with no presentation recorded was told to go and enrol"
    )

    # Without recency the enrolled one is the operator; the one who never enrolled is still held
    # to enrolment, because that gate is not about recency at all.
    for session, expected in (
        (never, "auth.two_factor_enrolment_required"),
        (enrolled, None),
    ):
        ctx = await harness.resolve(session)
        assert (
            await error_code(
                harness.operator_check.require_operator(ctx, recent_second_factor=False)
            )
            == expected
        )


def _live_factor(harness: RealM01Harness, email: str) -> Any:
    """The ``second_factor_at`` A129 would read: the live row of the user's refresh family."""
    row = harness.su.execute(
        "SELECT r.second_factor_at FROM m01_identity.refresh_tokens r "
        " WHERE NOT r.revoked AND r.superseded_at IS NULL "
        "   AND r.user_id = (SELECT u.id FROM m01_identity.users u "
        "                     WHERE lower(u.email) = lower(%s))",
        (email,),
    ).fetchone()
    assert row is not None, "no live refresh row: the test is measuring nothing"
    return row[0]


async def test_a_stale_second_factor_is_refused_and_presenting_one_again_admits(
    harness: RealM01Harness,
) -> None:
    """Both directions over one session: in, out, then in again.

    **Aged on its own, not by ``advance`` and not by a refresh.** Moving every deadline at once
    expires the access token too, and then the refusal could just as well be an unauthenticated
    credential. Refreshing to get a live token is worse: on ``main`` a rotation drops the factor
    (module docstring), so the test would be measuring the NULL branch while claiming to measure
    the stale one. So only ``second_factor_at`` moves here, and the assertion below checks it is
    still **not NULL** -- a stale factor and an absent one answer the same code, so without that
    check this test would pass unchanged against a gate that only ever saw NULL.
    """
    session = await _operator_session(harness, "op@example.com")
    assert await error_code(harness.require_operator(session)) is None

    harness.su.execute(
        "UPDATE m01_identity.refresh_tokens "
        "   SET second_factor_at = second_factor_at - interval '16 minutes' "
        " WHERE second_factor_at IS NOT NULL"
    )
    assert _live_factor(harness, "op@example.com") is not None, "aged to NULL: wrong branch"
    assert await error_code(harness.require_operator(session)) == "auth.step_up_required"

    # What ``stepUp`` and enrolment confirmation write (oaf-api#228), seeded here.
    harness.record_second_factor("op@example.com")
    assert await error_code(harness.require_operator(session)) is None, (
        "presenting the factor again did not re-open the window"
    )


async def test_the_window_is_read_from_the_installation_and_not_hard_coded(
    harness: RealM01Harness,
) -> None:
    """Narrowing ``operator_step_up_window`` refuses a factor the default window admits, and
    restoring it admits it again. Both windows stay inside M01's 1-to-15-minute range.

    The ruling that ``/v1/operator/auth-settings`` is gated by a fixed fifteen minutes is about
    that one endpoint; the gate itself reads the column. A literal in the SQL would pass every
    other test in this file.
    """
    session = await _operator_session(harness, "op@example.com")
    harness.su.execute(
        "UPDATE m01_identity.refresh_tokens "
        "   SET second_factor_at = second_factor_at - interval '10 minutes' "
        " WHERE second_factor_at IS NOT NULL"
    )
    assert await error_code(harness.require_operator(session)) is None  # inside the default 15

    harness.su.execute(
        "UPDATE m01_identity.installation_auth_settings SET operator_step_up_window = %s",
        (timedelta(minutes=5),),
    )
    assert await error_code(harness.require_operator(session)) == "auth.step_up_required"

    harness.su.execute(
        "UPDATE m01_identity.installation_auth_settings SET operator_step_up_window = %s",
        (timedelta(minutes=15),),
    )
    assert await error_code(harness.require_operator(session)) is None


async def test_an_api_key_is_never_the_operator(harness: RealM01Harness) -> None:
    """A46 answers false for anything that is not a live ``session``, so a key reaching this gate
    gets ``auth.operator_required``.

    **Not** ``auth.credential_kind_not_accepted``: that is what the *routes* answer from their own
    ``admit_operator``, and moving the kind check into the gate would change what
    ``getVaultStatus`` -- which has no kind check of its own -- tells an API key. The isolation
    suite caught that once; ``operator.py`` records why the placement is the route's.

    The user behind the key is planted as an operator on purpose, so the refusal cannot be coming
    from a missing ``operators`` row: ``oaf.mint_api_key`` copies the minting session's
    ``subject_id``, so this key's subject **is** the operator and only ``kind`` differs."""
    await harness.member("owner@example.com", "A", "owner")
    owner = await harness.member_context("owner@example.com", "A")
    harness.su.execute(
        "INSERT INTO m01_identity.operators (user_id) "
        "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)",
        ("owner@example.com",),
    )
    _, value = await harness.create_api_key(owner, "admin", harness.now() + timedelta(days=1))
    key = await harness.resolve_bearer(value)

    assert (
        await error_code(harness.operator_check.require_operator(key)) == "auth.operator_required"
    ), "an API key reached the operator gate as the operator"


async def test_a_process_with_no_engine_refuses_rather_than_passing(
    harness: RealM01Harness,
) -> None:
    """ "I could not establish that you are the operator" is a refusal.

    A process built over fakes has no engine to ask. Asserted here rather than left to the
    constructor's docstring, because the failure mode of getting it wrong is an open door.
    """
    session = await _operator_session(harness, "op@example.com")
    ctx = await harness.resolve(session)
    assert await error_code(harness.require_operator(session)) is None  # the same caller gets in

    engineless = PostgresOperatorCheck(None)
    assert await error_code(engineless.require_operator(ctx)) == "auth.operator_required"


def _edge(conn: psycopg.Connection, email: str, offset: str) -> bool:
    """Age the factor by ``offset`` and evaluate the production statement, in ONE transaction.

    Columns are read **by name**: the statement's shape is not this test's to depend on, and the
    first draft of this read ``row[1]`` positionally, which silently measured a different column
    when that shape changed.
    """
    conn.execute(LIVE_FAMILY.format(at=f"now() - ({offset})"), (email,))
    cur = conn.execute(_OPERATOR.text)
    row = cur.fetchone()
    assert row is not None and cur.description is not None
    answer = dict(zip([c.name for c in cur.description], row, strict=True))
    assert answer.keys() == {"is_operator", "enrolled", "recent"}, answer.keys()
    assert answer["is_operator"], "the planted caller is not the operator: measuring nothing"
    return bool(answer["recent"])


async def test_the_window_is_inclusive_at_its_own_edge(harness: RealM01Harness) -> None:
    """``now() - second_factor_at <= window``: exactly one window old is still recent.

    **This has to be one transaction, and that is the whole shape of the test.** ``now()`` is the
    transaction timestamp, so a test that plants a timestamp in one transaction and lets the gate
    read it in another can never produce *exactly* the window: time has moved on, ``now() - at`` is
    strictly greater, and an inclusive ``<=`` correctly refuses. Written that way the test fails
    against correct code, the obvious repair is to add a margin, and a margin makes it no longer a
    boundary test -- ``<=`` changed back to ``<`` passes it. So the write and the comparison happen
    in one transaction of the cluster administrator's, whose role changes no arithmetic; every
    behavioural assertion in this file runs under the module's own login.

    The production statement is **imported**, not retyped: a retyped predicate measures the copy.
    One tick either side brackets the edge, so a reader can see the direction as well as the edge.
    """
    session = await _operator_session(harness, "op@example.com")
    ctx = await harness.resolve(session)
    conn = admin(harness.database)
    conn.autocommit = False  # the whole trick: one transaction, one now()
    try:
        tenant = str(to_uuid(ctx.tenant_id, "ten"))
        for label, offset, expected in (
            ("a tick inside the window", f"{WINDOW} - interval '1 second'", True),
            ("exactly one window ago", WINDOW, True),
            ("a tick outside the window", f"{WINDOW} + interval '1 second'", False),
        ):
            conn.execute(SCOPE, (ctx.credential_hash.get_secret_value(), tenant))
            assert _edge(conn, "op@example.com", offset) is expected, label
            conn.rollback()
    finally:
        conn.close()


def test_no_call_site_passes_recent_second_factor_false() -> None:
    """M01 *Operator two-factor*: every operator route calls ``require_operator`` with
    ``recent_second_factor=True``, and oaf-api carries a test that no call site passes ``False``."""
    import re
    from pathlib import Path

    src = Path(__file__).resolve().parents[2] / "src"
    hits = [
        f"{path.relative_to(src)}:{n}"
        for path in src.rglob("*.py")
        for n, line in enumerate(path.read_text().splitlines(), 1)
        if re.search(r"recent_second_factor\s*=\s*False", line)
    ]
    assert not hits, hits
    assert any(src.rglob("operator.py")), "the scan read nothing"
