# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``authorize`` step 1 for a bound ``job`` when the credential dies between its two reads
(oaf-api#27, review round 1).

``_decide`` reads the credential's kind first (``credential_facts``) and its binding second
(``current_job_binding``), two statements in one READ COMMITTED transaction. A revocation that
commits between them is invisible to the first and visible to the second. Before the fix the
second read filtered dead rows, so a bound job revoked in that window came back with "no binding"
and was decided as a plain job: every ``job_ok`` action, on any target. The revocation is planted
here exactly in that window, by wrapping ``credential_facts``.
"""

from collections.abc import Callable
from typing import Any

import pytest
from oaf_kernel.contracts.m01_identity import ActionSpec, Target, TargetRef
from oaf_kernel.testing.m01_identity import ACTIONS, JOB_ACTIONS

from oaf_api.m01_identity import authorize
from tests.m01.harness import RealM01Harness

CLIENT = TargetRef(kind="secret", id=f"sec_{1:032x}")
CONNECTION = TargetRef(kind="secret", id=f"sec_{2:032x}")
ELSEWHERE = TargetRef(kind="secret", id=f"sec_{3:032x}")
SCOPE = {"client_secret_id": CLIENT.id, "connection_secret_id": CONNECTION.id}
SECRET_USE = next(s for s in ACTIONS if s.name == "secret.use")


def _revoke_after_first_read(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch, credential_hash: str
) -> None:
    """``credential_facts`` as written, then the credential revoked and committed on another
    connection before ``authorize`` reads the binding."""
    real: Callable[..., Any] = authorize.credential_facts

    async def facts_then_revoke(conn: Any) -> Any:
        facts = await real(conn)
        harness.su.execute(
            "UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (credential_hash,)
        )
        return facts

    monkeypatch.setattr(authorize, "credential_facts", facts_then_revoke)


@pytest.mark.parametrize("target", [ELSEWHERE, CLIENT], ids=["outside-binding", "inside-binding"])
async def test_bound_job_revoked_between_the_reads_is_refused(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch, target: TargetRef
) -> None:
    await harness.declare_actions(ACTIONS + JOB_ACTIONS)
    assert SECRET_USE.job_ok  # a plain job would be admitted to it on any secret
    oauth = await harness.bound_job("A", "oauth_flow", SCOPE)
    assert await harness.can(oauth, "secret.use", Target(ref=CLIENT))  # control: live, in scope
    _revoke_after_first_read(harness, monkeypatch, oauth.credential_hash.get_secret_value())
    assert not await harness.can(oauth, "secret.use", Target(ref=target))


async def test_plain_job_revoked_between_the_reads_is_refused(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same window for an unbound job: dead is refused, whatever the kind would allow."""
    await harness.declare_actions(ACTIONS + JOB_ACTIONS)
    job = await harness.context("A", "job")
    assert await harness.can(job, "secret.use", Target(ref=ELSEWHERE))  # control
    _revoke_after_first_read(harness, monkeypatch, job.credential_hash.get_secret_value())
    assert not await harness.can(job, "secret.use", Target(ref=ELSEWHERE))


def test_secret_use_is_a_job_action() -> None:
    """What makes the planted window dangerous: the action is open to a plain job."""
    assert isinstance(SECRET_USE, ActionSpec) and SECRET_USE.job_ok
