# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The sealing dependency this process does not hold yet, and the state it must not become.

The internal listener must mount **every** declared operation or it does not start, and two of
M13's email operations seal their link through M3 — which `create_internal_app` cannot build,
because ``Settings`` carries no key-volume path (oaf-api#118). So it mounts them with
``UnwiredSealing``, which refuses with 503 ``platform.unavailable``, the shape ``SmtpMailbox``
already uses for the sender phase 1 does not wire.

**The two states this file keeps apart are the point of it.** ``not_configured`` means *the operator
has not set email up* — an ordinary state they are expected to see and act on, and the answer that
lets a caller show a copyable link instead. 503 means *the platform cannot seal a link*, which is a
defect in the deployment. Collapse them and a broken installation looks merely unconfigured, and
nobody is ever told. One assertion each, in one file, so neither can quietly become the other.
"""

import pytest
from oaf_kernel.db import bind_credential, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection

from oaf_api.m13_observability.email import QueuedEmail, UnwiredSealing
from tests.m13.harness import CollectingMailbox, RealObservabilityHarness

_LINK = {"link": "https://oaf.example.test/r#tok-PLANT"}


def _unsealable(harness: RealObservabilityHarness) -> QueuedEmail:
    """The module as the internal listener holds it: real engine, real audit, no sealing."""
    return QueuedEmail(harness.engine, UnwiredSealing(), harness.audit, CollectingMailbox())


async def test_a_link_carrying_send_is_unavailable_rather_than_queued(
    harness: RealObservabilityHarness,
) -> None:
    """503, and nothing queued: a message whose link cannot be sealed is not reported as accepted.

    The link is sealed **before** the row is written, so a refusal has nothing to take back — which
    is what the row count after it asserts, on both senders.
    """
    await harness.configure_email(True)
    email = _unsealable(harness)
    ctx = await harness.context("a", "session", "admin")

    with pytest.raises(ApiError) as refused:
        await email.send_untenanted_email("verify_email", "ana@example.test", "en", dict(_LINK))
    assert refused.value.code == "platform.unavailable"
    assert refused.value.status == 503

    with pytest.raises(ApiError) as refused_tenanted:
        await email.send_email(ctx, "invitation", "bea@example.test", "en", dict(_LINK))
    assert refused_tenanted.value.code == "platform.unavailable"

    assert await harness.queued_email_rows() == []


async def test_a_send_that_needs_no_seal_still_queues(
    harness: RealObservabilityHarness,
) -> None:
    """The reason the refusal is at the send and not at construction.

    A message with no link needs no seal, so it must go out: refusing when the module is built
    would fail every template to cover the ones that carry a link.
    """
    await harness.configure_email(True)
    email = _unsealable(harness)

    result = await email.send_untenanted_email("verify_email", "cris@example.test", "en", {})

    assert result.status == "queued"
    [row] = await harness.queued_email_rows()
    assert row["sealed_link"] is None and row["to_address"] == "cris@example.test"


async def test_an_unconfigured_installation_still_answers_not_configured(
    harness: RealObservabilityHarness,
) -> None:
    """The negative control, and the one that catches the collapse.

    With delivery unset, a link-carrying send must answer ``not_configured`` — the ordinary state —
    and **not** 503, even though the sealing behind it is unwired. The configuration is read before
    the template is rendered and before anything is sealed, which is what makes that order
    load-bearing rather than incidental.
    """
    await harness.configure_email(False)
    email = _unsealable(harness)
    ctx = await harness.context("a", "session", "admin")

    untenanted = await email.send_untenanted_email(
        "verify_email", "dani@example.test", "en", dict(_LINK)
    )
    tenanted = await email.send_email(ctx, "invitation", "eva@example.test", "en", dict(_LINK))

    assert (untenanted.status, tenanted.status) == ("not_configured", "not_configured")
    assert await harness.queued_email_rows() == []


async def test_the_configured_question_is_untouched_by_the_unwired_sealing(
    harness: RealObservabilityHarness,
) -> None:
    """``email_delivery_configured`` answers about the operator's settings, so it must not learn
    about this at all: a caller asking whether mail can be sent is asking a different question."""
    email = _unsealable(harness)

    await harness.configure_email(True)
    assert await email.email_delivery_configured() is True

    await harness.configure_email(False)
    assert await email.email_delivery_configured() is False


async def test_a_sealing_refusal_leaves_no_row_on_a_transaction_the_caller_commits(
    harness: RealObservabilityHarness,
) -> None:
    """The refusal used to leave the queued row behind whenever the caller owned the transaction.

    The insert came first and the seal after it, because the blob is bound to the message's own id.
    So on a joined connection the exception travelled up through a transaction that belonged to
    somebody else, who could catch the 503 and commit anyway, leaving a queued message with no
    sealed link behind a call that had answered "unavailable".

    The fix chooses the id here instead and seals before inserting, so there is no row to leave:
    one statement, and no savepoint, which this repository's data-access lint refuses outside the
    kernel anyway. What this asserts is the outcome rather than the shape — the caller's transaction
    commits and carries nothing.
    """
    await harness.configure_email(True)
    email = _unsealable(harness)
    ctx = await harness.context("a", "session", "admin")

    async with scoped_transaction(harness.engine, ctx) as conn:
        with bind_credential(ctx):
            token = current_connection.set(conn)
            try:
                with pytest.raises(ApiError) as refused:
                    await email.send_email(ctx, "invitation", "ivo@example.test", "en", dict(_LINK))
            finally:
                current_connection.reset(token)
        assert refused.value.code == "platform.unavailable"
        # Committed by leaving the block, carrying whatever the refused send left behind.

    assert await harness.queued_email_rows() == []
