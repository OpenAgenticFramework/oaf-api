# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-api#15 Review Focus 1, as Task 20's sub-issue oaf-api#128 builds it.

**An email typed with capitals or surrounding spaces** at sign-up, login and reset is one account,
matched however it is typed: trimmed, compared as ``lower()`` for uniqueness and lookup, and kept as
entered (trimmed) for display (ruling 7). There is no ``email_normalised`` column: ``lower(email)``
is compared on both sides in SQL, after ``strip()`` (ruled on oaf-api#128).

Two departures from the test as oaf-api#15 wrote it, each forced by a later ruling and said here:

* the second sign-up no longer answers ``auth.email_taken``. ``signUp`` answers 202 always, so the
  assertion is that it created no second account and sent nothing (run-ahead, review round 1);
* ``me().email`` is ``getCurrentUser``, which is oaf-api#131's. The displayed address is asserted on
  the user row the session resolves to, which is what ``getCurrentUser`` reads through A139.
"""

from oaf_kernel.ids import to_uuid
from pydantic import SecretStr

from tests.m01.harness import RealM01Harness

TYPED = " Ana@Example.com "
PASSWORD = "a-long-password-1"


async def test_email_trimmed_and_case_folded_everywhere(harness: RealM01Harness) -> None:
    await harness.set_sign_up_policy("open")
    await harness.set_email_configured(True)
    await harness.accounts.sign_up(TYPED, SecretStr(PASSWORD), "Ana", "en")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None  # login needs a verified email
    await harness.confirm_email(token)

    sent = len(harness.observability.outbox)
    again = await harness.accounts.sign_up("ana@example.com", SecretStr("x" * 16), "Mal", "en")
    assert again == "sent"
    rows = harness.su.execute(
        "SELECT email FROM m01_identity.users WHERE lower(email) = 'ana@example.com'"
    ).fetchall()
    assert rows == [("Ana@Example.com",)]  # one account, shown as entered, trimmed
    assert len(harness.observability.outbox) == sent

    outcome = await harness.login_with_password("ANA@example.COM", PASSWORD)
    assert outcome.session is not None
    ctx = await harness.resolve(outcome.session)
    shown = harness.su.execute(
        "SELECT email FROM m01_identity.users WHERE id = %s", (to_uuid(ctx.actor.id, "usr"),)
    ).fetchone()
    assert shown == ("Ana@Example.com",)

    await harness.request_password_reset("  aNa@EXAMPLE.com")
    resets = [m for m in harness.observability.outbox if m.template == "password_reset"]
    assert [m.to for m in resets] == ["Ana@Example.com"]  # mailed to the address as entered
