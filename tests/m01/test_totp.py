# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m01_identity.totp``: the RFC 6238 arithmetic, the ±1 window, the replay guard and the seal.

The arithmetic is checked against **RFC 6238 Appendix B's own vectors**, not against a second
implementation written from the same reading of the RFC. A test built from the assumption under
test cannot disprove it, and "both of my versions agree" is the most convincing way to be wrong
about dynamic truncation.

The routes are not here. ``startTwoFactorEnrollment``, ``confirmTwoFactorEnrollment``,
``removeTwoFactor``, ``completeSecondFactor`` and ``stepUp`` arrived with oaf-api#228, which runs
the contract suite's ``test_totp_code_for_used_step_refused`` and
``test_totp_seed_sealed_and_bound_to_its_user`` through the harness, and
``test_totp_accepts_previous_step_once_and_refuses_two_steps_back`` in ``test_two_factor.py``.
These tests cover the same properties at the verifier, and do not borrow those names.
"""

import uuid
from datetime import UTC, datetime
from typing import Literal

import pytest
from oaf_kernel.errors import ApiError
from pydantic import SecretBytes

from oaf_api.m01_identity import totp

# RFC 6238 Appendix B, every SHA1 row, with the seed that table uses ("12345678901234567890").
# The published codes are 8 digits; a 6-digit code is the low 6, because both truncate the same
# dynamically-selected 31-bit integer and differ only in the modulus.
RFC_SEED = SecretBytes(b"12345678901234567890")
RFC_VECTORS = (
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
)

# A seed whose code for one step is also its code for the next, found by search and pinned here so
# the case is deterministic rather than a 1-in-10^6 hope. Steps 58000000 and 58000001 both read
# 634468; 58000002 reads 157264, which is the control that the collision is a pair and not a seed
# that answers one code for everything.
COLLIDING_SEED = SecretBytes(bytes.fromhex("1aadc0ad27fd5b1088b643694bc24a40958ae6a7"))
COLLIDING_STEP = 58000000
COLLIDING_CODE = "634468"

# A second pinned seed, for the collision that spans the **whole** window rather than two adjacent
# steps: its code for 58000001 is also its code for 58000003, and the step between them differs.
# At ``now_step`` 58000002 those two are the oldest and newest candidates. It is one of the shapes
# that still need the spent-step refusal once the latest match is what gets spent; an adjacent
# collision first admitted at the window's leading edge is another, covered in the test above.
SPANNING_SEED = SecretBytes(bytes.fromhex("8266abaffa073b10bb16cd4126f3c4ce6ce4a674"))
SPANNING_LOW = 58000001
SPANNING_CODE = "925786"


class FakeVault:
    """M3's two sealing operations, with the binding they promise and nothing else.

    It is not a cipher. It keys a blob by ``(purpose, context)`` and refuses any other pair, which
    is exactly the property ``SeedStore`` is responsible for getting right: a real vault's AEAD
    authenticates the same two values, so a ``SeedStore`` that passed the wrong context would open
    nothing against either.
    """

    def __init__(self) -> None:
        self.sealed: dict[bytes, tuple[str, str, bytes]] = {}
        self.purposes: list[str] = []
        self.contexts: list[str] = []

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        self.purposes.append(purpose)
        self.contexts.append(context)
        blob = f"blob-{len(self.sealed)}".encode()
        self.sealed[blob] = (purpose, context, value.get_secret_value())
        return blob

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        self.purposes.append(purpose)
        self.contexts.append(context)
        held = self.sealed.get(sealed)
        if held is None or held[0] != purpose or held[1] != context:
            raise ApiError("vault.sealed_value_invalid", status=400)
        return SecretBytes(held[2])


def test_code_for_step_matches_rfc_6238_appendix_b() -> None:
    for unix_time, published in RFC_VECTORS:
        step = totp.step_at(datetime.fromtimestamp(unix_time, UTC))
        assert totp.code_for_step(RFC_SEED, step) == published[-6:], unix_time


def test_step_at_counts_whole_thirty_second_steps_and_refuses_a_naive_datetime() -> None:
    assert totp.step_at(datetime.fromtimestamp(0, UTC)) == 0
    assert totp.step_at(datetime.fromtimestamp(29, UTC)) == 0
    assert totp.step_at(datetime.fromtimestamp(30, UTC)) == 1
    assert totp.step_at(datetime.fromtimestamp(59, UTC)) == 1
    # A naive datetime would be read in whatever the process's zone is, so two machines of one
    # installation would disagree about the step. Refused rather than guessed.
    with pytest.raises(ValueError):
        totp.step_at(datetime(2026, 11, 4, 12, 0, 0))


def test_code_is_six_digits_zero_padded() -> None:
    # Over a long run of steps every code is six characters and all digits: the zero padding is
    # not decoration, because a code shown as "42" never equals the app's "000042".
    codes = {totp.code_for_step(RFC_SEED, step) for step in range(5000)}
    assert all(len(code) == totp.DIGITS and code.isdigit() for code in codes)
    assert any(code.startswith("0") for code in codes)


def test_verify_accepts_previous_step_once_and_refuses_two_steps_back() -> None:
    """Review Focus 2 and ruling 7, at the verifier: a phone a few seconds slow is admitted once.

    This is the property oaf-api#15 writes as
    ``test_totp_accepts_previous_step_once_and_refuses_two_steps_back`` against ``second_factor``;
    that form runs in ``test_two_factor.py`` (oaf-api#228). The window and the guard are decided
    here, so they are tested here too.
    """
    now = 1_000_000
    previous = totp.code_for_step(RFC_SEED, now - 1)

    admitted = totp.verify(RFC_SEED, previous, now_step=now, last_used_step=None)
    assert admitted == now - 1

    # Presented again, with the guard the first presentation wrote.
    assert totp.verify(RFC_SEED, previous, now_step=now, last_used_step=admitted) is None

    two_back = totp.code_for_step(RFC_SEED, now - 2)
    assert totp.verify(RFC_SEED, two_back, now_step=now, last_used_step=None) is None


def test_verify_accepts_the_next_step_too_so_the_window_is_symmetric() -> None:
    now = 1_000_000
    assert (
        totp.verify(RFC_SEED, totp.code_for_step(RFC_SEED, now), now_step=now, last_used_step=None)
        == now
    )
    assert (
        totp.verify(
            RFC_SEED, totp.code_for_step(RFC_SEED, now + 1), now_step=now, last_used_step=None
        )
        == now + 1
    )
    assert (
        totp.verify(
            RFC_SEED, totp.code_for_step(RFC_SEED, now + 2), now_step=now, last_used_step=None
        )
        is None
    )


def test_verify_spends_every_step_a_colliding_code_matches() -> None:
    """The collision case, and the delayed replay it opens if the guard is written carelessly.

    ``COLLIDING_CODE`` is the code for both ``COLLIDING_STEP`` (``s``) and ``s + 1``. Two separate
    rules in ``verify`` are needed, and each closes its own replay:

    * **Refuse the whole presentation when any matched step is spent.** Otherwise a replay at the
      same moment is admitted under the step it collides with. Mutation: drop the ``any(...)``
      clause.
    * **Return the latest match, not the earliest.** Otherwise admitting at ``s + 1`` writes a
      guard of ``s``, and one step later ``s`` has left the window while ``s + 1`` has not, so the
      identical code is admitted 30 seconds late. Mutation: ``matched[-1]`` to ``matched[0]``.

    Both mutations fail here and nowhere else in this file.
    """
    assert totp.code_for_step(COLLIDING_SEED, COLLIDING_STEP) == COLLIDING_CODE
    assert totp.code_for_step(COLLIDING_SEED, COLLIDING_STEP + 1) == COLLIDING_CODE
    # The control: the collision is a pair, not a seed that answers one code at every step.
    assert totp.code_for_step(COLLIDING_SEED, COLLIDING_STEP + 2) != COLLIDING_CODE

    # Fresh at s + 1, it is admitted, and the step it spends is the later of the two.
    spent = totp.verify(
        COLLIDING_SEED, COLLIDING_CODE, now_step=COLLIDING_STEP + 1, last_used_step=None
    )
    assert spent == COLLIDING_STEP + 1

    # Replayed at the same moment: refused.
    assert (
        totp.verify(
            COLLIDING_SEED, COLLIDING_CODE, now_step=COLLIDING_STEP + 1, last_used_step=spent
        )
        is None
    )
    # Replayed one step later, where the earlier of the two steps has fallen out of the window
    # altogether. This is the presentation an earliest-match guard would admit.
    assert (
        totp.verify(
            COLLIDING_SEED, COLLIDING_CODE, now_step=COLLIDING_STEP + 2, last_used_step=spent
        )
        is None
    )
    # The control for that one: with a guard of only the earlier step, which is what an
    # earliest-match implementation would have written, the same presentation IS admitted. So the
    # assertion above closes a reachable hole rather than restating something impossible.
    assert (
        totp.verify(
            COLLIDING_SEED,
            COLLIDING_CODE,
            now_step=COLLIDING_STEP + 2,
            last_used_step=COLLIDING_STEP,
        )
        == COLLIDING_STEP + 1
    )

    # The same pair at the window's **leading** edge, which needs the spent-step refusal rather
    # than the latest-match rule. Admitted at s - 1, only s is in the window, so s is what gets
    # spent — the latest match and the only one. One step later both collide inside the window and
    # the spent one is the lower, so a skip-filter would admit the replay as s + 1.
    edge = totp.verify(
        COLLIDING_SEED, COLLIDING_CODE, now_step=COLLIDING_STEP - 1, last_used_step=None
    )
    assert edge == COLLIDING_STEP
    assert (
        totp.verify(COLLIDING_SEED, COLLIDING_CODE, now_step=COLLIDING_STEP, last_used_step=edge)
        is None
    )


def test_verify_refuses_a_spent_code_colliding_across_the_whole_window() -> None:
    """A second shape the latest-match rule misses, so the spent-step refusal still must catch it.

    ``SPANNING_CODE`` is the code for ``SPANNING_LOW`` and for ``SPANNING_LOW + 2``, and not for
    the step between them. Present it at ``SPANNING_LOW + 1`` and both are in the window: the lower
    is spent and the upper is not. The latest-match rule alone would hand back the upper one and
    admit the replay, because the guard it compares against is below it. Only refusing a
    presentation in which **any** matched step is spent closes this.

    It is not the *only* such shape — the adjacent collision reaches the same state when it is
    first admitted at the window's leading edge, which the test above now covers. Both are here
    because a reader who saw one could reasonably conclude the other was impossible.

    Mutation: replace the ``any(...)`` clause in ``verify`` with a filter that merely drops spent
    steps, and this test fails while every other test in this file still passes.
    """
    assert totp.code_for_step(SPANNING_SEED, SPANNING_LOW) == SPANNING_CODE
    assert totp.code_for_step(SPANNING_SEED, SPANNING_LOW + 2) == SPANNING_CODE
    # The control: the two colliding steps are not adjacent, so this is a different shape from
    # ``COLLIDING_SEED``'s and the step between them really does differ.
    assert totp.code_for_step(SPANNING_SEED, SPANNING_LOW + 1) != SPANNING_CODE

    assert (
        totp.verify(
            SPANNING_SEED,
            SPANNING_CODE,
            now_step=SPANNING_LOW + 1,
            last_used_step=SPANNING_LOW,
        )
        is None
    )
    # The control: with nothing spent, the same presentation is admitted, and under the later of
    # the two colliding steps. So the refusal above is the guard and not an unmatchable code.
    assert (
        totp.verify(SPANNING_SEED, SPANNING_CODE, now_step=SPANNING_LOW + 1, last_used_step=None)
        == SPANNING_LOW + 2
    )


def test_verify_refuses_a_malformed_code_without_a_false_negative_on_a_good_one() -> None:
    now = 1_000_000
    good = totp.code_for_step(RFC_SEED, now)
    for bad in ("", "12345", "1234567", "12345a", "abcdef", " 12345", "12345 ", "１２３４５６"):
        assert totp.verify(RFC_SEED, bad, now_step=now, last_used_step=None) is None, bad
    # The control: the same call with the right code does admit, so the loop above is refusing the
    # shapes rather than refusing everything.
    assert totp.verify(RFC_SEED, good, now_step=now, last_used_step=None) == now


def test_verify_at_step_zero_does_not_reach_a_negative_step() -> None:
    # The window reaches below zero only in the first 30 seconds of 1970, and a negative counter
    # is not a thing ``code_for_step`` will pack. It must not raise on the way past.
    assert (
        totp.verify(RFC_SEED, totp.code_for_step(RFC_SEED, 0), now_step=0, last_used_step=None) == 0
    )
    with pytest.raises(ValueError):
        totp.code_for_step(RFC_SEED, -1)


def test_new_seed_is_one_hundred_and_sixty_bits_and_not_reused() -> None:
    seeds = {totp.new_seed().get_secret_value() for _ in range(64)}
    assert len(seeds) == 64
    assert all(len(seed) == totp.SEED_BYTES == 20 for seed in seeds)


def test_enrolment_uri_carries_the_fixed_parameters_and_an_unpadded_secret() -> None:
    uri = totp.enrolment_uri(RFC_SEED, issuer="OAF Test", account="ana@example.com")
    assert uri.startswith("otpauth://totp/OAF%20Test:ana%40example.com?")
    assert "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" in uri
    assert "=" not in uri.partition("secret=")[2].partition("&")[0]
    assert "algorithm=SHA1" in uri and "digits=6" in uri and "period=30" in uri
    assert "issuer=OAF%20Test" in uri
    # A colon makes the label ambiguous for a reader that splits on it, and the key-uri format
    # prohibits one in either part, so both are refused.
    with pytest.raises(ValueError):
        totp.enrolment_uri(RFC_SEED, issuer="OAF:Test", account="ana@example.com")
    with pytest.raises(ValueError):
        totp.enrolment_uri(RFC_SEED, issuer="OAF", account="ana:other@example.com")
    for issuer, account in (("", "ana@example.com"), ("OAF", "")):
        with pytest.raises(ValueError):
            totp.enrolment_uri(RFC_SEED, issuer=issuer, account=account)


async def test_seed_store_seals_under_the_totp_purpose_and_the_users_own_id() -> None:
    vault = FakeVault()
    store = totp.SeedStore(vault)
    ana = uuid.uuid4()
    seed = totp.new_seed()

    sealed = await store.seal(ana, seed)
    assert vault.purposes == ["totp_seed"]
    assert vault.contexts == [totp.seed_context(ana)]
    assert totp.seed_context(ana).startswith("usr_")
    # The blob is not the seed: what lands in ``two_factor.sealed_seed`` is ciphertext.
    assert seed.get_secret_value() not in sealed

    opened = await store.open(ana, sealed)
    assert opened.get_secret_value() == seed.get_secret_value()


async def test_a_seed_moved_to_another_users_row_does_not_open() -> None:
    """M01 section 1: the sealing context is the user id, so a copied row is a refusal.

    Without this the ``two_factor`` table would be a working second factor for whoever's row the
    blob was pasted into.
    """
    vault = FakeVault()
    store = totp.SeedStore(vault)
    ana, bo = uuid.uuid4(), uuid.uuid4()
    sealed = await store.seal(ana, totp.new_seed())

    with pytest.raises(ApiError) as refused:
        await store.open(bo, sealed)
    assert refused.value.code == "vault.sealed_value_invalid"
    # The control: the same blob still opens for the user it was sealed for, so the refusal is the
    # binding and not a store that has lost the row.
    assert await store.open(ana, sealed)
