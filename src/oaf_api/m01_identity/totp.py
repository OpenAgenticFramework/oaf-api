# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""TOTP for M1's second factor: RFC 6238 with a 30-second step and 6 digits (M01 section 3, *The
signed-in user*; section 2 *Operator two-factor*; ruling 7, Review Focus 2).

Two halves, and they are separated because only one of them can be tested without a database.

**The arithmetic** is pure: :func:`step_at`, :func:`code_for_step` and :func:`verify`. RFC 6238's
defaults, HMAC-SHA1 over the step counter, no stored state of its own. ``verify`` takes the replay
guard as an argument and returns the step it matched, so the caller writes
``m01_identity.two_factor.last_used_step`` in the same transaction that admits the code.

**The seed** is held by :class:`SeedStore`, which never sees plaintext at rest: a seed is sealed
under the installation key through M3 with purpose ``totp_seed`` and the **user's own id** as the
sealing context, so a sealed blob copied into another user's row does not open (M01 section 1,
``two_factor``; M03 ``seal_installation_value``). The context is built here, in one function, by
both the seal and the open: a seal and an open that disagree about the context would fail every
code with ``vault.sealed_value_invalid``, which reads like a wrong seed rather than like a bug.

**Ruling 7 is ±1 step, and that is a window, not a licence to replay.** A phone a few seconds slow
presents the previous step's code and is admitted once; the same code presented again is refused,
because the guard is the step and not the code. The subtle case is in :func:`verify`.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import uuid
from datetime import datetime
from typing import Literal, Protocol
from urllib.parse import quote

from pydantic import SecretBytes

from oaf_api.m01_identity.common import user_id

# RFC 6238 defaults. The contract fixes all three, so they are constants and not settings: a code
# an authenticator app generates has to be the code this module expects, and the app is told the
# parameters once, in the enrolment URI.
STEP_SECONDS = 30
DIGITS = 6
SKEW_STEPS = 1

# RFC 4226 section 4 R6: a shared secret of at least 128 bits, 160 recommended. 160 it is, which is
# also one full HMAC-SHA1 block's worth of key and encodes to 32 base32 characters with no padding.
SEED_BYTES = 20

# The sealing purpose M3 answers for a TOTP seed; ``oaf-auth`` may use this one only (ruling R23).
SEAL_PURPOSE: Literal["totp_seed"] = "totp_seed"

_MODULUS = 10**DIGITS


def new_seed() -> SecretBytes:
    """A fresh 160-bit seed, for one user's enrolment."""
    return SecretBytes(secrets.token_bytes(SEED_BYTES))


def step_at(moment: datetime) -> int:
    """The RFC 6238 step counter at ``moment``: whole 30-second steps since the Unix epoch.

    ``moment`` must be timezone-aware, and in practice comes from the database clock rather than
    this process's: a code is a comparison against the user's phone, and two processes of the same
    installation disagreeing about the time would admit or refuse by which one answered.
    """
    if moment.tzinfo is None:
        raise ValueError("a TOTP step needs an aware datetime; the database clock supplies one")
    return int(moment.timestamp()) // STEP_SECONDS


def code_for_step(seed: SecretBytes, step: int) -> str:
    """The 6-digit code for ``step``: HMAC-SHA1 of the counter, RFC 4226's dynamic truncation.

    Returned zero-padded, so ``000042`` is six characters and compares equal to what an app shows.
    """
    if step < 0:
        raise ValueError("a TOTP step counter is not negative")
    digest = hmac.new(seed.get_secret_value(), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % _MODULUS).zfill(DIGITS)


def verify(
    seed: SecretBytes, code: str, *, now_step: int, last_used_step: int | None
) -> int | None:
    """The step ``code`` is good for, or ``None`` when it is not a code this seed admits now.

    The window is ``now_step`` ± :data:`SKEW_STEPS` (ruling 7). The replay guard is
    ``last_used_step``: a code for a step **at or before** it is refused (M01 section 1,
    ``two_factor``). A caller that is given a step writes it to ``last_used_step``.

    One six-digit code can match two steps of the same seed by coincidence — a 1-in-10^6 event per
    pair, not a 0-in-10^6 one — and that coincidence is what the next two paragraphs are about. In
    the ordinary case there is exactly one match and both rules below are no-ops.

    **A matched step at or before the guard refuses the whole presentation**, rather than the
    comparison moving on to the next candidate. Were a spent step merely skipped, a replay would be
    admitted under the step it happens to collide with, which is the attack the guard exists to
    stop.

    **The step returned is the latest match, not the earliest**, and that is the other half of the
    same hole. Suppose a code is good for both ``s`` and ``s + 1``. Presented at ``s + 1`` it is
    admitted; return ``s`` and the guard becomes ``s``, and one step later ``s`` has fallen out of
    the window while ``s + 1`` has not — so the identical code is presented again, matches ``s + 1``
    alone, and ``s + 1 > s`` admits it. The replay is merely 30 seconds late. Returning the latest
    match spends every step the code could ever be good for, which is the only guard that holds
    once the window has moved. The cost is that a collision at the leading edge spends a step the
    user has not reached yet, so one later code is refused; a refused code is a retry and an
    admitted replay is not.

    Comparison is ``hmac.compare_digest`` on every candidate, and every candidate is computed
    whatever the earlier ones answered, so the time this takes does not say which step matched or
    whether anything did.
    """
    if len(code) != DIGITS or not code.isdigit() or not code.isascii():
        # Not a code this module could ever have produced. Returned before any HMAC so that a
        # malformed body costs nothing, and without a distinct error: the caller answers
        # ``auth.second_factor_invalid`` for a wrong code and for a wrong shape alike.
        return None
    matched: list[int] = []
    for step in range(now_step - SKEW_STEPS, now_step + SKEW_STEPS + 1):
        if step < 0:
            continue
        if hmac.compare_digest(code_for_step(seed, step), code):
            matched.append(step)
    if not matched:
        return None
    if last_used_step is not None and any(step <= last_used_step for step in matched):
        return None
    # The latest step the code is good for, so the guard the caller writes spends all of them. See
    # the docstring: the earliest would leave a collision replayable one step later.
    return matched[-1]


def enrolment_uri(seed: SecretBytes, *, issuer: str, account: str) -> str:
    """The ``otpauth://`` URI ``startTwoFactorEnrollment`` shows once, for a QR code.

    ``issuer`` names the installation and ``account`` the user, conventionally their email. Both
    are percent-encoded, and the label repeats the issuer before the account because an
    authenticator app that reads only the label still groups the entry correctly.

    The seed is base32 **without padding**: RFC 4648 alphabet, which is what an authenticator app
    reads, and ``=`` is both unnecessary at 160 bits and rejected by some of them.
    """
    if not issuer or not account:
        raise ValueError("an enrolment URI needs an issuer and an account")
    if ":" in issuer or ":" in account:
        # The label separator, and the key-uri format prohibits it in **either** part. Percent
        # encoding would hide it from a reader that decodes first, but the format says to split the
        # label on the colon, so a decoded colon on either side makes the split ambiguous. Refused
        # at enrolment rather than left to produce an entry some apps file under the wrong name.
        raise ValueError("neither an issuer nor an account can contain a colon")
    secret = base64.b32encode(seed.get_secret_value()).decode().rstrip("=")
    label = f"{quote(issuer, safe='')}:{quote(account, safe='')}"
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer, safe='')}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )


# The sealed blob's first four bytes are its installation-key version, big-endian: M3's
# ``seal_installation_value`` writes that header and the kernel's fake writes the same one. The
# contract says only that "the blob names its key version", so this is read in exactly one place.
KEY_VERSION_BYTES = 4
# The owner M1 reports its seeds as (M03 OQ 7).
SEED_OWNER: Literal["m01"] = "m01"


def key_version(sealed: bytes) -> int:
    """The installation-key version a sealed seed names (``two_factor.installation_key_version``).

    A record for the rotation sweep to count, never an input to :meth:`SeedStore.open`, which
    reads the blob's own header through M3.
    """
    if len(sealed) <= KEY_VERSION_BYTES:
        raise ValueError("a sealed seed is longer than its key-version header")
    return int.from_bytes(sealed[:KEY_VERSION_BYTES], "big")


class SealedValues(Protocol):
    """The half of M3 a TOTP seed needs, in M3's own in-process shape (as M13's ``_Sealing`` is).

    In ``oaf-api`` this is the vault itself (ruling R23), which satisfies it directly. ``oaf-auth``
    holds no M3 code, so there it is a **thin adapter over the internal client**, the way
    ``auth_app._InternalSignupKeys`` wraps ``create_tenant_key_for_signup``: the generated client's
    methods take a request model (``SealInstallationValue``, ``OpenInstallationValue``) rather than
    these arguments, so the client does not satisfy this protocol as it stands and must not be
    passed in raw. M3 answers that listener for purpose ``totp_seed`` only.

    Either way this module holds no key and no cipher.
    """

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes: ...

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes: ...

    # M03 OQ 7 (oaf-api#360): the active version, read by the enrolment barrier and by the report
    # job before it counts, and the report itself. Version numbers and counts only, never a key.
    async def installation_scan_version(self) -> int: ...

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None: ...


def seed_context(user: uuid.UUID) -> str:
    """The sealing context of ``user``'s seed: their boundary id (M01 section 1, ``two_factor``).

    One function for both directions on purpose. The context is authenticated data, not a key, so
    a seal and an open that disagree do not leak anything — they simply never open, and the
    symptom is every code refused, which looks like a bad seed and not like a mismatch here.
    """
    return user_id(user)


class SeedStore:
    """Seals and opens one user's TOTP seed through M3, binding each blob to that user."""

    def __init__(self, vault: SealedValues) -> None:
        self._vault = vault

    async def seal(self, user: uuid.UUID, seed: SecretBytes) -> bytes:
        """The blob to write to ``m01_identity.two_factor.sealed_seed``.

        The blob names its own installation-key version, so the row's
        ``installation_key_version`` is a record for the rotation sweep to count rather than
        something :meth:`open` has to be told.
        """
        return await self._vault.seal_installation_value(SEAL_PURPOSE, seed_context(user), seed)

    async def open(self, user: uuid.UUID, sealed: bytes) -> SecretBytes:
        """``sealed`` as the seed it was, or ``vault.sealed_value_invalid`` from M3.

        A blob sealed for another user, or under another purpose, does not open here: the context
        is part of what the seal authenticates. That is what makes moving a row between users a
        refusal rather than a working second factor on somebody else's phone.
        """
        return await self._vault.open_installation_value(SEAL_PURPOSE, seed_context(user), sealed)

    async def active_version(self) -> int:
        """The installation-key version a seal made now would name (M03
        ``installation_scan_version``). A number, never a key."""
        return await self._vault.installation_scan_version()

    async def report(self, counts: dict[int, int], *, scanned_version: int) -> None:
        """M1's report of the seeds it holds per version (M03 OQ 7, owner ``m01``)."""
        await self._vault.report_sealed_values(SEED_OWNER, counts, scanned_version=scanned_version)
