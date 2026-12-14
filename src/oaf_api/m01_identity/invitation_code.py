# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The one-time code an invitation carries without email, or for the operator (oaf-ui#28).

Without email, an invited person can sign up but no verification link ever reaches them, so the
account stays unverified and login answers ``auth.email_not_verified``. ``createInvitation`` then
returns this code beside the invitation link; the admin passes both on, and the invited person types
the code the first time they sign in (``confirmInvitationCode``), which verifies the email and
accepts the invitation exactly as the verification link would. The installation operator gets a code
with delivery on too, for a person the mail does not reach.

* **Format.** Eight characters of Crockford base32 (``0-9`` and ``A-Z`` without ``I L O U``), shown
  as ``XXXX-XXXX``: 40 bits from ``secrets``. Input is accepted case-insensitively, with or without
  the dash or spaces, and with ``O`` read as ``0`` and ``I`` / ``L`` as ``1``, as Crockford decoding
  does, so a code read aloud or copied by hand still matches.
* **Stored as an argon2 hash, never as a plain digest.** 40 bits is a small space: a sha256 of it
  would be reversed by anybody who can read the row. ``m01_identity.invitations.code_hash`` holds
  the argon2id PHC string of the normalised code, and the table's check refuses anything else.
* **Five guesses per invitation** (``GUESS_LIMIT``), counted by the database before each check, so
  concurrent guesses cannot exceed it (``oaf.take_invitation_code_guess``).
"""

import asyncio
import secrets

from argon2 import PasswordHasher

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
LENGTH = 8
# The database holds the limit (``0049_invitation_code``); this names it for the code that reads.
GUESS_LIMIT = 5
# Bounds the work on an attacker-supplied value before it is normalised.
INPUT_MAX = 64

_READ_AS = str.maketrans({"O": "0", "I": "1", "L": "1"})
_hasher = PasswordHasher()


def new_code() -> str:
    """A fresh code, as shown to the admin: ``XXXX-XXXX``."""
    raw = "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))
    return f"{raw[:4]}-{raw[4:]}"


def normalise(value: str) -> str | None:
    """The code's canonical eight characters, or ``None`` when ``value`` cannot be one."""
    if len(value) > INPUT_MAX:
        return None
    compact = "".join(value.split()).replace("-", "").upper().translate(_READ_AS)
    if len(compact) != LENGTH or any(c not in ALPHABET for c in compact):
        return None
    return compact


async def hash_code(code: str) -> str:
    """The stored form of a code: argon2id of its canonical characters, off the event loop."""
    canonical = normalise(code)
    if canonical is None:
        raise ValueError("not an invitation code")
    return await asyncio.to_thread(_hasher.hash, canonical)
