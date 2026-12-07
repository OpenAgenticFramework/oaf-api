# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The raw form of a password-reset token, and how an admin-minted one is told apart (oaf-api#267).

``createPasswordResetLink`` refuses a target who is a member of another tenant, is the operator or
has two-factor enrolled -- but the definer can only check that at mint, and the link lives 24 hours.
``confirmPasswordReset`` therefore has to read the three conditions again, and only for a token an
admin minted: a self-service reset is the user's own act and none of the three is a reason to refuse
it. So the redemption has to know which kind of token it holds.

**The mark is in the token, not in a column.** An admin-minted token is
``a.<membership uuid hex>.<random>``; a self-service token is ``secrets.token_urlsafe(32)``, whose
alphabet has no ``.``, so the two forms cannot collide. The stored digest is the sha256 of the
**whole** value, as for every other token, so the mark is bound to it: strip it and the remainder
hashes to no row; add it to a self-service token and the result hashes to no row either. Neither
holder can turn one kind into the other. The membership id is what the redemption checks against --
the account must still hold that membership, and no tenant but that membership's -- and it is not
secret: the admin who minted the link already knows it, and so does the member it is for.

A column would say the same thing, and would be a migration on ``m01_identity.email_tokens`` and a
change to the definer pinned in the guard manifest. Burning unused resets when the user gains a
membership elsewhere, enrols a second factor or becomes the operator would touch three write paths
in three places, two of them definers, and still could not tell an admin's token from the user's
own. This needs neither, and the check lives in the one place a reset is redeemed.

A link minted before this shipped has no mark and is redeemed as before, for at most its 24 hours.
"""

import re
import secrets
import uuid

ADMIN_MARK = "a."
# Matched with ``fullmatch``: the mark, 32 lowercase hex, a dot, then token_urlsafe's alphabet.
_ADMIN = re.compile(r"a\.([0-9a-f]{32})\.[A-Za-z0-9_-]{43}")


def new_admin_reset_token(membership: uuid.UUID) -> str:
    """A fresh admin-minted reset token for ``membership``, with 256 random bits."""
    return f"{ADMIN_MARK}{membership.hex}.{secrets.token_urlsafe(32)}"


def admin_reset_membership(value: str) -> uuid.UUID | None:
    """The membership an admin-minted token was minted for, or ``None`` for any value that is not
    exactly in the admin form -- a self-service token among them. Reads no database and is trusted
    only because the value's digest matched a stored row."""
    found = _ADMIN.fullmatch(value)
    return None if found is None else uuid.UUID(hex=found.group(1))
