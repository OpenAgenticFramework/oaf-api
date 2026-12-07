# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Way 2 of design 6.3: a short-lived token minted for a run (contract M03 section 2
``mint_for_run``, section 3 ``mintRunCredential``; oaf-api#40).

**Only recipes that issue a token per run mint** (ruling of 2026-11-18 on oaf-api#461, design 6.3
way 2). A minted token goes into the box: that is what way 2 is for ("where the box must hold
something"). So it must be a token made for that one run, which revoking or letting expire
actually ends: a GitHub App installation token for one repository, a cloud session token (phase
6). An OAuth connection's access token is shared by every run of the connection and by the
connection itself, so it can be neither revoked nor scoped per run, and handing it into a box
would outlive every bound on the record. **OAuth connections reach a box only through broker
routes**, where the broker adds the credential outside the box. Per-run OAuth tokens are a later
enhancement (oaf-api#463).

* **The recipe is M5's spec and M3's code.** ``M05.mint_spec`` names the connection's kind and the
  M3 **handle** of the secret it mints from, never a value, and answers ``connection.cannot_mint``
  for a kind that cannot mint. M3 mints only for a kind it holds a ``MintRecipe`` for; any other --
  every OAuth kind, and in phase 3 every shipped kind -- is ``vault.mint_not_supported``, decided
  from the spec **before the secret is read**. A secret that turns out to be an
  ``oauth_token_set`` is refused the same way even under a registered kind.
* **A recipe that the provider refuses** (a revoked grant) is the "connection needs attention"
  case: ``vault.secret.mint_failed``, ``M05.report_needs_attention(..., "mint_refused")`` and
  ``vault.connection_needs_attention``.
* **At most an hour.** The minted credential's ``expires_at`` is the earliest of the recipe's own
  expiry, the spec's ``max_ttl_s`` and one hour from issue; the table's ``CHECK`` holds the hour
  again, whatever the code computed.
* **Run end closes minting for the run.** ``revoke_minted_for_run`` and the record's insert take
  one transaction-scoped advisory lock per run (``RUN_LOCK``); run end writes the run's
  ``minting_closed`` row under it, and a mint re-checks that row under the same lock before it
  inserts, so a mint racing run end either commits first (and is revoked by it) or is refused.

Nothing here logs, returns or puts in an error a token or a stored value.
"""

from datetime import datetime, timedelta
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import MintSpec

#: A minted token lives at most this long (6.3 rule 2; phase 3 Global Constraints).
MINT_MAX_LIFE = timedelta(hours=1)
#: The audit label and reason of the read a mint makes. M3 reads the secret to mint from it: no
#: in-process module asks under this label, because ``ALLOWED_MODULES`` lacks it and the one path
#: that uses it passes it explicitly, after the run's scope has admitted the connection.
MINT_MODULE = "M3"
MINT_REASON = "mint"
#: What ``report_needs_attention`` is told when the provider refuses to issue (M05 section 2).
MINT_REFUSED = "mint_refused"
#: A shared OAuth token set: never minted from (module docstring).
OAUTH_TOKEN_SET = "oauth_token_set"
#: The per-run lock: run end and a mint's insert serialise on it. ``:t`` and ``:r`` are the tenant
#: and run UUIDs; the namespace keeps it apart from any other advisory lock in the cluster.
RUN_LOCK = (
    "SELECT pg_advisory_xact_lock(hashtextextended("
    "'oaf.m03.minting:' || CAST(:t AS text) || ':' || CAST(:r AS text), 0))"
)


class MintSource(Protocol):
    """What M3 calls of M5 to mint (contract M05 section 2, ``Connections``), each under the run's
    own credential. ``get_connection`` is ``ConnectionHandles``'s, on the same object."""

    async def mint_spec(self, ctx: TenantContext, connection_id: str) -> MintSpec: ...

    async def report_needs_attention(
        self, ctx: TenantContext, connection_id: str, reason: str
    ) -> None: ...


class MintRefused(Exception):
    """The provider would not issue a token for this connection (its grant was revoked)."""


class MintRecipe(Protocol):
    """One kind's way of making a token for one run from the connection's stored secret: a fresh
    token each call, never the stored value. Phase 6 brings the first shipped one (GitHub App
    installation tokens, C88)."""

    async def issue(
        self, ctx: TenantContext, spec: MintSpec, value: SecretValue
    ) -> tuple[str, datetime]:
        """``(token, expires_at)``; ``MintRefused`` when the provider refuses."""
        ...


def minted_expiry(issued: datetime, token_expires: datetime, spec: MintSpec) -> datetime:
    """The earliest of the token's own expiry, the spec's bound and one hour from ``issued``."""
    return min(
        token_expires,
        issued + timedelta(seconds=spec.max_ttl_s),
        issued + MINT_MAX_LIFE,
    )
