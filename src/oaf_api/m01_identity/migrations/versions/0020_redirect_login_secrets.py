# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-api#130: what a redirect login keeps between its start and the provider's callback.

``startRedirectLogin`` sends the browser to the provider with a ``state``, a ``nonce`` and a PKCE
``code_challenge`` (coordinator brief on oaf-api#130). The callback needs the nonce to check the ID
token and the PKCE verifier to redeem the code, so both are kept on the ``login_attempts`` row the
start writes; contract M01 section 1 lists the columns the handoff needs and not these two.

* ``nonce`` and ``code_verifier``: set by the start, and **set back to NULL by the callback in the
  statement that claims the attempt** (``oidc.CLAIM_ATTEMPT``). A NULL ``code_verifier`` is what
  makes a second callback with the same ``state`` find nothing, so the claim is single use without
  another column. Rows written by A131 and A132 (the first-admin and recovery handoffs) carry
  neither, which is why both are nullable.
* ``state`` holds the **sha256** of the value sent to the provider, never the value: the value is in
  the provider's URL and the browser's history, and a stored copy would add nothing a hash does
  not. The index is what the callback looks the attempt up by.

``oaf_auth`` already holds table-level ``SELECT``, ``INSERT`` and ``UPDATE`` on ``login_attempts``
(``0001_identity``), so the new columns need no grant; ``oaf_setup_writer``'s column-level
``INSERT`` does not name them and is unchanged. No definer, role or policy is added, so the guard's
manifest has nothing new to pin.

**The number.** The coordinator assigned ``0020`` on ``0019_first_admin_rows`` (oaf-api#242),
which is on ``main`` (PR #277), so this parents on it.
"""

from alembic import op

revision = "0020_redirect_login_secrets"
down_revision = "0019_first_admin_rows"
branch_labels = None
depends_on = None

SCHEMA = "m01_identity"

STATEMENTS = (
    f"ALTER TABLE {SCHEMA}.login_attempts "
    "ADD COLUMN nonce text CHECK (nonce ~ '^[A-Za-z0-9_-]{43}$'), "
    "ADD COLUMN code_verifier text CHECK (code_verifier ~ '^[A-Za-z0-9_-]{43,128}$')",
    f"CREATE INDEX login_attempts_state_idx ON {SCHEMA}.login_attempts (state)",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
