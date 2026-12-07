# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.credentials.refresh_family_id``: the refresh family a ``session`` row was minted from
(oaf-api#158; M01 section 1, *Amendments (2026-11-03, run-ahead)* item 4).

Revoking a family has to reach every access token the family issued, not only its refresh tokens:
a reuse means the refresh token was stolen, and an access token minted from it is just as stolen
(M01 *Amendments (2026-10-31)* point 1). Without this column a family cannot be named in
``oaf.credentials`` at all, so the only session revoke there was ``oaf.revoke_all_sessions(user)``,
which also kills the user's other sign-ins.

* ``uuid NULL``: set by ``oaf.mint_session`` and ``oaf.mint_restore_session`` from M1's chain's
  next revision on, which take the family as a required argument. Rows minted before
  that revision, and every row of any other kind, carry NULL.
* ``CHECK (refresh_family_id IS NULL OR kind = 'session')``: only a session belongs to a family.
* A partial index ``WHERE refresh_family_id IS NOT NULL``, for A127's revoke by family.
* **No foreign key**: M1's refresh token table is another schema's (ADR 0010 point 2,
  ``test_module_edges``), and the family id is not unique there either -- it names every token of
  one rotation chain.

In this chain because ``oaf.credentials`` is this chain's table. The definers that write it are
M1's chain's next revision, ``0012_refresh_families``, which runs after this one on every upgrade
(``MIGRATION_ORDER`` puts ``oaf`` first), so the column exists before anything writes it. That is
the same ordering M1's ``0002_authority_definers`` relies on for the ``oaf`` tables its definers
name; no Alembic ``depends_on`` is set, because each chain has its own version table and script
directory and a revision id of one chain is unknown to the other's.
"""

from alembic import op

revision = "0011_session_refresh_family"
down_revision = "0010_profile_grants"
branch_labels = None
depends_on = None

STATEMENTS = (
    "ALTER TABLE oaf.credentials ADD COLUMN refresh_family_id uuid",
    "ALTER TABLE oaf.credentials ADD CONSTRAINT credentials_refresh_family_only_sessions "
    "CHECK (refresh_family_id IS NULL OR kind = 'session')",
    "CREATE INDEX credentials_refresh_family_idx ON oaf.credentials (refresh_family_id) "
    "WHERE refresh_family_id IS NOT NULL",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
