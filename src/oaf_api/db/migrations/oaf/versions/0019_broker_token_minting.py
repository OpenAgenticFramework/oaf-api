# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the minting role needs of ``oaf.broker_tokens``, and the one-live-token-per-run rule.

``oaf.issue_broker_token`` is the only function that writes a broker token, and it is owned by
``oaf_minting`` -- the role every definer that creates a bearer row is owned by, so no other owner
has to be trusted with the whole authority schema. The baseline grants that role ``SELECT`` and
``INSERT`` on ``oaf.credentials`` and nothing on this table; ``INSERT`` here is what it is missing,
and ``INSERT`` alone: the three definers that read, bind and revoke a broker token are owned by the
migrate login, which owns the table.

**The partial unique index is the point of this revision, not the grant.** ``bind_broker_token``
and ``revoke_broker_tokens`` both address a token by its **run**, which is only unambiguous while a
run has at most one live token. Said in the definer alone, two concurrent issues for one run would
each see no token and each insert one, and the binding ("set once", ADR 0019 rule 2) would then be
set on whichever row the next statement happened to find. ``WHERE NOT revoked`` is what lets a
revoked run be re-issued without dropping the rule for the live case.

**Keyed on the tenant as well as the run**, which a unique index on the run alone did not need to
be -- a run id is a random uuid and two tenants sharing one is not a thing that happens. It is
keyed that way because of what the exception would mean if it ever did: one tenant's issue refused
by the existence of another tenant's row, which is ADR 0014's open bug class (every key includes
the tenant) arriving through an index rather than through a query.

The grant and the index are in this chain and not in M1's because this table is this chain's: a
module migration grants on the schema it owns, and the authority tables are the baseline's.
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING

revision = "0019_broker_token_minting"
down_revision = "0018_setup_key_pending"
branch_labels = None
depends_on = None

# At module level, as every migration here keeps its statements: the guard's attribution tests read
# the SQL constants of the module, and a statement built inside ``upgrade`` is one they cannot see.
STATEMENTS = (
    f"GRANT INSERT ON oaf.broker_tokens TO {MINTING}",
    "CREATE UNIQUE INDEX broker_tokens_one_live_per_run "
    "ON oaf.broker_tokens (tenant_id, run_id) WHERE NOT revoked",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
