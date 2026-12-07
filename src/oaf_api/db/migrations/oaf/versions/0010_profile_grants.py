# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the signed-in user's own routes need of the authority schema (oaf-api#131).

* ``oaf_profile_owner`` owns A139 ``oaf.my_profile()`` and A140 ``oaf.update_my_profile``. Both
  bodies check the credential kind first and take the user from the subject, never from an
  argument, so the owner needs ``USAGE`` on this schema and ``EXECUTE`` on
  ``oaf.current_credential_kind()`` and ``oaf.current_subject()`` -- and nothing else here.
* ``oaf_tenancy`` owns A141, which serves ``listMyMemberships`` and takes the user from the subject
  in the same way. It already holds ``USAGE`` and ``EXECUTE`` on ``oaf.current_credential_kind()``
  (``0006_tenancy_current_grants``); this adds ``oaf.current_subject()``.

**Each ``EXECUTE`` is granted in the chain that creates its function**, for the reason
``0009_egress_writer_grants`` gives: a pin's ``executable_by`` is compared exactly at every
module's pass of the guard, and both functions are pinned to this chain's baseline, so a grant made
later would fail this chain's own pass on the way.

**``oaf.my_memberships()`` (A7) is dropped here as well as by M1's chain**, which creates it and,
from oaf-api#131, drops it again in the same upgrade. A7 is withdrawn and pinned nowhere, so on a
database already migrated past M1's definers it is present at this chain's pass and would be
reported as an unpinned definer before M1's chain could remove it. ``IF EXISTS`` makes this a
no-op on a fresh install, where A7 does not exist yet when this chain runs.

None of the grants widens a role's reach: both roles are ``NOLOGIN``, and both functions answer
only about the caller's own credential.
"""

from alembic import op

from oaf_api.db.guard.manifest import PROFILE_OWNER, TENANCY

revision = "0010_profile_grants"
down_revision = "0009_egress_writer_grants"
branch_labels = None
depends_on = None

# At module level, as every migration here keeps its statements: the guard's attribution test
# reads the SQL constants of the module, and a statement built inside ``upgrade`` is one it
# cannot see.
GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {PROFILE_OWNER}",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_kind(), oaf.current_subject() "
    f"TO {PROFILE_OWNER}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_subject() TO {TENANCY}",
)

WITHDRAWN = ("DROP FUNCTION IF EXISTS oaf.my_memberships()",)


def upgrade() -> None:
    for statement in (*GRANTS, *WITHDRAWN):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
