# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A135, and ``oaf_setup_writer``'s ``EXECUTE`` on A32 (oaf-api#242).

Parent ``0002_first_boot_writer``. The companions are M1's ``0019_first_admin_rows`` (A131 and
A132) and ``oaf/0017_setup_writer_grants``.

**A135 ``oaf.check_setup_token(text, text)``** -- contract M17 section 2c, M01 section 2: is this
link still usable **and printed for this purpose**. A33, the one-argument form, answers the first
question alone and does so by design: M2 and M3 ask it from inside their own definers during first
run, when the purpose cannot help them. That blindness is exactly what the first-run pair cannot
accept. ``createFirstAdmin`` must refuse a **recovery** link -- printed after the finish, for the
one operation that resets a password -- and ``recoverOperatorAccess`` must refuse a **first-run**
one, each with ``setup.token_invalid`` (contract section 7,
``test_recovery_token_cannot_create_first_admin_and_first_run_token_cannot_recover``). So the
overload exists rather than a second caller of A33 that re-reads the row itself.

**It is this module's function even though M1's chain uses it**, because its body reads
``m17_setup.setup_state``, and the data-access lint refuses the name of another module's schema in
another module's file. A131 names it and binds it at call time, which is the edge
``db/module_edges.py`` allows and the guard pins by signature.

**``completed_at`` decides ``recovery`` and nothing else.** A recovery link exists for a finished
install -- contract M17 section 1, ``token_purpose`` is ``recovery`` *after* ``finishSetup`` -- so a
``recovery`` link is answered ``true`` only once ``completed_at`` is set. ``setup-link`` already
derives the purpose from ``completed_at`` in the statement that writes it, so this changes nothing
for a link the command printed; it means A132 does not depend on that command's rule to refuse a
recovery while setup is still open. ``first_run`` needs no such clause: the finish (A34, recording
step 7) clears an unused link, so a first-run link stops matching at that moment anyway.

**A malformed hash or an unknown purpose answers ``false``, never an error**, as A32 and A33 do: a
value that is not 64 hex characters is not a token, and raising instead would hand whoever is
guessing links a way to tell a malformed guess from a wrong one.

**It checks no caller, and the ``EXECUTE`` grants are the wall** -- A33's rule, for the same
reason: ``oaf_app`` asks it directly and ``oaf_setup_writer`` asks it from inside A131, where
``session_user`` is still whatever logged in. Both grantees are pinned.

**A32 to ``oaf_setup_writer``.** A132 consumes the recovery link itself (ruled 2026-11-03, security
check) rather than leaving that to the route, so its owner needs ``EXECUTE`` on A32. The grant is
made here because A32 is this chain's function: a pin's ``executable_by`` is compared exactly at
every module's pass of the guard, so a grant made from M1's chain would fail this chain's pass on
the way (``oaf/0009_egress_writer_grants``). Nothing else changes about A32 -- it still refuses any
``session_user`` but ``oaf_app``, which inside A132 is the API's own login.
"""

from alembic import op

from oaf_api.db.guard.manifest import SETUP_WRITER

revision = "0003_setup_token_purpose"
down_revision = "0002_first_boot_writer"
branch_labels = None
depends_on = None

A135 = "oaf.check_setup_token(text, text)"

CHECK_SETUP_TOKEN_FOR = """CREATE FUNCTION oaf.check_setup_token(p_token_hash text,
                                                        p_purpose text)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR p_purpose IS NULL OR p_purpose NOT IN ('first_run', 'recovery') THEN
    RETURN false;
  END IF;
  RETURN EXISTS (SELECT 1 FROM m17_setup.setup_state
                  WHERE id = 1
                    AND setup_token_hash = p_token_hash
                    AND token_purpose = p_purpose
                    AND token_expires_at > clock_timestamp()
                    AND (p_purpose <> 'recovery' OR completed_at IS NOT NULL));
END
$$"""

STATEMENTS = (
    CHECK_SETUP_TOKEN_FOR,
    f"REVOKE EXECUTE ON FUNCTION {A135} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {A135} TO oaf_app, {SETUP_WRITER}",
    f"GRANT EXECUTE ON FUNCTION oaf.consume_setup_token(text, text) TO {SETUP_WRITER}",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
