# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""First boot records setup step 1, in the statement that mints the first-run link.

Parent ``0003_setup_token_purpose``. Replaces ``oaf.create_first_run_setup_token(text)`` in place.

**The defect.** Contract M17 section 3 makes step 1 ("the services are up") the server's own,
recorded by ``first-boot`` before anybody opens the setup page, and the UI's wizard reads it that
way: it never offers to complete step 1. Nothing recorded it. A34 (``oaf.record_setup_step``) is
callable only by ``oaf_app``, first boot runs as ``oaf_firstboot``, which holds EXECUTE on this
function and on ``oaf.first_boot_register_service`` and nothing else, and no route records step 1
under the setup link. A34's order rule then refuses step 2 and every later step as
``setup.step_out_of_order`` while step 1 is pending -- so setup could not finish on a real install.
Found by the first full end-to-end run.

**The ruling (coordinator, binding): step 1 is recorded here**, inside the mint, in the same
transaction that mints the first-run link. First boot runs only after every migration has run and
every dependency of a token reader is satisfied, and it is the recorder the UI and the contract
name. No new grant to ``oaf_firstboot`` and no new definer: the login's authority is unchanged, and
it still stops working when setup is finished.

**When it records, exactly.** Whenever setup is open, whichever of the three answers the mint gives
-- not only when it mints. An install first booted on v0.3.1 holds a live first-run link and a
pending step 1, and its next first boot answers ``link_live``; recording on that answer too is what
lets an upgrade and a restart unstick it. On a finished install it writes nothing, as before.

**Idempotent, and the first stamp stands.** First boot runs on every ``docker compose up``. Step 1
says when the services first came up, so a step already done is left alone: a later run, a live
link or a re-mint after expiry never moves its time. The stamp is the same ``clock_timestamp()``
the mint writes into ``token_created_at``, so on the run that records it the step's time is the
link's.

**Why the row lock order is unchanged.** The step write and the mint are two statements on the same
``setup_state`` row in one transaction; the first takes the row lock and the second already holds
it. Nothing here touches ``install_settings``, so the schema's one lock order (``setup_state``,
then ``install_settings``) still holds.

The function keeps its owner (``oaf_owner``, who runs this migration and so may replace it), its
single EXECUTE grant to ``oaf_firstboot``, its ``SET search_path`` and its volatility:
``CREATE OR REPLACE`` changes none of them. The guard pins the body to this file and, between
``0002_first_boot_writer`` and this revision, accepts ``0002``'s body (``DefinerPin.replaces``).
"""

from alembic import op

revision = "0004_first_boot_records_step_one"
down_revision = "0003_setup_token_purpose"
branch_labels = None
depends_on = None

# The 0002 body, with step 1 recorded first. The step write's WHERE is its own gate -- setup open,
# step 1 still pending -- so there is no window between deciding and writing, and a second run
# matches no row and writes nothing.
MINT = """CREATE OR REPLACE FUNCTION oaf.create_first_run_setup_token(p_token_hash text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  stamped timestamptz := clock_timestamp();
  minted boolean;
  finished boolean;
BEGIN
  IF session_user <> 'oaf_firstboot' THEN
    RAISE EXCEPTION 'create_first_run_setup_token: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  -- Step 1, the services are up: first boot's to record (contract M17 section 3), and recorded
  -- once. A step already done keeps its first stamp.
  UPDATE m17_setup.setup_state
     SET steps = jsonb_set(steps, ARRAY['1'], jsonb_build_object('state', 'done', 'at', stamped))
   WHERE id = 1
     AND completed_at IS NULL
     AND steps -> '1' ->> 'state' = 'pending';
  UPDATE m17_setup.setup_state
     SET setup_token_hash = p_token_hash,
         token_created_at = stamped,
         token_expires_at = stamped + interval '24 hours',
         token_purpose = 'first_run',
         token_consumed_at = NULL
   WHERE id = 1
     AND completed_at IS NULL
     AND (setup_token_hash IS NULL OR token_expires_at <= stamped)
  RETURNING true INTO minted;
  IF COALESCE(minted, false) THEN
    RETURN 'minted';
  END IF;
  SELECT s.completed_at IS NOT NULL INTO finished
    FROM m17_setup.setup_state AS s WHERE s.id = 1;
  IF NOT FOUND THEN
    -- Neither of the three answers: the migrations did not finish. Reporting 'link_live' here --
    -- which a COALESCE to false does -- would tell the operator a usable link exists on an
    -- install that has no row to hold one.
    RAISE EXCEPTION 'the install has no m17_setup.setup_state row; the migrations did not complete'
      USING ERRCODE = 'P0001';
  END IF;
  IF finished THEN
    RETURN 'setup_finished';
  END IF;
  RETURN 'link_live';
END
$$"""


def upgrade() -> None:
    op.execute(MINT)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
