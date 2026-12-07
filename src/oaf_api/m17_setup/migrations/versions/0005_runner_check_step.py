# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Setup step 6, the runner check, joins the finish; its own writer (oaf-api#33).

Parent ``0004_first_boot_records_step_one``. Replaces A34 (``oaf.record_setup_step``) in place and
creates ``oaf.record_runner_check(boolean, timestamptz)``.

**The finish needs step 6.** Phase 1 left step 6 out of A34's order check, so step 7 needed steps
1-5 only (ruled 2026-10-31); contract M17 section 3 adds step 6 to the finish in phase 2. The order
check now covers it: step 7 is ``setup.step_incomplete`` while step 6 is pending. A34 itself still
refuses to record step 6 (``setup.step_incomplete``): it is written by the runner check's writer
only, below, so nothing else can overwrite what the latest check said.

**``oaf.record_runner_check(p_ok, p_started_at)``: the latest check decides step 6, until the
finish.** Called by ``runRunnerCheck`` with each check's outcome -- ``true`` for an ``ok`` report,
``false`` for a failing report or a check that could not be made -- and the time the check
started. Under the row lock it:

* admits ``oaf_app`` with the installation operator's credential only (``42501`` otherwise), the
  same checks in the same order as A34;
* answers ``setup.already_completed`` after the finish and changes nothing: the step is about the
  first run, and after it the operator's checks (phase 2 plan ruling G22) are audited, not steps;
* answers ``setup.step_out_of_order`` while any of steps 1-5 is pending;
* **ignores a result whose check started no later than the one already recorded**
  (``checked_from``), so of two overlapping checks the later-started one decides, whichever
  finishes last; the answer is then the status as it stands;
* otherwise sets step 6 to ``done`` (stamped) or back to ``pending``, and records ``checked_from``.

So a pass followed by a failure, or by a check that could not be made, leaves step 6 pending and
the finish refused. Whether a check *passed* is M10's answer, which this schema cannot see -- the
route decides that, as it decides step 3's backup (M3) and step 4's test (M4); the database decides
the order, the latest result and the finish.

``CREATE OR REPLACE`` keeps A34's owner (``oaf_owner``), single EXECUTE grant to ``oaf_app``,
``SET search_path`` and volatility; the guard pins its body to this file and accepts ``0001``'s
before it (``DefinerPin.replaces``). The new function is ``oaf_owner``'s, ``plpgsql``, ``SET
search_path = pg_catalog``, EXECUTE revoked from ``PUBLIC`` and granted to ``oaf_app`` alone.
"""

from alembic import op

revision = "0005_runner_check_step"
down_revision = "0004_first_boot_records_step_one"
branch_labels = None
depends_on = None

RECORD_STEP = """\
CREATE OR REPLACE FUNCTION oaf.record_setup_step(p_token_hash text, p_step integer, p_state text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  by_token boolean := false;
  current_steps jsonb;
  finished timestamptz;
  live_hash text;
  purpose text;
  expires timestamptz;
  blocker integer;
  stamped timestamptz := clock_timestamp();
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'record_setup_step: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF COALESCE(oaf.current_credential_is_operator(), false) THEN
    admitted := true;
  ELSIF p_step IS NOT NULL AND p_step <= 2 AND p_token_hash IS NOT NULL THEN
    SELECT s.setup_token_hash, s.token_purpose, s.token_expires_at, s.completed_at
      INTO live_hash, purpose, expires, finished
      FROM m17_setup.setup_state AS s WHERE s.id = 1;
    admitted := COALESCE(live_hash = p_token_hash
                         AND purpose = 'first_run'
                         AND expires > clock_timestamp()
                         AND finished IS NULL, false);
    by_token := admitted;
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'record_setup_step: caller not admitted' USING ERRCODE = '42501';
  END IF;
  SELECT s.steps, s.completed_at, s.setup_token_hash, s.token_purpose, s.token_expires_at
    INTO current_steps, finished, live_hash, purpose, expires
    FROM m17_setup.setup_state AS s WHERE s.id = 1 FOR UPDATE;
  IF by_token THEN
    IF NOT COALESCE(live_hash = p_token_hash
                    AND purpose = 'first_run'
                    AND expires > clock_timestamp()
                    AND finished IS NULL, false) THEN
      RAISE EXCEPTION 'record_setup_step: caller not admitted' USING ERRCODE = '42501';
    END IF;
  END IF;
  IF p_step IS NULL OR p_step < 1 OR p_step > 7
     OR p_state IS NULL OR p_state NOT IN ('done', 'skipped') THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF p_state = 'skipped' AND p_step <> 5 THEN
    RAISE EXCEPTION 'setup.step_not_skippable' USING ERRCODE = 'P0001';
  END IF;
  IF p_step = 6 THEN
    RAISE EXCEPTION 'setup.step_incomplete' USING ERRCODE = 'P0001';
  END IF;
  IF finished IS NOT NULL THEN
    RAISE EXCEPTION 'setup.already_completed' USING ERRCODE = 'P0001';
  END IF;
  SELECT min(n) INTO blocker
    FROM generate_series(1, p_step - 1) AS n
   WHERE COALESCE(current_steps -> CAST(n AS text) ->> 'state', 'pending') = 'pending';
  IF blocker IS NOT NULL THEN
    IF p_step = 7 THEN
      RAISE EXCEPTION 'setup.step_incomplete' USING ERRCODE = 'P0001';
    END IF;
    RAISE EXCEPTION 'setup.step_out_of_order' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m17_setup.setup_state
     SET steps = jsonb_set(steps, ARRAY[CAST(p_step AS text)],
                           jsonb_build_object('state', p_state, 'at', stamped)),
         completed_at = CASE WHEN p_step = 7 THEN stamped ELSE completed_at END,
         token_consumed_at = CASE WHEN p_step = 7 AND setup_token_hash IS NOT NULL
                                  THEN stamped ELSE token_consumed_at END,
         setup_token_hash = CASE WHEN p_step = 7 THEN NULL ELSE setup_token_hash END
   WHERE id = 1;
  RETURN oaf.read_setup_status();
END
$$"""


RECORD_RUNNER_CHECK = """\
CREATE FUNCTION oaf.record_runner_check(p_ok boolean, p_started_at timestamptz)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  current_steps jsonb;
  finished timestamptz;
  blocker integer;
  last_from timestamptz;
  stamped timestamptz := clock_timestamp();
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'record_runner_check: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'record_runner_check: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_ok IS NULL OR p_started_at IS NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.steps, s.completed_at INTO current_steps, finished
    FROM m17_setup.setup_state AS s WHERE s.id = 1 FOR UPDATE;
  IF finished IS NOT NULL THEN
    RAISE EXCEPTION 'setup.already_completed' USING ERRCODE = 'P0001';
  END IF;
  SELECT min(n) INTO blocker
    FROM generate_series(1, 5) AS n
   WHERE COALESCE(current_steps -> CAST(n AS text) ->> 'state', 'pending') = 'pending';
  IF blocker IS NOT NULL THEN
    RAISE EXCEPTION 'setup.step_out_of_order' USING ERRCODE = 'P0001';
  END IF;
  last_from := CAST(current_steps -> '6' ->> 'checked_from' AS timestamptz);
  IF last_from IS NOT NULL AND p_started_at <= last_from THEN
    RETURN oaf.read_setup_status();
  END IF;
  UPDATE m17_setup.setup_state
     SET steps = jsonb_set(steps, ARRAY['6'],
                           jsonb_build_object(
                             'state', CASE WHEN p_ok THEN 'done' ELSE 'pending' END,
                             'at', CASE WHEN p_ok THEN to_jsonb(stamped) ELSE 'null'::jsonb END,
                             'checked_from', to_jsonb(p_started_at)))
   WHERE id = 1;
  RETURN oaf.read_setup_status();
END
$$"""

GRANTS = (
    "REVOKE EXECUTE ON FUNCTION oaf.record_runner_check(boolean, timestamptz) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.record_runner_check(boolean, timestamptz) TO oaf_app",
)


def upgrade() -> None:
    op.execute(RECORD_STEP)
    op.execute(RECORD_RUNNER_CHECK)
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
