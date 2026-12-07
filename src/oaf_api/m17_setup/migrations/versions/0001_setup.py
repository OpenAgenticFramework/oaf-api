# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17's installation tables and the nine definers that are the only way in (A32-A35, A51-A55).

Contract M17 sections 1 and 2c. Three tables, none of them a tenant table: they hold the
installation's own state, so there is no ``tenant_id`` to wall and no row-level security to
enable. Instead **no application role holds any privilege on them at all** -- not ``oaf_app``, not
``oaf_worker``, not ``oaf_auth`` -- and every read and every write the API makes goes through a
``SECURITY DEFINER`` function in the authority schema, pinned by the coverage guard.

* ``setup_state`` -- the singleton the first run walks through: the hash of the one-time setup
  link, when it was made, when it expires (24 hours, contract section 1), what it is for
  (``first_run`` before the finish, ``recovery`` after) and the state of steps 1-7. The row is
  inserted here, by this migration, so every reader finds exactly one row on a fresh install and
  no definer has to invent one.
* ``install_settings`` -- the singleton recording the API's public origin and the UI origins
  (ADR 0009 points 3, 5, 11). It has **no row until something records one**: an empty table and a
  row saying "no origin" are different facts, and the service answers the first from the
  process's deployment configuration, which is the only thing that knows the layout before setup
  runs (contract open question 6).
* ``maintenance_records`` -- one row per operator command run. Written by the commands as
  ``oaf_maint`` (contract section 2c: no definer needed for the write), read back by the operator
  through A54 and A55.

**The setup link is a bearer value and only its hash is here** (contract section 1: "M17 stores no
secret value in its tables"). Nothing in this file logs, returns or raises a hash: A32 and A33 take
one and answer a boolean, and the one place a hash appears in an exception is nowhere.

**Why ``oaf_maint`` and not an application role.** Every command that touches the database as a
whole takes the ``oaf_maint`` credential from the operator at run time (ADR 0010 point 7a), and no
service can read it. So the commands write these rows as that role and the API never does. That is
also what keeps the three tables out of the guard's reachable-table sweep: ``oaf_maint`` is not an
application role, so no privilege granted here makes a table reachable, and none of the three needs
a tenant wall it has no column for.

**Order of the checks in every body that has a caller to check**, and why it is this order. The
four reads (A51-A53, and A33, which is a predicate the grants are the wall for) check no caller:

1. ``session_user`` first, and alone. A definer runs as its owner, so ``session_user`` is still the
   login that connected: it is the only thing a body can trust before it asks anything else.
2. the authority -- the operator check (A46), or a valid setup token (A33) where the contract
   admits one -- in a **nested** ``IF``, never joined to the first with ``AND``. SQL does not
   promise the order in which ``AND`` evaluates its operands and plpgsql plans a condition when it
   first reaches it, so a joined condition could ask A46 for a caller the session check had
   already ruled out.
3. the arguments, as ``request.validation``.
4. the domain refusals of contract section 5, as ``P0001`` with the message set to the error code.

A caller that is not admitted is SQLSTATE ``42501`` with no effect, and the message names the
function and nothing about the caller.

**A34 and A35 validate a presented link against the row they have locked, and A33 is not what
authorises them.** A33 answers about the row as it was before the lock, so a link consumed,
replaced, or invalidated by a finish in another transaction while this one waited would still have
authorised the write. And A33 **ignores the purpose** by design, because M2 and M3 ask it during
first run -- so admitting on its answer alone would let the holder of a *recovery* link, printed
after setup is finished for the one operation that resets a password, record a step or rewrite the
origins the installation trusts. Both bodies therefore read the hash, the purpose, the expiry and
``completed_at`` from the locked row themselves.

**Expiry is compared against ``clock_timestamp()``, never ``now()``.** ``now()`` is the
transaction's start, so a transaction that opened before a link expired would admit it afterwards,
however long it waited on a lock -- the same fault, and the same fix, as the session deadlines in
M1 (oaf-api#170).

**A32 and A33 answer ``false`` rather than raising for a malformed hash.** A token that is not 64
hex characters is not a token, and the route answers ``setup.token_invalid`` for it exactly as it
does for a wrong one. Raising ``request.validation`` instead would hand whoever is guessing links a
way to tell a malformed guess from a wrong one.

**A33 checks no caller.** Its grantees are ``oaf_app`` and two definer owners that call it from
inside their own bodies -- M2's tenant creation and M3's first master key -- and inside those the
``session_user`` is whatever logged in, which for the sign-up path is not ``oaf_app``. The EXECUTE
grants are the wall for this one, and they are pinned.

**What the step rules are, and where each is enforced.** A34 owns what it can see: that a step
exists, that only step 5 may be skipped, that no earlier step is still pending, and that nothing is
recorded after the finish. What it cannot see is whether the *work* of a step is done -- step 3's
confirmed master-key backup is M3's, step 4's passing provider test is M4's -- so the service
checks those before it calls A34 and answers ``setup.step_incomplete`` itself. Step 6 is phase 2
(the runner check), so the order check skips it: step 7 needs steps 1-5, which is the finish rule
of contract section 3 as ruled on 2026-10-31, and phase 2 adds step 6 to it.

**Recording step 7 is the finish**: it stamps ``completed_at`` and clears any setup link that is
still unused, which is what makes a link printed before the finish answer ``setup.token_invalid``
after it.

**The origin grammar is written out twice on purpose** -- here, in A35, and in
``m17_setup/origins.py`` for the early refusal the route gives a bad address. One of the two has to
be the wall and the other has to be the 400, and a test pins them to each other over the same
table of cases (``tests/m17/test_origins.py``). It admits lowercase ``http`` and ``https``
origins with a host and an optional port, and nothing else: no path, no trailing slash, no
userinfo, no ``*``, no uppercase. Uppercase is refused rather than folded because a browser sends
``Origin`` lowercased, so a stored uppercase copy would match nothing and CORS would fail silently
-- the loud direction is to refuse it when it is typed.
"""

from alembic import op

revision = "0001_setup"
down_revision = None
branch_labels = None
depends_on = None

# The seven steps of contract M17 section 3, as the keys of ``setup_state.steps``.
STEPS = ("1", "2", "3", "4", "5", "6", "7")
_KEYS = "ARRAY['1', '2', '3', '4', '5', '6', '7']"

# One origin, unanchored, so the same text reads inside a column check and inside A35. Kept in
# step with ``m17_setup.origins.ORIGIN_PATTERN`` by a test rather than by a comment.
ORIGIN = (
    r"https?://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*"
    r"(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?"
)
MAX_ORIGIN_LENGTH = 300
MAX_UI_ORIGINS = 32

# Every step key present, no key that is not a step, and each one an object whose ``state`` is one
# of the three. Written out per step because a check constraint may hold no subquery, and the
# alternative -- a clever json-path expression -- is harder to read than seven lines.
_STEPS_SHAPE = (
    "jsonb_typeof(steps) = 'object' AND steps ?& " + _KEYS + " AND (steps - " + _KEYS + ") = "
    "'{}'::jsonb AND "
    + " AND ".join(
        "jsonb_typeof(steps -> '" + s + "') = 'object' AND steps -> '" + s + "' ->> 'state' "
        "IN ('pending', 'done', 'skipped')"
        for s in STEPS
    )
)

_PENDING = ", ".join('"' + s + '": {"state": "pending", "at": null}' for s in STEPS)

TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3), so the first
    # statement here is a table and never a CREATE SCHEMA.
    # The first run's own state. ``token_consumed_at`` is kept for the operator's own record of
    # when a link was used: the hash is gone at that moment, so the time is all that is left.
    "CREATE TABLE m17_setup.setup_state ("
    " id smallint PRIMARY KEY CHECK (id = 1),"
    " setup_token_hash text CHECK (setup_token_hash ~ '^[0-9a-f]{64}$'),"
    " token_created_at timestamptz,"
    " token_expires_at timestamptz,"
    " token_consumed_at timestamptz,"
    " token_purpose text CHECK (token_purpose IN ('first_run', 'recovery')),"
    " steps jsonb NOT NULL,"
    " completed_at timestamptz,"
    # A hash without its times or its purpose could neither expire nor be told apart from a
    # recovery link, so the four arrive together or not at all.
    " CONSTRAINT setup_state_token_whole CHECK (setup_token_hash IS NULL"
    "  OR (token_created_at IS NOT NULL AND token_expires_at IS NOT NULL"
    "      AND token_purpose IS NOT NULL AND token_expires_at > token_created_at)),"
    " CONSTRAINT setup_state_steps_shape CHECK (" + _STEPS_SHAPE + "))",
    "INSERT INTO m17_setup.setup_state (id, steps) VALUES (1, '{" + _PENDING + "}'::jsonb)",
    # The recorded origins. ``array_to_string`` drops NULL elements, so the NULL check is made
    # separately: without it a ``{NULL}`` array would pass the pattern check by vanishing from it.
    "CREATE TABLE m17_setup.install_settings ("
    " id smallint PRIMARY KEY CHECK (id = 1),"
    " api_public_origin text NOT NULL CHECK (api_public_origin ~ '^" + ORIGIN + "$'),"
    " ui_origins text[] NOT NULL,"
    " recorded_at timestamptz NOT NULL,"
    " CONSTRAINT install_settings_origin_length"
    "  CHECK (length(api_public_origin) <= " + str(MAX_ORIGIN_LENGTH) + "),"
    " CONSTRAINT install_settings_ui_origins CHECK ("
    "  cardinality(ui_origins) <= " + str(MAX_UI_ORIGINS) + ""
    "  AND array_position(ui_origins, NULL) IS NULL"
    "  AND length(array_to_string(ui_origins, ' ')) <= "
    # The separators count: 32 origins of 300 characters joined by 31 spaces is 9,631, so a bound
    # of 32 x 300 would refuse a value both validators admit -- and a check violation is an
    # unexpected 500 rather than the declared refusal, with the row in the database's own detail.
    # One space per origin, so this can never be the binding constraint; the per-origin length and
    # the cardinality are.
    + str(MAX_UI_ORIGINS * (MAX_ORIGIN_LENGTH + 1))
    + "  AND array_to_string(ui_origins, ' ') ~ '^("
    + ORIGIN
    + "( "
    + ORIGIN
    + ")*)?$'))",
    # One row per command run. ``result`` is read as "ok, or not ok": the standing warning for a
    # failed backup fires on anything that is not ``ok``, so a value nobody expected warns rather
    # than passes. The vocabulary is the commands' (contract section 2b, Task 26); a command that
    # needs a fourth value changes this constraint and says so.
    "CREATE TABLE m17_setup.maintenance_records ("
    " id uuid PRIMARY KEY,"
    " kind text NOT NULL CHECK (kind IN ('backup', 'restore', 'upgrade_check', 'upgrade',"
    "  'rollback', 'restore_drill')),"
    " from_version text,"
    " to_version text,"
    " started_at timestamptz NOT NULL,"
    " finished_at timestamptz,"
    " result text CHECK (result IN ('ok', 'failed', 'interrupted')),"
    # An object, which is the shape the route declares and serves. A command that stored an
    # array or a string instead would be a row the read could not serialise -- and the validation
    # error would carry the row's own contents, which is how an address in a report reaches a log.
    # Refused at the write instead; the vocabulary is Task 26's and widening it is a migration.
    " report jsonb CHECK (report IS NULL OR jsonb_typeof(report) = 'object'),"
    " CONSTRAINT maintenance_records_window CHECK (finished_at IS NULL"
    "  OR finished_at >= started_at),"
    # A record with a result but no finish, or a finish with no result, is a half-written row.
    " CONSTRAINT maintenance_records_finished_whole CHECK ((finished_at IS NULL)"
    "  = (result IS NULL)))",
    # The order A54 pages in, and the lookup A53 makes for the last backup.
    "CREATE INDEX maintenance_records_page ON m17_setup.maintenance_records"
    " (started_at DESC, id DESC)",
    "CREATE INDEX maintenance_records_by_kind ON m17_setup.maintenance_records"
    " (kind, finished_at DESC, id DESC)",
)

# ``array_to_string`` is STABLE rather than immutable, because in general it calls a type's output
# function. For ``text[]`` that output is the identity, so the constraint above cannot change its
# answer for a row it once admitted; it is named here so the choice is a stated one.

DEFINERS: tuple[str, ...] = (
    # A32: the one-time use of a setup link, for the purpose it was printed for. The UPDATE is
    # itself the test -- it matches only the current, unexpired hash of that purpose and clears it
    # in the same statement -- so two concurrent uses cannot both succeed, which is the property
    # this function exists for.
    #
    # **One window is left open deliberately.** The predicate is evaluated before the statement
    # waits on the row's lock, so a link whose 24 hours end *during* that wait can still be
    # consumed -- by as much as one other statement's duration. Closing it would mean taking the
    # lock before deciding anything, which would make every caller presenting any hash, right or
    # wrong, queue on the singleton row; and a 24-hour link being used a few milliseconds late is
    # not the fault the expiry exists to prevent. Recorded as a follow-up on oaf-api#18 rather
    # than traded for that.
    """CREATE FUNCTION oaf.consume_setup_token(p_token_hash text, p_purpose text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  used boolean;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'consume_setup_token: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR p_purpose IS NULL OR p_purpose NOT IN ('first_run', 'recovery') THEN
    RETURN false;
  END IF;
  UPDATE m17_setup.setup_state
     SET setup_token_hash = NULL, token_consumed_at = now()
   WHERE id = 1
     AND setup_token_hash = p_token_hash
     AND token_purpose = p_purpose
     AND token_expires_at > clock_timestamp()
  RETURNING true INTO used;
  RETURN COALESCE(used, false);
END
$$""",
    # A33: is this link still usable, whatever it is for. Read by M2 when it creates the first
    # admin's tenant and by M3 when it creates the first master key, each from inside its own
    # definer, and by the API before it records an origin under the link.
    """CREATE FUNCTION oaf.check_setup_token(p_token_hash text)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RETURN false;
  END IF;
  RETURN EXISTS (SELECT 1 FROM m17_setup.setup_state
                  WHERE id = 1
                    AND setup_token_hash = p_token_hash
                    AND token_expires_at > clock_timestamp());
END
$$""",
    # A34: one step's state, and the status it leaves behind. Steps 1 and 2 are reachable under the
    # setup link, because the operator does not exist yet when they run; everything after needs the
    # operator's own session. Recording step 7 is the finish: it stamps completed_at and clears an
    # unused link.
    #
    # **The link is validated against the locked row, not by asking A33 first.** A33 answers about
    # the row as it was before the lock, so a link consumed, replaced or invalidated by another
    # transaction while this one waited would still have authorised this write. The validation is
    # inline for the same reason it is specific: A33 ignores the purpose by design (M2 and M3 ask
    # it during first run), and a **recovery** link must not record a step.
    #
    # It answers the status rather than nothing, so the route serves what this statement wrote
    # instead of reading the row again afterwards, where another writer's state could answer.
    """CREATE FUNCTION oaf.record_setup_step(p_token_hash text, p_step integer, p_state text)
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
   WHERE n <> 6
     AND COALESCE(current_steps -> CAST(n AS text) ->> 'state', 'pending') = 'pending';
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
$$""",
    # A35: the recorded origins, from the operator's settings screen or from the first admin's
    # ui_origin under the setup link, and the pair it leaves recorded. Every origin is checked
    # before anything is written, so a bad address leaves the row as it was and the link unused.
    #
    # **The link is validated against the locked row and must be a first-run one.** A33 ignores
    # the purpose, so admitting on its answer alone would let the holder of a **recovery** link --
    # printed after setup finished, for one operation that resets a password -- rewrite the
    # origins the whole installation trusts, with no operator credential. The lock closes the same
    # window A34's does: a link consumed or replaced while this transaction waited.
    #
    # **One lock order in this schema: ``setup_state``, then ``install_settings``.** This body
    # takes the first even on the operator path, where it needs nothing from that row, so that
    # every body here locks in the same order -- a caller that composes two of them in one
    # transaction (which is what the first admin's own transaction will do) cannot deadlock
    # against another doing the same in the other order.
    #
    # And nothing takes that lock until it has been admitted: the token is checked once without
    # the lock, so a caller with no authority is refused without queueing behind legitimate work,
    # and once admitted it is checked again against the locked row, which is what closes the
    # window the first check leaves open.
    #
    # It answers the recorded pair so the route serves what this statement wrote.
    r"""CREATE FUNCTION oaf.write_install_settings(p_api_public_origin text, p_ui_origins text[],
                                            p_token_hash text)
RETURNS TABLE (api_public_origin text, ui_origins text[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  by_token boolean := false;
  live_hash text;
  purpose text;
  expires timestamptz;
  finished timestamptz;
  bad text;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'write_install_settings: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF COALESCE(oaf.current_credential_is_operator(), false) THEN
    admitted := true;
  ELSIF p_token_hash IS NOT NULL THEN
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
    RAISE EXCEPTION 'write_install_settings: caller not admitted' USING ERRCODE = '42501';
  END IF;
  SELECT s.setup_token_hash, s.token_purpose, s.token_expires_at, s.completed_at
    INTO live_hash, purpose, expires, finished
    FROM m17_setup.setup_state AS s WHERE s.id = 1 FOR UPDATE;
  IF by_token THEN
    IF NOT COALESCE(live_hash = p_token_hash
                    AND purpose = 'first_run'
                    AND expires > clock_timestamp()
                    AND finished IS NULL, false) THEN
      RAISE EXCEPTION 'write_install_settings: caller not admitted' USING ERRCODE = '42501';
    END IF;
  END IF;
  IF p_api_public_origin IS NULL OR p_ui_origins IS NULL
     OR cardinality(p_ui_origins) > 32
     OR array_position(p_ui_origins, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT o INTO bad
    FROM unnest(array_prepend(p_api_public_origin, p_ui_origins)) AS o
   WHERE length(o) > 300
      OR o !~ '^https?://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?$'
   LIMIT 1;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'setup.origin_invalid' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m17_setup.install_settings AS i (id, api_public_origin, ui_origins, recorded_at)
  VALUES (1, p_api_public_origin, p_ui_origins, clock_timestamp())
  ON CONFLICT (id) DO UPDATE
     SET api_public_origin = excluded.api_public_origin,
         ui_origins = excluded.ui_origins,
         recorded_at = excluded.recorded_at;
  RETURN QUERY
  SELECT s.api_public_origin, s.ui_origins FROM m17_setup.install_settings AS s WHERE s.id = 1;
END
$$""",
    # A51: the recorded origins, for M12's CORS and M1's cookie rules. Always exactly one row: an
    # install that has recorded nothing yet answers an empty origin and an empty list, and the
    # service decides what to do with that -- it is the one caller that knows the deployment.
    """CREATE FUNCTION oaf.read_public_origins()
RETURNS TABLE(api_public_origin text, ui_origins text[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
  SELECT COALESCE(s.api_public_origin, ''), COALESCE(s.ui_origins, '{}'::text[])
    FROM (SELECT 1) AS one
    LEFT JOIN m17_setup.install_settings AS s ON s.id = 1;
END
$$""",
    # A52: whether setup is open and where each step stands. Nothing else: no user, no tenant, no
    # token and no time a credential could be aged from. The steps are listed 1 to 7 whatever the
    # row holds, so a reader never has to tell "pending" from "absent".
    """CREATE FUNCTION oaf.read_setup_status()
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  answer jsonb;
BEGIN
  SELECT jsonb_build_object(
           'open', s.completed_at IS NULL,
           'steps', (SELECT jsonb_agg(jsonb_build_object(
                              'step', n,
                              'state', COALESCE(s.steps -> CAST(n AS text) ->> 'state', 'pending'))
                              ORDER BY n)
                       FROM generate_series(1, 7) AS n),
           'origins', (SELECT jsonb_build_object(
                                'api_public_origin', COALESCE(i.api_public_origin, ''),
                                'ui_origins', to_jsonb(COALESCE(i.ui_origins, '{}'::text[])))
                         FROM (SELECT 1) AS one
                         LEFT JOIN m17_setup.install_settings AS i ON i.id = 1),
           'completed_at', s.completed_at)
    INTO answer
    FROM m17_setup.setup_state AS s
   WHERE s.id = 1;
  RETURN answer;
END
$$""",
    # A53: the standing warnings this schema can answer -- setup not finished, and the last backup
    # not ok. The two origin warnings are the service's, computed once from the recorded origins
    # beside the same classification M1 and M12 read; putting them here as well would be a second
    # rule to keep in step with the first.
    """CREATE FUNCTION oaf.read_install_checks()
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  codes text[] := '{}'::text[];
  last_backup text;
BEGIN
  IF EXISTS (SELECT 1 FROM m17_setup.setup_state WHERE id = 1 AND completed_at IS NULL) THEN
    codes := array_append(codes, 'setup_unfinished');
  END IF;
  SELECT r.result INTO last_backup
    FROM m17_setup.maintenance_records AS r
   WHERE r.kind = 'backup' AND r.finished_at IS NOT NULL
   ORDER BY r.finished_at DESC, r.id DESC
   LIMIT 1;
  IF last_backup IS NOT NULL AND last_backup IS DISTINCT FROM 'ok' THEN
    codes := array_append(codes, 'last_backup_failed');
  END IF;
  RETURN (SELECT COALESCE(jsonb_agg(jsonb_build_object(
                            'code', c, 'message_key', 'install_check.' || c) ORDER BY c),
                          '[]'::jsonb)
            FROM unnest(codes) AS c);
END
$$""",
    # A54: the operator's page of command runs, newest first. The cursor is the previous page's
    # last record, named by its own id: a cursor for a record that is not there is refused rather
    # than silently read as the first page.
    """CREATE FUNCTION oaf.list_maintenance_records(p_kind text, p_lim integer, p_cursor text)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  cursor_id uuid;
  cursor_started timestamptz;
  answer jsonb;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'list_maintenance_records: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'list_maintenance_records: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_lim IS NULL OR p_lim < 1 OR p_lim > 201
     OR (p_kind IS NOT NULL AND p_kind NOT IN ('backup', 'restore', 'upgrade_check', 'upgrade',
                                               'rollback', 'restore_drill')) THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF p_cursor IS NOT NULL THEN
    IF p_cursor !~ '^[0-9a-f]{32}$' THEN
      RAISE EXCEPTION 'request.bad_cursor' USING ERRCODE = 'P0001';
    END IF;
    SELECT r.id, r.started_at INTO cursor_id, cursor_started
      FROM m17_setup.maintenance_records AS r
     WHERE r.id = CAST(p_cursor AS uuid);
    IF cursor_id IS NULL THEN
      RAISE EXCEPTION 'request.bad_cursor' USING ERRCODE = 'P0001';
    END IF;
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(page) ORDER BY page.started_at DESC, page.id DESC),
                  '[]'::jsonb)
    INTO answer
    FROM (SELECT r.id, r.kind, r.from_version, r.to_version, r.started_at, r.finished_at,
                 r.result, r.report
            FROM m17_setup.maintenance_records AS r
           WHERE (p_kind IS NULL OR r.kind = p_kind)
             AND (cursor_id IS NULL OR (r.started_at, r.id) < (cursor_started, cursor_id))
           ORDER BY r.started_at DESC, r.id DESC
           LIMIT p_lim) AS page;
  RETURN answer;
END
$$""",
    # A55: one command run, with its report. NULL when there is no such record, which the route
    # answers as maintenance.not_found: the database says what it knows and the status code is the
    # boundary's decision.
    """CREATE FUNCTION oaf.get_maintenance_record(p_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  answer jsonb;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'get_maintenance_record: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'get_maintenance_record: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_id IS NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT to_jsonb(one) INTO answer
    FROM (SELECT r.id, r.kind, r.from_version, r.to_version, r.started_at, r.finished_at,
                 r.result, r.report
            FROM m17_setup.maintenance_records AS r
           WHERE r.id = p_id) AS one;
  RETURN answer;
END
$$""",
)

SIGNATURES = (
    "oaf.consume_setup_token(text, text)",
    "oaf.check_setup_token(text)",
    "oaf.record_setup_step(text, integer, text)",
    "oaf.write_install_settings(text, text[], text)",
    "oaf.read_public_origins()",
    "oaf.read_setup_status()",
    "oaf.read_install_checks()",
    "oaf.list_maintenance_records(text, integer, text)",
    "oaf.get_maintenance_record(uuid)",
)

# Who may run what (README list A rows 32-35, 51-55). Three grantees are not oaf_app:
#
# * oaf_auth reads the origins, because the cookie's SameSite and Secure are decided in that
#   process too (ADR 0009 points 3, 5, 11);
# * oaf_tenancy and oaf_vault_installation read A33 from inside their own definers -- M2 when it
#   creates the first admin's tenant under the link, M3 when it creates the first master key. M3's
#   A111 resolves the call at run time and reaches it only when a hash is presented, so before this
#   migration a presented hash failed for want of the function, which is the refusing direction
#   (see M3's installation-writes migration).
EXECUTE_GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    "GRANT EXECUTE ON FUNCTION oaf.consume_setup_token(text, text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.check_setup_token(text) TO oaf_app, oaf_tenancy,"
    " oaf_vault_installation",
    "GRANT EXECUTE ON FUNCTION oaf.record_setup_step(text, integer, text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.write_install_settings(text, text[], text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.read_public_origins() TO oaf_app, oaf_auth",
    "GRANT EXECUTE ON FUNCTION oaf.read_setup_status() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.read_install_checks() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.list_maintenance_records(text, integer, text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.get_maintenance_record(uuid) TO oaf_app",
)

# The commands' own role (contract section 2b, ADR 0010 point 7a). It writes the setup link that
# ``first-boot`` and ``setup-link`` print, the origins ``first-boot`` records from the deployment,
# and one row per run in maintenance_records.
#
# **These grants state the interface the commands use; they bound nothing.** ``oaf_maint`` is a
# member of ``oaf_owner`` with INHERIT, and ``oaf_owner`` owns these tables -- measured in
# ``tests/db/test_m17_definers.py``, which asserts the privilege as the catalogue reports it. So
# the absent ``DELETE`` is not a retention guarantee and must not be read as one; the bound that
# exists is the one on the application roles, which hold nothing here at all.
MAINT_GRANTS = (
    "GRANT USAGE ON SCHEMA m17_setup TO oaf_maint",
    "GRANT SELECT, INSERT, UPDATE ON m17_setup.setup_state TO oaf_maint",
    "GRANT SELECT, INSERT, UPDATE ON m17_setup.install_settings TO oaf_maint",
    "GRANT SELECT, INSERT, UPDATE ON m17_setup.maintenance_records TO oaf_maint",
)


def upgrade() -> None:
    for statement in (*TABLES, *DEFINERS, *EXECUTE_GRANTS, *MAINT_GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
