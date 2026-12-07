# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin upgrade`` registers the service tokens a new release adds (oaf-api#439).

Parent ``0005_runner_check_step``.

**The defect.** A release that adds a service-token caller (the first is ``triggers``) mounts a new,
empty token volume. On ``up`` first boot writes the token, and on a finished install cannot register
it: ``oaf.first_boot_register_service`` registers nothing once setup is finished, by design (0002),
and the only login that may register after that is ``oaf_maint``, whose password is stored nowhere
(ADR 0010 point 7a). First boot then exited 1 and every service that waits on it never started.

**The ruling (coordinator, binding).** ``oaf-admin upgrade``, which already runs as ``oaf_maint``
with the operator's password, registers every token the new release mounts that has no identity
yet. It never replaces or re-registers an existing one. ``oaf_firstboot`` gains **no** power after
setup: that is the security property of the login, and the reason the fix is here and not there.

Two definers, both in this chain because both read this module's ``setup_state`` or sit beside the
first-boot writer that does, and both owned by ``oaf_owner``, who owns ``oaf.service_identities``:

**``oaf.upgrade_register_service(text, text)``, new, executable by ``oaf_maint`` alone.** It
registers a hash for a service only when that service holds **no live identity at all**, and
answers which of three things happened: ``registered``; ``already_registered`` (this hash is the
service's live one, so a second upgrade is a no-op); or ``kept`` (the service holds another live
hash, which is left exactly as it was). M1's ``oaf.register_service_identity`` is also
``oaf_maint``'s, but it is a **rotation**: given a service that already has a token it replaces it
and starts the one-hour overlap. Calling it for every mounted token would rotate every existing
service on every upgrade. So the decision "only when absent" is made here, under the same table lock
M1's writer takes, so a concurrent rotation cannot slip between the check and the write; the write
itself is still M1's (the refusal of a hash another service holds, one secret per service).

**``oaf.first_boot_register_service(text, text)``, replaced in place.** On a finished install it
now tells two cases apart that it used to answer alike as ``setup_finished``:

* the service holds **no** live identity -- a service the new release added -- answers
  ``pending_upgrade``. Still nothing is written. First boot reports it and exits 0, so the install
  starts and ``upgrade`` registers the hash right after;
* the service holds a **different** live hash answers ``setup_finished`` as before, and first boot
  still fails: the file and the registry disagree, ``upgrade`` will not touch an existing identity,
  and starting would give that service a token that authenticates nothing.

What the new answer discloses to a holder of the ``oaf_firstboot`` password: whether a service
**name** has a live identity -- in effect, which services the install runs, which the compose file
already says. It discloses no hash and no row, and the login still writes nothing after the finish.
Owner, grantee (``oaf_firstboot`` alone), configuration and volatility are 0002's, unchanged.
"""

from alembic import op

revision = "0006_upgrade_registers_tokens"
down_revision = "0005_runner_check_step"
branch_labels = None
depends_on = None

UPGRADE_REGISTER = "oaf.upgrade_register_service(text, text)"

DEFINERS: tuple[str, ...] = (
    """CREATE FUNCTION oaf.upgrade_register_service(p_service text, p_token_hash text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  held boolean;
  matches boolean;
BEGIN
  IF session_user <> 'oaf_maint' THEN
    RAISE EXCEPTION 'upgrade_register_service: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_service IS NULL OR p_service !~ '^[a-z][a-z0-9_-]{0,62}$'
     OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  -- M1's writer needs READ COMMITTED for its lock to serialise; the decision below needs the
  -- same, or a snapshot taken before a concurrent registration reads "absent" after it.
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'upgrade_register_service: needs READ COMMITTED' USING ERRCODE = '25000';
  END IF;
  -- The lock M1's writer takes, taken first, so the check and the write are one step.
  LOCK TABLE oaf.service_identities IN SHARE ROW EXCLUSIVE MODE;
  SELECT count(*) > 0, COALESCE(bool_or(s.token_hash = p_token_hash), false)
    INTO held, matches
    FROM oaf.service_identities AS s
   WHERE s.service = p_service
     AND (s.expires_at IS NULL OR s.expires_at > clock_timestamp());
  IF matches THEN
    RETURN 'already_registered';
  END IF;
  IF held THEN
    -- An existing identity is never replaced here: that is a rotation, and the operator's.
    RETURN 'kept';
  END IF;
  PERFORM oaf.register_service_identity(p_service, p_token_hash);
  RETURN 'registered';
END
$$""",
    # 0002's body, with the finished branch telling "no identity at all" from "another hash".
    """CREATE OR REPLACE FUNCTION oaf.first_boot_register_service(p_service text, p_token_hash text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  finished boolean;
  registered boolean;
  held boolean;
BEGIN
  IF session_user <> 'oaf_firstboot' THEN
    RAISE EXCEPTION 'first_boot_register_service: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_service IS NULL OR p_service !~ '^[a-z][a-z0-9_-]{0,62}$'
     OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  -- FOR UPDATE, and before the decision: serialises against the write that finishes setup
  -- (0002 has the reason).
  SELECT s.completed_at IS NOT NULL INTO finished
    FROM m17_setup.setup_state AS s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the install has no m17_setup.setup_state row; the migrations did not complete'
      USING ERRCODE = 'P0001';
  END IF;
  IF finished THEN
    -- Nothing is registered from here, whatever the answer.
    SELECT true INTO registered
      FROM oaf.service_identities AS s
     WHERE s.token_hash = p_token_hash
       AND s.service = p_service
       AND (s.expires_at IS NULL OR s.expires_at > clock_timestamp());
    IF COALESCE(registered, false) THEN
      RETURN 'already_registered';
    END IF;
    SELECT true INTO held
      FROM oaf.service_identities AS s
     WHERE s.service = p_service
       AND (s.expires_at IS NULL OR s.expires_at > clock_timestamp())
     LIMIT 1;
    IF COALESCE(held, false) THEN
      -- The service has an identity and this is not its hash: the file and the registry
      -- disagree, and nothing on this install will settle that without the operator.
      RETURN 'setup_finished';
    END IF;
    -- A service the install has never had: `oaf-admin upgrade` registers it, as oaf_maint.
    RETURN 'pending_upgrade';
  END IF;
  PERFORM oaf.register_service_identity(p_service, p_token_hash);
  RETURN 'registered';
END
$$""",
)

GRANTS = (
    # CREATE OR REPLACE keeps the first-boot writer's grants; the new definer starts from nothing.
    f"REVOKE EXECUTE ON FUNCTION {UPGRADE_REGISTER} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {UPGRADE_REGISTER} TO oaf_maint",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
