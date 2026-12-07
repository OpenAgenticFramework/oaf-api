# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The first-boot writer's two definers and its grants (oaf-api#133).

**What this is for.** `oaf-admin first-boot` runs unattended on a clean `docker compose up`: it
writes one service token per service, registers each hash, and prints the setup link. Both of those
writes were closed to every application role -- M1's service-identity writer is executable by
`oaf_maint` alone and `m17_setup.setup_state` grants only to `oaf_maint` -- and ADR 0010 point 7a
keeps `oaf_maint`'s password off the install's secrets volume. So no login that existed could do
first boot without either breaking that property or widening `oaf_owner`, whose login the glue's
SPEC keeps in the migrate step alone.

This adds the third option, ruled on oaf-api#133 (2026-11-05): a login whose **whole authority
stops working when setup is finished**.

**Both of its capabilities are gated here, in SQL.** That is the correction a review round forced,
and it is the point of the design rather than a detail: the first version granted this login M1's
`register_service_identity` **directly**, which is ungated -- so the holder of a leaked password
could register a hash of a token of their own choosing for `api` or `auth` on a **finished**
install and then authenticate to the internal listener as that service, with the legitimate token
still working beside it because registration keeps two hashes for the rotation overlap. The
property the ruling chose this login for was false while that grant existed. So the registration
goes through a wrapper of this module's own, refused once `setup_state.completed_at` is set, and
M1's function keeps exactly the grantees it had.

A gate in the command would be a comment: whatever holds the password can call either function
directly.

**What a leaked copy of this password can still do, stated exactly**, because "nothing at all" was
also too strong: it can **change its own password**, which any Postgres login may do, and that
locks the install's own first boot out of its two functions. That is denial of service against a
machine the holder already has the secrets volume of; it is not an escalation, it reads nothing and
it writes nothing. What it cannot do, once setup is finished, is register an identity or mint a
link.

**The registration gate holds the row lock, and that is not decoration.** `FOR UPDATE` before
reading `completed_at` is what makes this serialise against A34's completion write. Without it a
caller in a repeatable-read transaction whose snapshot predates the finish reads `completed_at IS
NULL` and registers afterwards -- the same hole as the direct grant, reopened through isolation
level rather than through a privilege. Found by the confirming round on the first version of this
wrapper.

**On a finished install it answers whether the hash it was given is already that service's**, which
is the one piece of state the command cannot otherwise learn. The command holds the token file and
cannot read `oaf.service_identities`, so without this answer it would have to treat "the file is
there" as "its hash is registered" -- and a run that created a file and then failed to register it
leaves exactly that file, so the next run would call the service fine and let the install start with
a credential that authenticates nothing. The answer discloses nothing: the caller supplied the hash.

**Both functions answer in words instead of raising for a state the install reaches normally.**
A finished install calls both again on every restart -- the one-shot runs every `up` -- so a
refusal would stop the installation starting. They write nothing in that state either way; the
difference is only that the command can say which case it is in. A **malformed** argument and an
**unadmitted caller** still raise, because neither is a state to report.

**The mint answers which of three things happened**, so the command can tell an operator the truth:
it minted, a usable link is already there, or setup is finished and this login mints nothing. A
boolean could not distinguish the last two, and the first version of this reported a finished
install as "a usable link already exists" and pointed the operator at `setup-link` -- which after
the finish prints a **recovery** link.

**It mints only a `first_run` token.** The purpose is written here and is not an argument, so this
login cannot ask for a `recovery` link whatever it passes; and one timestamp is read for both the
creation and the expiry, so the lifetime is exactly the contract's 24 hours rather than two clock
readings apart.

**What it deliberately does not check.** Whether a user already exists: that lives in M1's own
schema, which no definer of this module may read (ADR 0010 point 2) -- and the data-access lint
refuses even the name of another module's schema in this file. It does not need to:
`createFirstAdmin` is refused once any user exists, so a link minted while setup is open but the
first admin already exists can only record an origin, and setup is still open at that point by
definition.
"""

from alembic import op

revision = "0002_first_boot_writer"
down_revision = "0001_setup"
branch_labels = None
depends_on = None

WRITER = "oaf_firstboot"

DEFINERS: tuple[str, ...] = (
    # Mint a first-run setup link, while setup is open and no live link exists. The UPDATE is
    # itself the gate: both conditions are in its WHERE, so there is no window between deciding
    # and writing. The three answers are what the command reports, and `setup_finished` is a
    # different fact from `link_live` -- on a finished install this login mints nothing at all.
    """CREATE FUNCTION oaf.create_first_run_setup_token(p_token_hash text)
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
$$""",
    # Register a service identity, while setup is open. A wrapper over M1's writer and not a
    # second copy of it: the rotation overlap, the refusal of a hash another service holds and the
    # one-service-one-secret rule stay in the one place that implements them, and this adds the
    # one condition that makes the capability safe to hand to a login whose password lives on the
    # install's volume. It runs as its owner, which holds M1's function by owning it, so no
    # application role and no other login gains anything from this existing.
    # It **answers** rather than raising when setup is finished, and that is not a softening of
    # the gate -- it writes exactly as little either way. It is what the restart path needs: the
    # install runs first boot as a one-shot that every service waits on, so on a finished
    # installation this is called again on every `docker compose up`, with every token file
    # already there and nothing to register. A refusal there would end the one-shot non-zero and
    # the whole installation would stop starting. So the command is told which case it is in: it
    # reports that nothing was registered, and refuses only when a token file had to be
    # **created** -- a service added to a running install, whose hash no credential on the volume
    # can register, so it would answer 401 silently if this said nothing.
    """CREATE FUNCTION oaf.first_boot_register_service(p_service text, p_token_hash text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  finished boolean;
  registered boolean;
BEGIN
  IF session_user <> 'oaf_firstboot' THEN
    RAISE EXCEPTION 'first_boot_register_service: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_service IS NULL OR p_service !~ '^[a-z][a-z0-9_-]{0,62}$'
     OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  -- FOR UPDATE, and before the decision: the gate has to serialise against the write that
  -- finishes setup (A34 stamps completed_at under the same row lock). Without it a transaction
  -- holding a snapshot taken before the finish reads `completed_at IS NULL`, and registers after
  -- it -- which is the whole hole this function exists to close, reopened by isolation level
  -- rather than by a grant. The lock makes the two writes order.
  SELECT s.completed_at IS NOT NULL INTO finished
    FROM m17_setup.setup_state AS s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the install has no m17_setup.setup_state row; the migrations did not complete'
      USING ERRCODE = 'P0001';
  END IF;
  IF finished THEN
    -- Nothing is registered from here. But the caller cannot read oaf.service_identities, so
    -- without an answer it would have to infer registration from the token file existing -- and
    -- a run that created a file and then failed here leaves exactly that file, so the next run
    -- would report the service as fine. So say which: the hash it passed is this service's live
    -- one, or it is not registered at all and only the operator can fix it. This tells the
    -- caller nothing it does not already hold, since it supplied the hash.
    SELECT true INTO registered
      FROM oaf.service_identities AS s
     WHERE s.token_hash = p_token_hash
       AND s.service = p_service
       AND (s.expires_at IS NULL OR s.expires_at > clock_timestamp());
    IF COALESCE(registered, false) THEN
      RETURN 'already_registered';
    END IF;
    RETURN 'setup_finished';
  END IF;
  PERFORM oaf.register_service_identity(p_service, p_token_hash);
  RETURN 'registered';
END
$$""",
)

SIGNATURES = (
    "oaf.create_first_run_setup_token(text)",
    "oaf.first_boot_register_service(text, text)",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # USAGE on the authority schema is what Postgres requires to reach a function in it at all; it
    # carries no privilege on any object there (oaf-api#186). This login is granted nothing on any
    # schema of any module, this one included: it cannot read or write a single table anywhere.
    f"GRANT USAGE ON SCHEMA oaf TO {WRITER}",
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO {WRITER}" for sig in SIGNATURES),
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
