# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.register_service_identity(text, text)``: the one writer of ``oaf.service_identities``.

ADR 0020 point 3; contract M01 section 2 (``SetupHooks.register_service_identity``) and the
operations table, whose callers are M17 and the M17 operator command; M17 section 2b
(``oaf-admin first-boot`` "generates one service token per service and registers each hash").
Before this revision the table had a reader, ``oaf.verify_service_token(text)``, and no writer, so
a real install admitted no service token at all (oaf-api#154).

**Who may call it: ``oaf_maint`` alone.** ``EXECUTE`` is revoked from ``PUBLIC`` and granted to
the maintenance role and nobody else. In particular **not** to ``oaf_app``: the public API runs as
``oaf_app``, so a grant there would let code execution inside the API register a token of its own
choosing and then call the internal listener as any service, with every later check passing
honestly. ``oaf_maint`` is the operator-held login of ADR 0010 point 7a: its password is printed
once at bootstrap and never written to the secrets volume, no service can read it, and M17 section
2b has every operator command take it at run time. That makes the refusal a property of the
database, not of application code a different path could skip. No application role holds any
privilege on the table either (0001 grants none), so the definer is the only way in for them.

The definer is owned by ``oaf_owner``, which owns the table, and is executable only by a role that
is not an application role, so ADR 0014 point 4's allowlist (definers executable by an application
role, or owned by a role other than ``oaf_owner``) does not cover it; the guard pins it anyway, by
signature, body, owner, ``proconfig``, volatility and grant, so a later change that widens the
grant fails the ``guard`` job. ``oaf.purge_tenant_authority_rows(uuid)`` (A45) has the same shape.

**What registering means** (the decision oaf-api#154 asked for). The table has no unique constraint
on ``service``, and the contract says "two valid hashes during the overlap", so a registration
**adds** a row and then keeps **at most two** for that service: the one just registered and the
newest live one before it. Anything older, and any expired row of that service, is deleted, so it
is refused at once. This is the kernel fake's behaviour (``del hashes[:-2]``). Consequences:

* Registering a hash the service already holds is a no-op: a retried call changes nothing.
* A hash held by another service, or one of this service's rows that has expired, is refused with
  one message that names neither the hash nor the other service. A hash is never moved.
* The definer does not decide *when* to register. Never rewriting a token that a running reader
  holds is the caller's rule (oaf-api#133, the comments on oaf-api#154).

``created_at`` is written from ``clock_timestamp()``, not the transaction's ``now()``, so two
registrations in one transaction still order. ``LOCK TABLE ... IN SHARE ROW EXCLUSIVE MODE``
serialises registrations, so two at once cannot leave three rows. It does not conflict with the
``ACCESS SHARE`` lock a ``SELECT`` takes, so ``oaf.verify_service_token`` is never blocked by it.
It serialises only under ``READ COMMITTED``, where each statement after the lock takes a fresh
snapshot; under ``REPEATABLE READ`` the snapshot predates the lock and a waiter would miss the row
the previous holder committed, so the definer refuses any other isolation level.

The service name is checked against the bare-name shape of ADR 0020 point 3 (ruled 2026-10-31:
``api``, ``auth``, ``worker``, ``runner``, ``orchestrator``, ...) and the hash against the table's
own check, lower-case hex sha256 of the token's UTF-8 bytes, which is exactly what
``oaf.verify_service_token`` computes. Errors carry no argument value.

The definer is spelled out rather than built from constants: the guard reads its body from this
file's string literals.
"""

from alembic import op

revision = "0007_register_service_identity"
down_revision = "0006_tenancy_current_grants"
branch_labels = None
depends_on = None

REGISTER = "oaf.register_service_identity(text, text)"

DEFINERS = (
    """CREATE FUNCTION oaf.register_service_identity(p_service text, p_token_hash text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  holder text;
  holder_live boolean;
  new_id uuid;
BEGIN
  IF p_service IS NULL OR p_service !~ '^[a-z][a-z0-9_-]{0,62}$' THEN
    RAISE EXCEPTION 'register_service_identity: not a service name' USING ERRCODE = '22023';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'register_service_identity: not a token hash' USING ERRCODE = '22023';
  END IF;
  -- The lock serialises registrations only if the statements after it see what the previous
  -- holder committed, which READ COMMITTED gives and a snapshot taken before the lock does not.
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'register_service_identity: needs READ COMMITTED' USING ERRCODE = '25000';
  END IF;
  LOCK TABLE oaf.service_identities IN SHARE ROW EXCLUSIVE MODE;
  SELECT s.service, (s.expires_at IS NULL OR s.expires_at > now())
    INTO holder, holder_live
    FROM oaf.service_identities s
   WHERE s.token_hash = p_token_hash;
  IF FOUND THEN
    IF holder = p_service AND holder_live THEN
      RETURN;
    END IF;
    RAISE EXCEPTION 'register_service_identity: refused' USING ERRCODE = '42501';
  END IF;
  INSERT INTO oaf.service_identities (service, token_hash, created_at)
  VALUES (p_service, p_token_hash, clock_timestamp())
  RETURNING id INTO new_id;
  DELETE FROM oaf.service_identities s
   WHERE s.service = p_service
     AND s.id <> new_id
     AND s.id IS DISTINCT FROM (
       SELECT k.id
         FROM oaf.service_identities k
        WHERE k.service = p_service
          AND k.id <> new_id
          AND (k.expires_at IS NULL OR k.expires_at > now())
        ORDER BY k.created_at DESC, k.id DESC
        LIMIT 1
     );
END
$$""",
)

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {REGISTER} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {REGISTER} TO oaf_maint",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
