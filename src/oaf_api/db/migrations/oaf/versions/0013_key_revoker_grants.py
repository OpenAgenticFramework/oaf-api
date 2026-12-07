# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What A130's and A133's owners need of the authority schema (oaf-api#16).

* ``oaf_key_revoker`` owns A130 ``oaf.revoke_api_key(uuid)``. Its body takes the caller's tenant,
  credential kind, subject and credential id from this schema's readers and never from an argument,
  so it needs ``USAGE`` here and ``EXECUTE`` on those four -- and nothing else here. Its table
  privileges are column grants made by M1's ``0013_keys_and_operator``, beside the definer they
  exist for.
* ``oaf_auth_settings_writer`` owns A133 ``oaf.write_signup_policy``, which refuses a non-operator
  from inside its own body by asking A46. A46 is created by **M1's** chain, so that one ``EXECUTE``
  is granted there; what it needs here is ``USAGE`` alone.

**Each ``EXECUTE`` is granted in the chain that creates its function**, for the reason
``0009_egress_writer_grants`` and ``0010_profile_grants`` give: a pin's ``executable_by`` is
compared exactly at every module's pass of the guard, and these four readers are pinned to this
chain's baseline. Granting them from M1's chain instead fails **this** chain's own pass on the way
through -- measured on oaf-api#16, where the four grants were written into M1's ``0013`` first and
the guard reported all four after this chain's pass. ``granted_later`` is not the way out of it
either: it is required to name a later revision of the **same** chain, and
``tests/db/test_manifest.py`` asserts exactly that, because a cross-chain exemption would excuse a
grant at passes where it is genuinely owed.

The schema name of M1's module is deliberately not spelled out above: the data-access lint reads a
module schema named in prose as a cross-schema reference and refuses it, which is correct of it.

**The number.** This was ``0012`` until oaf-api#138 landed ``0012_delegation_credentials`` with the
same parent, which left this chain with two heads both numbered ``0012``. Renumbered rather than
re-parented under the old name, which is the opposite of the call made for M1's ``0013``: there, a
merged migration's docstring named ``0013`` and renumbering would have made that prose wrong, so the
ordinal was allowed out of order. Here nothing merged names this file, and two files sharing an
ordinal is worse than one sitting after a higher number.

Neither grant widens a role's reach: both roles are ``NOLOGIN`` and ``NOBYPASSRLS``, and all four
functions answer only about the caller's own credential.
"""

from alembic import op

from oaf_api.db.guard.manifest import KEY_REVOKER, MINTING, SETTINGS_WRITER

revision = "0013_key_revoker_grants"
down_revision = "0012_delegation_credentials"
branch_labels = None
depends_on = None

# At module level, as every migration here keeps its statements: the guard's attribution test
# reads the SQL constants of the module, and a statement built inside ``upgrade`` is one it
# cannot see.
GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {KEY_REVOKER}, {SETTINGS_WRITER}",
    "GRANT EXECUTE ON FUNCTION oaf.current_tenant(), oaf.current_credential_kind(), "
    f"oaf.current_subject(), oaf.current_credential_id() TO {KEY_REVOKER}",
    # ``oaf_minting`` for A94, and the reason is the wall rather than the body.
    #
    # A94 reads and writes ``api_keys``, whose ``tenant_wall`` policy is
    # ``USING (tenant_id = (SELECT oaf.current_tenant()))`` with a matching ``WITH CHECK``. A
    # policy is evaluated **as the table's reader** -- here the definer's owner -- and
    # ``oaf_minting`` is deliberately ``NOBYPASSRLS``, so it is the one that has to be able to call
    # the policy's function. Without this, rotation fails with *permission denied for function
    # current_tenant* raised from inside the policy, not from the body.
    #
    # Measured on oaf-api#16, and it settles something the ruling on that issue left as an
    # argument: the wall really is what confines this definer. The coverage guard had accepted A94
    # for two full runs while calling it was impossible, because the guard compares a definer's
    # owner, body, grants and volatility and never executes one. A green guard is not a working
    # definer.
    f"GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO {MINTING}",
    # ...and ``oaf.current_credential_kind()``, because oaf-api#239's
    # ``0014_no_delegation_walls`` rewrote ``tenant_wall`` on M1's eight walled tables --
    # ``api_keys`` among them -- to
    #
    #   tenant_id = (SELECT oaf.current_tenant())
    #   AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'
    #
    # so the policy now calls **two** functions and the owner must be able to call both. That
    # migration grants no EXECUTE to anyone, and nothing on `main` noticed: A94 is the first
    # definer owned by a NOBYPASSRLS role that reads one of those tables, so the interaction
    # appears only once both land. The rule is the general one, stated here because it has now
    # cost two rounds in one branch: **a definer whose owner does not bypass RLS needs EXECUTE on
    # every function its table's policies call, and that set changes when somebody rewrites a
    # policy.**
    f"GRANT EXECUTE ON FUNCTION oaf.current_credential_kind() TO {MINTING}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
