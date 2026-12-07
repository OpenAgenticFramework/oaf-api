# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``USAGE`` on the authority schema for the installation-secret reader (oaf-api#226).

``oaf_installation_secret_reader`` owns M3's A142 ``oaf.is_sign_in_provider_secret(uuid, text)``,
whose body asks ``oaf.current_credential_is_operator()`` (A46) before it reads anything (contract
M03 section 1: the owner holds "``EXECUTE`` on ``oaf.current_credential_is_operator()``, for A142").
A definer runs its body as its owner, so the owner is what has to be able to call A46, and calling
a function in a schema needs ``USAGE`` on that schema. Until now this role needed none here: its
two functions live in ``oaf`` but their bodies read only M3's own schema (the guard's own comment on
owners and schema ``USAGE`` says so), and A142 is the first body of its that calls into ``oaf``.

**The ``EXECUTE`` on A46 is not here**: M1 creates A46 and the ``oaf`` chain runs before M1, so it
is granted by M1's ``0018_sign_in_provider``, in the chain that creates the function, as
``oaf/0009_egress_writer_grants`` sets out. The ``USAGE`` goes with the earlier of the two chains,
because ``EXECUTE`` in a schema a role cannot enter is dead letter (oaf-api#186).

It widens nothing. The role is ``NOLOGIN`` and ``NOBYPASSRLS``; ``USAGE`` lets it look objects up
in ``oaf`` and every object there carries its own grant, of which it holds only A46's ``EXECUTE``
and owns its own three functions.
"""

from alembic import op

from oaf_api.db.guard.manifest import SECRET_READER

revision = "0015_sign_in_check_usage"
down_revision = "0014_reset_link_grants"
branch_labels = None
depends_on = None

# At module level, as every migration here keeps its statements: the guard's attribution test
# reads the SQL constants of the module, and a statement built inside ``upgrade`` is one it
# cannot see.
GRANTS = (f"GRANT USAGE ON SCHEMA oaf TO {SECRET_READER}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
