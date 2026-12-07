# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3: the ``provider_key`` purpose, so M4's door has somewhere to write (oaf-api#188).

The provider-key door (contract M03 section 2, *the M4 door*; OpenAgenticFramework#186, ruled
2026-11-03 (run-ahead)) stores a provider's key as a secret of purpose ``provider_key`` with
``bound_ref`` set to the ``prv_`` id. Two CHECK constraints on ``m03_vault.secrets`` refuse that row
today, and both have to move before any service code can write one:

* ``secrets_purpose_check`` is ``purpose = ANY (ARRAY['general', 'webhook_signing'])``, so
  ``provider_key`` is not a value the column admits at all.
* ``secrets_check`` is ``(purpose = 'webhook_signing') = (bound_ref IS NOT NULL)``. It is an
  equality on **one** purpose, so it does two things at once: it requires a ``bound_ref`` for
  ``webhook_signing`` and it *forbids* one for every other purpose. A ``provider_key`` row needs
  one, so the rule becomes "``webhook_signing`` or ``provider_key`` requires a ``bound_ref``, and
  nothing else may carry one" rather than a widening that lets a ``general`` secret acquire a
  binding it has no meaning for.

Both constraint names were read from a migrated database (``pg_constraint`` on
``m03_vault.secrets``) rather than assumed from Postgres's naming rules, because dropping a
constraint by a guessed name is a migration that fails on the cluster and not in review.

**Nothing is re-pinned.** The coverage guard pins roles and definers
(``src/oaf_api/db/guard/manifest.py``), not CHECK constraints, and this migration creates no
definer, no table and no role. Confirmed by grep: the manifest names no ``pg_constraint`` and no
CHECK.

**No data migration on the way up.** No row can have ``purpose = 'provider_key'`` before this runs,
because the constraint refused it, so there is nothing to backfill.

**The downgrade refuses rather than deletes.** Once this has been live, those rows are live provider
credentials, so a rollback that cleared them to satisfy the narrower constraint would destroy them
and leave M4's provider rows pointing at secrets that no longer exist — a routine rollback with an
irreversible side effect, and silent. It raises instead and names the count, so an operator who
really means to go back deletes the providers through M4 first and then downgrades.
"""

from alembic import op

revision = "0006_provider_key_purpose"
down_revision = "0005_vault_reads"
branch_labels = None
depends_on = None

#: The purposes the column admits after this migration.
_PURPOSES = ("general", "webhook_signing", "provider_key")

#: The purposes that require a ``bound_ref``, and the only ones that may carry one.
_BOUND = ("webhook_signing", "provider_key")


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def upgrade() -> None:
    op.execute("ALTER TABLE m03_vault.secrets DROP CONSTRAINT secrets_purpose_check")
    op.execute(
        "ALTER TABLE m03_vault.secrets ADD CONSTRAINT secrets_purpose_check "
        f"CHECK (purpose IN ({_in(_PURPOSES)}))"
    )
    op.execute("ALTER TABLE m03_vault.secrets DROP CONSTRAINT secrets_check")
    op.execute(
        "ALTER TABLE m03_vault.secrets ADD CONSTRAINT secrets_check "
        f"CHECK ((purpose IN ({_in(_BOUND)})) = (bound_ref IS NOT NULL))"
    )


def downgrade() -> None:
    # Fail closed rather than delete: see the module docstring. A provider-key row cannot survive
    # the narrower constraints, and it is a live credential, so the operator decides -- not this
    # migration, which would do it silently as part of something they asked for for another reason.
    remaining = (
        op.get_bind()
        .exec_driver_sql("SELECT count(*) FROM m03_vault.secrets WHERE purpose = 'provider_key'")
        .scalar()
    )
    if remaining:
        raise RuntimeError(
            f"{remaining} provider_key secret(s) exist; downgrading would delete live provider "
            "credentials. Delete those providers through M4 first, then downgrade."
        )
    op.execute("ALTER TABLE m03_vault.secrets DROP CONSTRAINT secrets_check")
    op.execute(
        "ALTER TABLE m03_vault.secrets ADD CONSTRAINT secrets_check "
        "CHECK ((purpose = 'webhook_signing') = (bound_ref IS NOT NULL))"
    )
    op.execute("ALTER TABLE m03_vault.secrets DROP CONSTRAINT secrets_purpose_check")
    op.execute(
        "ALTER TABLE m03_vault.secrets ADD CONSTRAINT secrets_purpose_check "
        "CHECK (purpose IN ('general', 'webhook_signing'))"
    )
