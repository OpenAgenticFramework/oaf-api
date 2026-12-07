# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The real M5 over planted connection rows, for M6's and M8's assignment suites
(OpenAgenticFramework#671 slice 1b).

M6's and M8's harnesses stand M5 in with a stub (``tests/m06/harness.py``, ``tests/m08/harness.py``)
for the reasons those files give. For ``M06AssignmentsSuite`` and ``M08AssignmentsSuite`` the rule
under test is M5's own -- ``check_usable`` with a target -- so these suites run over the real
``PostgresConnections``, on the same database and the same M1 as the module under test: a
connection's ``connection.use`` is M1's decision from the creator it records, and its assignment is
read from ``m05_tools.connection_assignments`` by M5.

What is planted is only what release 1 cannot write: the connection row (written as the cluster
administrator, with a vault handle that names no secret, because nothing here reads a value), the
creator M1 records for it, restricted rows behind release 1's ``CHECK`` (dropped in this test's
database only), and assignment rows.
"""

import uuid
from typing import Any

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretMeta, SecretValue
from oaf_kernel.contracts.m05_tools import ACTIONS as M05_KERNEL_ACTIONS
from oaf_kernel.ids import from_uuid, to_uuid

from oaf_api.m05_tools.service import PostgresConnections

__all__ = ["PlantedM5"]

RELEASE_1_CHECK = "connections_no_assignment_required_in_release_1"


class _NoSecrets:
    """M3's ``create_secret`` and ``delete_secret``, which nothing here calls."""

    async def create_secret(
        self, ctx: TenantContext, name: str, value: SecretValue, description: str | None = None
    ) -> SecretMeta:
        raise AssertionError("no secret is written here")

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None:
        raise AssertionError("no secret is deleted here")


class _Audit:
    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        raise AssertionError("nothing here writes an M5 audit entry")


class PlantedM5:
    def __init__(self, harness: Any) -> None:
        """``harness`` is M6's or M8's ``Real…Harness``: its engine, its cluster administrator and
        its real M1."""
        self._h = harness
        self._dropped = False
        harness.m01.registry.declare(
            [a for a in M05_KERNEL_ACTIONS if a.name.startswith("connection.")]
        )
        self.service = PostgresConnections(
            harness.engine,
            _NoSecrets(),  # type: ignore[arg-type]
            _Audit(),
            harness.m01.authorizer,
            scopes=harness.m01.credentials,
        )

    def add(
        self,
        ctx: TenantContext,
        *,
        name: str,
        restricted: bool,
        kind: str = "http_bearer",
        enters_box: bool = False,
    ) -> str:
        """A connection of ``ctx``'s tenant created by ``ctx``'s subject (M1 records the creator,
        so ``connection.use`` is theirs alone below admin)."""
        if restricted and not self._dropped:
            # Release 2 (slice 1c) has dropped it already; a release 1 schema still holds it.
            self._h.su.execute(
                f"ALTER TABLE m05_tools.connections DROP CONSTRAINT IF EXISTS {RELEASE_1_CHECK}"
            )
            self._dropped = True
        row_id = uuid.uuid4()
        tenant = to_uuid(ctx.tenant_id, "ten")
        self._h.su.execute(
            "INSERT INTO m05_tools.connections (id, tenant_id, name, kind, secret_id, settings, "
            "secret_hosts, enters_box, created_by, assignment_required) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                row_id,
                tenant,
                name,
                kind,
                uuid.uuid4(),
                '{"base_url": "https://api.planted.example"}',
                ["api.planted.example"],
                enters_box,
                ctx.actor.id,
                restricted,
            ),
        )
        connection_id = from_uuid(row_id, "conn")
        self._h.su.execute(
            "INSERT INTO m01_identity.resources (tenant_id, kind, id, created_by) "
            "VALUES (%s, 'connection', %s, %s)",
            (tenant, connection_id, ctx.actor.id),
        )
        return connection_id

    def assign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self._h.su.execute(
            "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
            "target_id, assigned_by) SELECT tenant_id, id, %s, %s, 'usr_planted' "
            "FROM m05_tools.connections WHERE id = %s ON CONFLICT DO NOTHING",
            (target_kind, target_id, to_uuid(connection_id, "conn")),
        )

    def unassign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self._h.su.execute(
            "DELETE FROM m05_tools.connection_assignments WHERE connection_id = %s "
            "AND target_kind = %s AND target_id = %s",
            (to_uuid(connection_id, "conn"), target_kind, target_id),
        )
