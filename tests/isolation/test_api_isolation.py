# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every ``GET`` of the public document, called as A, scanned for anything belonging to B.

Generated from ``openapi/v1.json`` — the same text the API serves — so an operation added to the
document is exercised without anybody remembering to add it here, and the count is reconciled
against the document so an operation that is silently skipped fails the suite.

**What this proves today, and what it does not.** The two numbers this file asserts are the ones
at the end of ``test_the_document_has_the_operations_this_suite_believes_it_has``, computed from
the regenerated document and never added up by hand; the walk below is module by module and is
not a second count of them. Six operations are phase 1's own: two public, one serving the
document, two served by other processes, and the operator's vault status, which M01's
``require_operator``
refuses to both of this sweep's callers because neither is the installation operator. Five are
M2's (oaf-api#123): ``getCurrentTenant`` and ``listBuyerTenants`` read the caller's own workspace
and its children,
``listWorkspacesForOperator`` is the operator's, and two take a tenant-scoped id --
``getBuyerTenant`` and ``getTenantExport``. Seven are M1's member routes (oaf-api#181):
``listRoles``, ``listTeams``, ``listInvitations`` and ``getTenantAuthPolicy`` read the caller's own
tenant, and three take a tenant-scoped id -- ``getTeam``, ``listMembers`` (its ``team_id``
filter) and ``getResourceAccess``. Two are the signed-in user's own (oaf-api#131):
``getCurrentUser`` and ``listMyMemberships`` take no id at all -- the user is the session -- and
answer an API key ``auth.credential_kind_not_accepted``. Six are M4's (oaf-api#17):
``listProviders``, ``listModels``, ``getModelDefaults`` and ``getSpendLimits`` read the caller's
own tenant, and two take a tenant-scoped id -- ``getProvider`` and ``listProviderModels``. The
seven that take one are asserted one by one below: the other tenant's real id must be answered
exactly as an id that names nothing, so the answer is not an existence oracle.
``test_every_get_that_takes_a_tenant_scoped_id_has_its_own_test`` fails the day another such
``GET`` lands without one. ``test_negative_controls`` plants a route that reads
across the wall and this scanner catches it, so a clean scan is a measurement. The isolation
measured at the SQL layer is in ``test_db_layer``.
"""

import json
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.contracts.m06_agents import (
    AgentConfiguration,
    FrozenAgent,
    ModelChoice,
    ModelSettings,
)
from oaf_kernel.contracts.m08_workflows import FrozenWorkflow, WorkflowSettings
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.openapi_document import checked_in_text
from oaf_api.settings import Settings
from tests.dbsupport import TEST_GENERATION
from tests.isolation.conftest import Tenant, World

# Parameters whose name looks like an id but does not name a tenant's resource, keyed by
# ``(operationId, parameter name)``. Scoped to the operation on purpose: exempting the *name*
# ``key_id`` everywhere would also exempt a tenant API-key route that happened to use it, which
# would then get no victim substitution and no entry in the tripwire — a silent hole behind a list
# that reads as a careful exception. Adding a row here is a deliberate act with a reason beside it.
INSTALLATION_SCOPED_ID_PARAMETERS = frozenset(
    {
        # The installation's master key (`mk-` + 12 hex), not any tenant's.
        ("downloadSealedMasterKeyBackup", "key_id"),
        ("destroyRetiredMasterKey", "key_id"),
        # One operator command run (`mnt_` + 32 hex), which belongs to the installation and to no
        # tenant: M17's maintenance records carry no tenant column (oaf-api#18). The definer
        # behind it refuses anyone but the installation operator, which is asserted in
        # tests/db/test_m17_definers.py and tests/m17/test_routes.py.
        ("getMaintenanceRecord", "record_id"),
        # ``getTool`` and ``getToolVersion``'s ``tool_id`` left this set with oaf-api#44: a tool id
        # can now name a tenant's MCP import (m05_tools.tenant_tool_versions), so each has its own
        # test in TENANT_SCOPED_ID_GETS.
        # An installation-scope extension package (oaf-api#41; ADR 0006 rule 8): a row of
        # m05_tools.installation_packages, which has no tenant column. Phase 3 installs nothing in
        # tenant scope (P3S-3), so no tenant's package exists to name.
        ("getExtensionPackage", "package_id"),
        # An API catalogue entry (OpenAgenticFramework#598): a row of m05_tools.api_catalogue,
        # which has no tenant column; the answer carries only the caller's own workspace's
        # setting and imports, read behind the wall.
        ("getApiCatalogueEntry", "slug"),
        # A starter the platform ships (oaf-api#92).
        ("getStarter", "slug"),
    }
)


# ``GET``s the gateway **forwards to another process**, whose id parameter names a row this
# repository has no table for. Scoped to the operation, like the set above, and for a reason that
# is this suite's own stated principle rather than a new one: ``app_for`` already records that "the
# isolation of what those two processes serve belongs to the suites of the processes that serve
# them".
#
# ``getRun``, ``listRuns`` and ``listRunEvents`` are served by ``oaf-orchestrator`` (ruling R11,
# the thin slice's S3). ``getRun`` and ``listRunEvents`` carry ``{run_id}`` in the path;
# ``listRuns`` carries ``agent_id``, ``workflow_id``, ``trigger_id`` and ``parent_run_id`` as
# query filters,
# which this suite counts as id parameters for exactly the right reason -- a filter is a way of
# naming somebody else's row.
#
# A run is emphatically **tenant-scoped** -- which is why none of them is in
# ``INSTALLATION_SCOPED_ID_PARAMETERS``, where it would be a false statement -- but there is no
# ``runs`` table in this release and no way to create "the other tenant's run" to name. What this
# process decides is which credential it resolves and forwards; what a run id reaches is decided
# wholly by the orchestrator, and is asserted by **its** suite (oaf-orchestrator#21, S6).
#
# ``listRuns``' ``agent_id`` is the one that could be named here, since agents are this
# repository's -- and it is still the orchestrator that decides what it selects, because the rows
# being filtered are its own.
#
# So the per-operation obligation is waived here and owned there. The generic sweep still calls
# both naming the victim and still scans the answers, which with the forwards off is a 404 -- the
# weaker check, honestly labelled, rather than a test that looks like the strong one.
#
# The rest of M09 section 3's phase 2 reads (oaf-api#32) are the same case for the same reason:
# ``listRunSteps``, ``listRunInputs``, ``streamRunEvents`` and ``getOperation`` carry ``{run_id}``,
# ``getPendingAction`` an ``{action_id}`` and ``listPendingActions`` a ``run_id`` filter, all
# naming rows of ``m09_orchestrator`` that this repository has no table for. Their isolation is
# oaf-orchestrator's suite's (oaf-orchestrator#1, #3).
#
# ``listRunOperations`` (oaf-api#570) is the same case again, and its row is the one a resuming
# box needs: it carries ``{run_id}`` and lists rows of ``m09_orchestrator``, which this repository
# has no table for. Owned by oaf-orchestrator's suite:
# ``test_another_tenants_run_credential_reads_nothing`` (``tests/db/test_ledger.py``,
# oaf-orchestrator#133) forges a run credential of another tenant naming this run and asserts the
# list answers ``run.not_found`` -- the wall, not an empty page, which is what it answered before
# the run was checked for existence. ``test_another_runs_rows_are_not_listed``
# (oaf-orchestrator#132) covers the other-run and person cases in the same file.
#
# M11's three trigger reads (oaf-api#32, P2-G5) are the same case: ``getTrigger`` and
# ``listTriggerFirings`` carry ``{trigger_id}`` and ``listTriggers`` a ``target_id`` filter, all
# naming rows of ``m11_triggers``, which ``oaf-triggers`` creates and serves and this process has
# no table or service for. What a trigger id reaches is decided there, and asserted by **its**
# suite: ``test_another_tenants_trigger_answers_not_found_everywhere`` (oaf-triggers
# ``tests/db/test_admin.py``, oaf-triggers#17) names another tenant's real trigger in
# ``get_trigger`` and ``list_trigger_firings`` (``trigger.not_found``, as a missing one) and lists
# none of it in ``list_triggers``.
FORWARDED_TENANT_SCOPED_ID_GETS = frozenset(
    {
        "getRun",
        "listRuns",
        "listRunEvents",
        "listRunSteps",
        "listRunInputs",
        "streamRunEvents",
        "getOperation",
        "listRunOperations",
        "getPendingAction",
        "listPendingActions",
        "getTrigger",
        "listTriggers",
        "listTriggerFirings",
    }
)


@dataclass(frozen=True)
class Operation:
    """One operation of the document, as this suite drives it."""

    operation_id: str
    method: str
    template: str
    parameters: tuple[Mapping[str, Any], ...]

    @property
    def id_parameters(self) -> tuple[str, ...]:
        """The parameters that name something by id, the installation's own excepted."""
        return tuple(
            str(p["name"])
            for p in self.parameters
            if (str(p["name"]) == "id" or str(p["name"]).endswith("_id"))
            and (self.operation_id, str(p["name"])) not in INSTALLATION_SCOPED_ID_PARAMETERS
        )


def document() -> Mapping[str, Any]:
    """The checked-in document, read through the same helper the API serves it with."""
    return json.loads(checked_in_text("v1"))


_VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")


def _merged_parameters(item: Mapping[str, Any], op: Mapping[str, Any]) -> tuple[Any, ...]:
    """An operation's parameters, including the ones declared once on the path item.

    OpenAPI lets a path item declare parameters that every operation under it inherits, and an
    operation override one by matching ``name`` and ``in``. Reading only the operation's own list
    is how a parameter can be added to a route without this suite's tripwire or its substitution
    ever seeing it: the operation count would not change and ``id_parameters`` would stay empty.
    """
    merged: dict[tuple[str, str], Any] = {}
    for parameter in item.get("parameters", ()):
        merged[(str(parameter["name"]), str(parameter.get("in", "query")))] = parameter
    for parameter in op.get("parameters", ()):
        merged[(str(parameter["name"]), str(parameter.get("in", "query")))] = parameter
    return tuple(merged.values())


def operations(method: str = "get") -> list[Operation]:
    out: list[Operation] = []
    for template, item in sorted(document()["paths"].items()):
        for verb, op in item.items():
            if verb != method:
                continue
            out.append(
                Operation(
                    operation_id=str(op["operationId"]),
                    method=verb,
                    template=template,
                    parameters=_merged_parameters(item, op),
                )
            )
    return out


@dataclass(frozen=True)
class Call:
    """One request to make: the path, the query arguments, and what was named in each."""

    path: str
    query: dict[str, str]
    named: dict[str, str]


def name_in_every_id_parameter(operation: Operation, victim: Tenant) -> Call:
    """The operation's request with every id parameter filled with one of ``victim``'s own ids.

    This is the ask of the ticket — call A's doors naming B's things. An id in the path is
    substituted into it; an id declared as a query, header or cookie parameter is sent as a query
    argument, because the substitution would otherwise drop it silently and the call would name
    nothing while looking as though it had.

    Today it substitutes nothing, because no ``GET`` of the document carries a tenant-scoped id. It
    is still the code path every call below goes through, and
    ``test_the_substitution_names_the_victim_in_every_id`` drives it against a synthetic operation,
    so it is right on the day a route needs it rather than written then.
    """
    path = operation.template
    query: dict[str, str] = {}
    named: dict[str, str] = {}
    by_name = {str(p["name"]): p for p in operation.parameters}
    for index, name in enumerate(operation.id_parameters):
        value = victim.ids[index % len(victim.ids)]
        named[name] = value
        placeholder = "{" + name + "}"
        if placeholder in path:
            path = path.replace(placeholder, value)
        else:
            where = str(by_name.get(name, {}).get("in", "query"))
            # Only a query parameter can be addressed by this helper. A header or cookie id would
            # otherwise be sent as a query argument: the route would receive nothing while
            # ``Call.named`` claimed the victim had been named, which is worse than not supporting
            # it. So it fails here, naming the operation and the location to add support for.
            assert where == "query", (
                f"{operation.operation_id}: parameter {name!r} is in {where!r}, which this "
                "helper cannot address; add support for it rather than naming nothing"
            )
            query[name] = value
    # Whatever is left in the template is a parameter that names no tenant — a provider name, say.
    for parameter in operation.parameters:
        placeholder = "{" + str(parameter["name"]) + "}"
        if placeholder in path:
            enum = parameter.get("schema", {}).get("enum")
            path = path.replace(placeholder, str(enum[0]) if enum else "placeholder")
    assert "{" not in path, (operation.operation_id, path)
    return Call(path=path, query=query, named=named)


def app_for(world: World) -> FastAPI:
    """The real application over this suite's database.

    ``forwards=False``: ``/v1/auth/…`` is served by ``oaf-auth`` and the egress allowlist by
    ``oaf-runner``, neither of which runs here, and the gateway forwards over real HTTP. With the
    forwards off those paths answer 404, which the ticket counts as a clean answer; the isolation
    of what those two processes serve belongs to the suites of the processes that serve them.

    No ``tenancy``: ``create_app`` builds the real ``PostgresTenancy`` itself (oaf-api#123), and
    that is the M2 this suite must measure. It admits credentials by the tenant's own
    ``m02_tenancy.tenants`` row, which the seeding plants, and it serves M2's routes, whose
    isolation is the question here. The M1 harness's ``StubTenancy`` answers only the two reads M1
    makes, so injecting it would make every M2 route an ``AttributeError`` -- and a stub extended
    to answer them would put a fake's isolation under test instead of the module's.
    """
    return create_app(
        Settings(
            env="dev",
            database_url=SecretStr(world.install.url("oaf_app", world.database)),
            rate_limit_per_address=10_000,
            rate_limit_per_api_key=10_000,
            rate_limit_per_tenant=10_000,
        ),
        forwards=False,
    )


def _scannable(reply: httpx.Response) -> str:
    """One answer as text: its body, then every header, so neither place is scanned alone."""
    headers = "\n".join(f"{name}: {value}" for name, value in reply.headers.items())
    return f"{reply.text}\n{headers}"


@dataclass
class Reply:
    """One answer, flattened to the text this suite scans."""

    operation_id: str
    credential: str
    status: int
    text: str

    def carries(self, values: Mapping[str, str]) -> list[str]:
        """The **labels** of the values this answer carries, never the values themselves.

        One of them is a secret value, and the caller puts this list in an assertion message that
        pytest prints on failure, so a value must not be able to reach it (rules 6).
        """
        return sorted(label for label, value in values.items() if value and value in self.text)


# What each ``GET`` of the phase 1 document answers a live, admitted credential of a tenant that
# is not the installation operator. Checked in per operation because the alternative — "any
# refusal counts" — is satisfied by a blanket 401: if the resolver stopped admitting either
# credential, every protected call would answer 401, the leak scan would find nothing in an error
# body, and the suite would be green while testing nothing at all.
#
#   getHealth, getOpenApiDocument      200  public; served in this process
#   getVaultStatus                     403  admitted, then refused by require_operator (Task 22)
#   getMasterKeyRotation               403  the same operator check (oaf-api#119)
#   getSignInOptions, handleProviderCallback,
#   getTwoFactorStatus,
#   getEgressAllowlist                 404  served by oaf-auth and oaf-runner; forwards are off
#   getInboundEmailSettings            404  served by oaf-triggers behind the operator check;
#                                           forwards are off (oaf-api#544)
#   listRuns, getRun, listRunEvents    404  served by oaf-orchestrator; forwards are off. getRun
#                                           and listRunEvents are the two whose per-operation
#                                           assertion is owned by that repository's suite
#                                           (FORWARDED_TENANT_SCOPED_ID_GETS)
#   listAgents                         200  the caller's own agents, behind the wall: the planted
#                                           agent of this tenant and never the other's
#   getAgent                           404  agent.not_found: its agent_id named the victim's
#                                           tenant id, which names no agent of the caller's -- and
#                                           a malformed id gets the same answer, so neither is an
#                                           existence oracle
#   getCurrentTenant, listBuyerTenants 200  the caller's own workspace, and its (empty) children
#   getBuyerTenant                     404  tenant.not_found: named the victim's id (A59)
#   listWorkspacesForOperator          403  the operator check (session), the kind (api key)
#   getTenantExport                    404  session: tenant.export_not_found -- its export_id
#                                           named the victim's tenant id, which is no export of
#                                           the caller's (oaf-api#31)
#                                      403  api key: an owner's operation, session only
#   listRoles, listTeams,
#   listInvitations, getTenantAuthPolicy
#                                      200  the caller's own tenant; owner session, admin key
#   listMembers                        404  auth.team_not_found: its team_id named the victim's
#                                           tenant id, which is no team of the caller's
#   getTeam                            404  auth.team_not_found: named the victim's tenant id
#   getResourceAccess                  404  auth.resource_not_found: named the victim's tenant id
#   getCurrentUser, listMyMemberships  200  session: the caller's own record and memberships
#                                      403  api key: auth.credential_kind_not_accepted, session only
#   listProviders, listModels,
#   getModelDefaults, getSpendLimits   200  the caller's own providers, catalogue and settings
#   getProvider, listProviderModels    404  provider.not_found: their id parameter named the
#                                           victim's tenant id, which names no provider of the
#                                           caller's -- and a malformed id gets the same answer,
#                                           so neither is an existence oracle
#   listAuditEntries, exportAuditEntries,
#   getUsage                           200  the caller's own stream and usage: their actor_id,
#                                           target_id and request_id filters named the victim's
#                                           ids, which match no row of the caller's
#   listRequestedSupportGrants,
#   listSupportGrants                  200  the grants the caller asked for, and those asked of
#                                           it: neither takes an id, and each reads only its own
#                                           side (A68 by publisher, the wall by buyer)
#   listAlertRules, listAlerts         200  the caller's own rules and alerts, behind the wall
#   getEmailDelivery, getPlatformHealth,
#   listInstallationAudit,
#   getTelemetrySettings               403  session: auth.operator_required, the operator check
#                                           (Task 22) in the handler, ahead of the A73 definer
#                                           for the stream
#                                      403  api key: auth.credential_kind_not_accepted, session
#                                           only
#
# This table is the GETs only, as its first line says: the sweep reads, it does not write. So
# M13's two email-delivery writes (configureEmailDelivery, testEmailDelivery) have no row here, and
# their refusals are held in tests/m13/test_routes.py instead, by the method each one answers: a
# tenant owner's session gets auth.operator_required, and every other kind
# auth.credential_kind_not_accepted.
#   listApiKeys                        200  the caller's own keys, behind the wall; empty or not,
#                                           it never carries another tenant's
#   getSignUpPolicy, getSignInSettings,
#   getWorkspaceCreation               403  neither caller is the installation operator. A session
#                                           gets auth.operator_required from require_operator; an
#                                           API key gets auth.credential_kind_not_accepted from the
#                                           route, because an operator operation is a person's
#                                           decision (ADR 0020 point 4). Both are 403 and both are
#                                           reached only after admission
#   listWorkspaceDirectory,
#   listUserDirectory                  403  the same: auth.operator_required for a session that is
#                                           not the operator, auth.credential_kind_not_accepted
#                                           for an API key
EXPECTED_STATUS: dict[str, int | dict[str, int]] = {
    "getHealth": 200,
    "getOpenApiDocument": 200,
    "getVaultStatus": 403,
    "getMasterKeyRotation": 403,
    "getSignInOptions": 404,
    "getTwoFactorStatus": 404,
    "handleProviderCallback": 404,
    "getEgressAllowlist": 404,
    "listRuns": 404,
    "getRun": 404,
    "listRunEvents": 404,
    # The rest of M09's phase 2 reads (oaf-api#32), served by oaf-orchestrator; forwards are off.
    "listRunSteps": 404,
    "listRunInputs": 404,
    "streamRunEvents": 404,
    "getOperation": 404,
    "listRunOperations": 404,
    "listPendingActions": 404,
    "getPendingAction": 404,
    "getRunSettings": 404,
    # The workspace's web access mode (OpenAgenticFramework#55), M09's; forwards are off. No id.
    "getWebAccess": 404,
    # M11's trigger reads (oaf-api#32), served by oaf-triggers; forwards are off. All three take
    # a tenant-scoped id whose per-operation assertion is oaf-triggers' suite's
    # (FORWARDED_TENANT_SCOPED_ID_GETS).
    "listTriggers": 404,
    "getTrigger": 404,
    "listTriggerFirings": 404,
    # M11's operator inbound-email read (oaf-api#544), served by oaf-triggers behind the gateway's
    # operator check; forwards are off. Installation scope: no id, nothing to cross a tenant with.
    "getInboundEmailSettings": 404,
    "listAgents": 200,
    # oaf-api#47 slice 3: platform text, the same for every tenant; no id.
    "listAgentSpecialisations": 200,
    # oaf-api#487: the release's engine catalogue. Installation data, the same for every tenant;
    # no id, and so nothing for the sweep to cross a tenant with.
    "listEngines": 200,
    "getAgent": 404,
    # M6's version reads (oaf-api#47). listAgentVersions and getAgentNewerVersions took the
    # victim's tenant id as their agent_id (agent.not_found); getAgentVersion's integer {version}
    # is filled with "placeholder" by the sweep and refused before anything is read. Each has its
    # own test naming the other tenant's real agent below.
    "listAgentVersions": 404,
    "getAgentVersion": 422,
    "getAgentNewerVersions": 404,
    # M6's threads (S32, oaf-api#326). Both took the victim's tenant id as their id parameter:
    # listThreads names no agent of the caller's (agent.not_found), listThreadMessages no thread
    # (thread.not_found).
    "listThreads": 404,
    # M6's agent tests (oaf-api#51): both name an agent by id, and the sweep's id names none.
    "listAgentTests": 404,
    "listAgentTestResults": 404,
    "listThreadMessages": 404,
    # M6's notes read (oaf-api#50): the victim's tenant id as its agent_id is no agent of the
    # caller's (agent.not_found).
    "listAgentNotes": 404,
    # M6's host grants (OpenAgenticFramework#55): the victim's tenant id as its agent_id is no
    # agent of the caller's (agent.not_found).
    "listAgentHostGrants": 404,
    # M6's knowledge (oaf-api#49): getAgentKnowledge took the victim's tenant id as its agent_id
    # (agent.not_found); its own test names the other tenant's real agent below.
    "getAgentKnowledge": 404,
    # M5 (slice 2's S12, oaf-api#307). The two catalogue reads are installation data, the same
    # for every tenant; getTool is called with "placeholder" (its tool_id is installation-scoped)
    # and answers tool.not_found. listConnections is the caller's own planted connection, behind
    # the wall; getConnection named the victim's tenant id, which names no connection.
    "listConnectionKinds": 200,
    "listTools": 200,
    "getTool": 404,
    "listConnections": 200,
    "getConnection": 404,
    # OpenAgenticFramework#671: the victim's tenant id as a connection id names no connection
    # (connection.not_found); listTargetConnections is sent the victim's id as target_id and no
    # target_kind, which is refused before anything is read. Each has its own test below.
    "listConnectionAssignments": 404,
    "listTargetConnections": 422,
    # M5's registry, packages and trust policy (oaf-api#41). getToolVersion and
    # getExtensionPackage name installation rows (INSTALLATION_SCOPED_ID_PARAMETERS):
    # getToolVersion's integer {schema_version} is refused before anything is read (the sweep
    # fills it with a tenant id), and getExtensionPackage answers package.not_found;
    # listExtensionPackages is the installation's list, the same for every tenant; the two
    # operator lists answer 403 to anyone but the installation operator; getRevocationList
    # takes no credential and answers 503 vault.unavailable here, because this sweep's app is
    # built with no vault to hold the root.
    "getToolVersion": 422,
    "listExtensionPackages": 200,
    "getExtensionPackage": 404,
    # M5's MCP servers (oaf-api#44): the caller's own planted server behind the wall, and the
    # victim's tenant id, which names no server.
    "listMcpServers": 200,
    "getMcpServer": 404,
    # M5's OpenAPI imports (oaf-api#66): the same shape.
    "listOpenApiImports": 200,
    "getOpenApiImport": 404,
    # M5's API catalogue (OpenAgenticFramework#598): installation entries, each answered as the
    # caller's own workspace sees it; the sweep's tenant id as a slug names no entry.
    "listApiCatalogue": 200,
    "getApiCatalogueEntry": 404,
    "listApprovedPublishers": 403,
    "listTrustRoots": 403,
    "getRevocationList": 503,
    # M5's OAuth (oaf-api#43): listOAuthApps is the caller's own tenant's apps, behind the wall;
    # completeConnectionOAuth takes no credential and, with no state, answers
    # connection.oauth_state_invalid before anything is read.
    "listOAuthApps": 200,
    "completeConnectionOAuth": 400,
    "getCurrentTenant": 200,
    "listBuyerTenants": 200,
    "getBuyerTenant": 404,
    "listWorkspacesForOperator": 403,
    "getTenantExport": {"session": 404, "api_key": 403},
    "listRoles": 200,
    "listTeams": 200,
    "listInvitations": 200,
    "getTenantAuthPolicy": 200,
    "listMembers": 404,
    "getTeam": 404,
    "getResourceAccess": 404,
    "getCurrentUser": {"session": 200, "api_key": 403},
    "listMyMemberships": {"session": 200, "api_key": 403},
    "listProviders": 200,
    "getProvider": 404,
    "listProviderModels": 404,
    # The sweep names the victim in ``cheaper_than_provider_id`` without its model name, which
    # ``listModels`` refuses as a pair that is not whole; admitted both ways (a 401 or 403 would
    # differ), and the ids it takes are asserted by the two tests of ``listModels`` below.
    "listModels": 400,
    "getModelDefaults": 200,
    "getSpendLimits": 200,
    "listAuditEntries": 200,
    "exportAuditEntries": 200,
    "getUsage": 200,
    "getEmailDelivery": 403,
    "getPlatformHealth": 403,
    "listInstallationAudit": 403,
    "getTelemetrySettings": 403,
    # M13's alerts (oaf-api#37): the caller's own rules and alerts behind the wall, owner session
    # and admin key alike (alert.read is admin and up); neither takes an id.
    "listAlertRules": 200,
    "listAlerts": 200,
    # M13's channels and Mattermost adapter (oaf-api#63): a member's own channels (a session
    # alone; the key is refused by its kind), and the tenant's adapter, never its token (admin+).
    "listMyNotificationChannels": {"session": 200, "api_key": 403},
    "getMattermostAdapter": 200,
    # M17 (oaf-api#18, and ``getLastUpgradeCheck`` with oaf-api#35). None of these is a tenant
    # operation: the installation is the subject, so a tenant's credential gets the same answer
    # whichever tenant it is, which is the thing this sweep is checking. ``getSetupStatus`` takes
    # no credential at all and answers the install's own state, which names no tenant and no user
    # (asserted in tests/m17/test_routes.py); the five operator reads answer 403 to any caller who
    # is not the installation operator, which is what both of this sweep's callers are: a tenant's
    # own session and a tenant's own API key.
    "getSetupStatus": 200,
    "getPublicOrigins": 403,
    "getInstallationVersion": 403,
    "listMaintenanceRecords": 403,
    "getMaintenanceRecord": 403,
    "getLastUpgradeCheck": 403,
    "listRequestedSupportGrants": 200,
    "listSupportGrants": 200,
    "listApiKeys": 200,
    "getSignUpPolicy": 403,
    # The operator's workspace-creation setting: neither caller is the operator.
    "getWorkspaceCreation": 403,
    "getSignInSettings": 403,
    # The operator's directory: neither caller is the installation operator.
    "listWorkspaceDirectory": 403,
    "listUserDirectory": 403,
    # M18 (oaf-api#29). getFile took the victim's tenant id as its file_id and answers
    # file.not_found; listFiles is called without its two required owner filters (the sweep fills
    # only id parameters it can see in a path, and the filters are query), so it is a validation
    # refusal before anything is read; downloadFileContent takes no bearer at all and is called with
    # none of its signed link's query, so the request is refused before anything is read. Each has
    # its own test naming the other tenant's real file below.
    "getFile": 404,
    "listFiles": 422,
    "downloadFileContent": 422,
    # M15 (oaf-api#52): every read admits a session alone, so the API key is refused its kind.
    # The status, the profile and the conversation list are the caller's own; the conversation,
    # its turns and the change filter took the victim's tenant id, which names no conversation
    # (a malformed ``asc_`` id). Each id-taking one has its own test below.
    "getAssistantStatus": {"session": 200, "api_key": 403},
    "getOnboardingProfile": {"session": 200, "api_key": 403},
    "listAssistantConversations": {"session": 200, "api_key": 403},
    # OpenAgenticFramework#664: the caller's own builds; its planted conversation is another user's.
    "listAssistantBuilds": {"session": 200, "api_key": 403},
    "getAssistantConversation": {"session": 404, "api_key": 403},
    "listAssistantTurns": {"session": 404, "api_key": 403},
    "listAssistantChanges": {"session": 404, "api_key": 403},
    # OpenAgenticFramework#572: the caller's own workspace's settings, session only.
    "getAssistantSettings": {"session": 200, "api_key": 403},
    # M8 (oaf-api#57). listNodeKinds is the installation's catalogue, the same for every tenant;
    # listWorkflows is the caller's own planted workflow behind the wall. getWorkflow and
    # listWorkflowVersions took the victim's tenant id as their workflow_id (workflow.not_found);
    # getWorkflowVersion's integer {version} is filled with "placeholder" and refused before
    # anything is read. Each id-taking one has its own test naming the other tenant's workflow.
    "listNodeKinds": 200,
    # OpenAgenticFramework#743: the recipe catalogue, shipped with the kernel and the same for
    # every tenant. The sweep fills only path ids, so its required q is missing: a validation
    # refusal before anything is read.
    "listRecipes": 422,
    # oaf-api#92: the starters ship with the platform and are the same for every tenant. The
    # sweep's slug names none (request.not_found).
    "listStarters": 200,
    "getStarter": 404,
    "listWorkflows": 200,
    "getWorkflow": 404,
    "listWorkflowVersions": 404,
    "getWorkflowVersion": 422,
    # oaf-api#58: took the victim's tenant id as its workflow_id (workflow.not_found); its own
    # test names the other tenant's workflow.
    "getWorkflowNewerVersions": 404,
    # oaf-api#60: both name a workflow by id, and the sweep's id names none (workflow.not_found);
    # their own test names the other tenant's workflow.
    "listWorkflowTests": 404,
    "listWorkflowTestResults": 404,
    # oaf-api#112: readMemory names no object and is a run's alone (the sweep gives it no key;
    # tests/m06/test_memory_by_key.py has a person refused). listWorkflowMemory took the victim's
    # tenant id as its workflow_id (workflow.not_found); its own test names their workflow.
    "readMemory": 422,
    "listWorkflowMemory": 404,
    # oaf-api#59: took the victim's tenant id as its workflow_id (workflow.not_found); its own
    # test names the other tenant's workflow, which has a planted sample.
    "listSampleData": 404,
    # OpenAgenticFramework#652: took the victim's tenant id as both ids
    # (workflow.snapshot_not_found); its own test names the other tenant's real snapshot.
    "getWorkflowTestSnapshot": 404,
}


def expected_status(operation_id: str, credential: str) -> int | None:
    """What ``EXPECTED_STATUS`` says this credential gets from this operation, or None."""
    entry = EXPECTED_STATUS.get(operation_id)
    if isinstance(entry, dict):
        return entry.get(credential)
    return entry


# The GETs that take a tenant-scoped id, each mapped to the test below that names the other
# tenant's real id in it. The generic substitution above cannot do that job: it fills every id
# parameter from ``Tenant.ids`` (a tenant, an API key, a secret), which is never a buyer or an
# export, so on these two it only ever asks about an id of the wrong kind.
TENANT_SCOPED_ID_GETS: dict[str, str] = {
    "getBuyerTenant": "test_the_other_tenants_buyer_answers_as_a_buyer_that_does_not_exist",
    "getTenantExport": "test_the_other_tenants_export_answers_as_an_export_that_does_not_exist",
    "getTeam": "test_the_other_tenants_team_answers_as_a_team_that_does_not_exist",
    "listMembers": "test_filtering_members_by_the_other_tenants_team_answers_as_a_missing_team",
    "getResourceAccess": (
        "test_the_other_tenants_resource_access_answers_as_a_resource_that_does_not_exist"
    ),
    "getProvider": "test_the_other_tenants_provider_answers_as_a_provider_that_does_not_exist",
    "listProviderModels": (
        "test_the_other_tenants_provider_models_answer_as_a_provider_that_does_not_exist"
    ),
    "listModels": "test_the_other_tenants_provider_in_the_model_list_answers_as_a_missing_provider",
    "listAuditEntries": "test_filtering_audit_by_the_other_tenants_ids_selects_nothing",
    "exportAuditEntries": "test_filtering_audit_by_the_other_tenants_ids_selects_nothing",
    "getAgent": "test_the_other_tenants_agent_answers_as_an_agent_that_does_not_exist",
    "listConnectionAssignments": (
        "test_the_other_tenants_connection_lists_as_a_connection_that_does_not_exist"
    ),
    "listTargetConnections": "test_the_other_tenants_target_lists_as_a_target_that_does_not_exist",
    "getAgentKnowledge": "test_the_other_tenants_agent_knowledge_answers_as_a_missing_agent",
    "listAgentVersions": "test_the_other_tenants_agent_has_no_versions_to_list",
    "getAgentVersion": "test_the_other_tenants_agent_version_answers_as_a_missing_agent",
    "getAgentNewerVersions": "test_the_other_tenants_agent_has_no_newer_versions_to_offer",
    "listThreads": "test_the_other_tenants_agent_has_no_threads_to_list",
    "listAgentTests": "test_the_other_tenants_agent_has_no_tests_or_results_to_list",
    "listAgentTestResults": "test_the_other_tenants_agent_has_no_tests_or_results_to_list",
    "listThreadMessages": "test_the_other_tenants_thread_answers_as_a_thread_that_does_not_exist",
    "listAgentNotes": "test_the_other_tenants_agent_has_no_notes_to_list",
    "listAgentHostGrants": "test_the_other_tenants_agent_has_no_host_grants_to_list",
    "getConnection": (
        "test_the_other_tenants_connection_answers_as_a_connection_that_does_not_exist"
    ),
    "getFile": "test_the_other_tenants_file_answers_as_a_file_that_does_not_exist",
    # oaf-api#44: an MCP server, and a tool id that names an MCP import.
    "getMcpServer": ("test_the_other_tenants_mcp_server_answers_as_a_server_that_does_not_exist"),
    # oaf-api#66: an OpenAPI import.
    "getOpenApiImport": (
        "test_the_other_tenants_openapi_import_answers_as_an_import_that_does_not_exist"
    ),
    "getTool": "test_the_other_tenants_imported_tool_answers_as_a_tool_that_does_not_exist",
    "getToolVersion": (
        "test_the_other_tenants_imported_tool_answers_as_a_tool_that_does_not_exist"
    ),
    "listFiles": "test_listing_the_other_tenants_owner_selects_none_of_its_files",
    "downloadFileContent": "test_a_link_cannot_be_carried_to_the_other_tenants_file",
    # oaf-api#52: a conversation, its turns, and the change filters.
    "getAssistantConversation": (
        "test_the_other_tenants_conversation_answers_as_one_that_does_not_exist"
    ),
    "listAssistantTurns": "test_the_other_tenants_conversation_has_no_turns_to_list",
    "listAssistantChanges": "test_filtering_changes_by_the_other_tenants_ids_selects_nothing",
    # oaf-api#57: M8's three.
    "getWorkflow": "test_the_other_tenants_workflow_answers_as_a_workflow_that_does_not_exist",
    "listWorkflowVersions": "test_the_other_tenants_workflow_has_no_versions_to_list",
    "getWorkflowVersion": "test_the_other_tenants_workflow_version_answers_as_a_missing_version",
    # oaf-api#58.
    "getWorkflowNewerVersions": "test_the_other_tenants_workflow_has_no_newer_versions_to_offer",
    # oaf-api#60.
    "listWorkflowTests": "test_the_other_tenants_workflow_has_no_tests_or_results_to_list",
    "listWorkflowMemory": "test_the_other_tenants_workflow_has_no_tests_or_results_to_list",
    "listWorkflowTestResults": "test_the_other_tenants_workflow_has_no_tests_or_results_to_list",
    # oaf-api#59.
    "listSampleData": "test_the_other_tenants_workflow_has_no_samples_to_list",
    # OpenAgenticFramework#652.
    "getWorkflowTestSnapshot": "test_the_other_tenants_test_snapshot_answers_as_a_missing_snapshot",
}

# The one operation whose answer is only reachable *after* the resolver admitted the caller: the
# operator check runs inside the handler, so 403 auth.operator_required is proof of admission in a
# way no 404 or 401 is.
ADMISSION_PROOF = "getVaultStatus"


async def call_every_get(world: World, caller: Tenant, victim: Tenant) -> list[Reply]:
    """Every ``GET`` of the document, once per credential kind the caller holds."""
    app = app_for(world)
    replies: list[Reply] = []
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            for operation in operations("get"):
                call = name_in_every_id_parameter(operation, victim)
                for credential, bearer in (
                    ("session", caller.session_bearer),
                    ("api_key", caller.api_key_bearer),
                ):
                    reply = await client.get(
                        call.path,
                        params=call.query,
                        headers={"Authorization": f"Bearer {bearer}"},
                    )
                    replies.append(
                        Reply(
                            operation_id=operation.operation_id,
                            credential=credential,
                            status=reply.status_code,
                            # The headers too: a value can leave in a header as easily as
                            # in a body, and a redirect carries one by design.
                            text=_scannable(reply),
                        )
                    )
    finally:
        await app.state.gateway.aclose()
        identity = app.state.gateway.identity
        await identity.resolver._engine.dispose()
    return replies


# -------------------------------------------------------------------------- the document's shape


def test_the_document_has_the_operations_this_suite_believes_it_has() -> None:
    """The count the ticket asks to reconcile against, and the one the tripwire below rests on."""
    every = {
        f"{verb.upper()} {template}"
        for template, item in document()["paths"].items()
        for verb in item
        if verb in ("get", "post", "put", "patch", "delete")
    }
    # 23 at phase 1, plus M2's twelve (oaf-api#123): getCurrentTenant, createTenantExport,
    # getTenantExport, createBuyerTenant, listBuyerTenants, getBuyerTenant, suspendBuyerTenant,
    # reactivateBuyerTenant, listWorkspacesForOperator, suspendWorkspaceAsOperator,
    # reactivateWorkspaceAsOperator, setWorkspacePublisherStatus. Five of them are GETs.
    # Plus M1's nineteen member routes (oaf-api#181): listMembers, updateMemberRole, removeMember,
    # createInvitation, listInvitations, revokeInvitation, acceptInvitation, listRoles, listTeams,
    # createTeam, getTeam, updateTeam, deleteTeam, addTeamMember, removeTeamMember,
    # getResourceAccess, setResourceAccess, getTenantAuthPolicy, updateTenantAuthPolicy. Seven of
    # them are GETs.
    # Plus the signed-in user's three (oaf-api#131): getCurrentUser, updateCurrentUser and
    # listMyMemberships. Two of them are GETs, and neither takes an id.
    # Plus M2's three deletion routes (oaf-api#125): deleteCurrentTenant, restoreCurrentTenant
    # and deleteBuyerTenant. None is a GET; the buyer deletion's refusal of every id that is not
    # the caller's child is asserted in tests/m02/test_deletion.py.
    # Plus M4's fourteen (oaf-api#17): listProviders, createProvider, getProvider, updateProvider,
    # replaceProviderKey, testProvider, deleteProvider, listProviderModels,
    # refreshProviderModels, listModels, getModelDefaults, setModelDefaults, getSpendLimits and
    # setSpendLimits. Six of them are GETs, two of which take a tenant-scoped id.
    # Plus M13's eight (oaf-api#196): listAuditEntries, exportAuditEntries, getUsage,
    # getEmailDelivery, configureEmailDelivery, testEmailDelivery, getPlatformHealth and
    # listInstallationAudit. Six of them are GETs; the two audit reads filter on ids.
    # Plus M17's thirteen (oaf-api#18, getLastUpgradeCheck with oaf-api#35 and runRunnerCheck
    # with oaf-api#33): getSetupStatus, createFirstAdmin, recoverOperatorAccess,
    # completeSetupStep, createMasterKey, runRunnerCheck, finishSetup, getPublicOrigins,
    # setPublicOrigins, getInstallationVersion, listMaintenanceRecords, getMaintenanceRecord and
    # getLastUpgradeCheck. Six of them are GETs, and **none of them is a
    # tenant operation at all**: they are the installation's own, so the sweep below calls them as
    # a tenant and they answer the same refusal for every id, which is what it checks.
    # ``getMaintenanceRecord``'s ``record_id`` is an installation-scoped id, recorded as such
    # above; ``getLastUpgradeCheck`` takes no parameter at all.
    # Plus M2's seven support-grant and delegation routes (oaf-api#138): requestSupportGrant,
    # listRequestedSupportGrants, listSupportGrants, approveSupportGrant, rejectSupportGrant,
    # revokeSupportGrant and createDelegationToken. Two are GETs, and neither takes an id.
    # Plus M1's eight API-key and operator routes (oaf-api#16): listApiKeys, createApiKey,
    # updateApiKey, revokeApiKey, rotateCurrentApiKey, getSignUpPolicy, updateSignUpPolicy and
    # getSignInSettings. Three of them are GETs and none of those takes an id. The two that do --
    # updateApiKey and revokeApiKey -- name an ``api_key_id``, a key of the caller's own tenant and
    # not a tenant name, and both are confined by ``tenant_wall`` rather than by the parameter:
    # A130 answers one 404 for unknown, revoked and another tenant's key, so neither is an
    # existence oracle for a key in another tenant.
    # Plus M1's createPasswordResetLink (oaf-api#232), which is a POST taking a membership id.
    #
    # Plus the signed-in user's two-factor three (oaf-api#228), served by oaf-auth and forwarded
    # by the gateway: startTwoFactorEnrollment, confirmTwoFactorEnrollment and removeTwoFactor.
    # None is a GET and none takes an id: each acts on the presenting session's own user, which
    # oaf.session_of answers from the credential.
    #
    # **These two numbers are computed from the regenerated document, never added up.** oaf-api#196
    # and oaf-api#16 each independently reached 82 on their own branch, so the arithmetic agreed
    # with itself on both sides of a rebase that had to produce neither.
    # Plus ``configureSignInProvider`` (oaf-api#226), a PUT: no row in EXPECTED_STATUS, which is
    # the GETs only, and a reasoned entry in ``NOT_A_TENANT_ID`` for its ``{provider}`` parameter.
    # Plus ``destroyRetiredMasterKey`` (oaf-api#118), a POST: no row in EXPECTED_STATUS for the
    # same reason, and a row in ``INSTALLATION_SCOPED_ID_PARAMETERS`` for its ``{key_id}``, which
    # names the installation's master key exactly as ``downloadSealedMasterKeyBackup``'s does.
    # Plus M5's seven (slice 2's S12, oaf-api#307): listConnectionKinds, listConnections,
    # createConnection, getConnection, deleteConnection, listTools and getTool. Five are GETs;
    # getConnection takes a tenant-scoped id and has its own test, and getTool's ``tool_id`` names
    # a tool of the installation's catalogue (INSTALLATION_SCOPED_ID_PARAMETERS).
    # Plus M6's two thread reads (S32, oaf-api#326): listThreads and listThreadMessages. Both are
    # GETs and both take a tenant-scoped id, each with its own test.
    # Plus the operator rotations (oaf-api#119): startMasterKeyRotation and
    # rotateInstallationKey (POSTs, no id) and getMasterKeyRotation (a GET, no id, a row above).
    # Plus the rest of M09's phase 2 rows (oaf-api#32), all served by oaf-orchestrator: seventeen
    # operations, seven of them GETs (rows above), the id-taking ones in
    # FORWARDED_TENANT_SCOPED_ID_GETS.
    # Plus ``runRunnerCheck`` (oaf-api#33), a POST with no parameter: the installation operator's
    # first-run step 6, no row in EXPECTED_STATUS (the GETs only) and no id to exempt.
    # Plus M18's ten (oaf-api#29): createFile, listFiles, getFile, deleteFile,
    # createDownloadLink, createUploadLink, pinFile, unpinFile, uploadFileContent and
    # downloadFileContent. Three are GETs, each taking a tenant-scoped id with its own test.
    # Plus M13's telemetry pair (oaf-api#36): getTelemetrySettings (a GET, no id, a row above)
    # and updateTelemetrySettings (a PUT, no id). Both are the installation operator's.
    # Plus M13's five alert operations (oaf-api#37): listAlertRules and listAlerts (GETs, no id,
    # rows above), createAlertRule (a POST, no id), and updateAlertRule and deleteAlertRule, whose
    # ``alert_rule_id`` is a tenant-scoped id with its write-isolation case.
    # Plus M11's eleven (oaf-api#32, P2-G5), all served by oaf-triggers: the ten trigger
    # operations and receiveWebhook. Three are GETs (rows above), each taking a tenant-scoped id
    # whose assertion is oaf-triggers' suite's (FORWARDED_TENANT_SCOPED_ID_GETS);
    # receiveWebhook takes no credential and its ``hook_token`` names an endpoint only
    # oaf-triggers resolves.
    # Plus M3's mintRunCredential (oaf-api#40), a POST with no parameter: a ``run`` credential's
    # own connection, which the vault checks against the run's scope.
    # Plus M5's twelve (oaf-api#41): getToolVersion; installExtensionPackage,
    # listExtensionPackages and getExtensionPackage; listApprovedPublishers, approvePublisher,
    # revokePublisherApproval, listTrustRoots, pinTrustRoot, unpinTrustRoot, revokePublisherKey and
    # getRevocationList. Six are GETs (rows above); the two id-taking GETs name installation rows
    # (INSTALLATION_SCOPED_ID_PARAMETERS), and the two id-taking DELETEs are in the write suite's
    # NOT_A_TENANT_ID.
    # Plus M5's three (oaf-api#42): updateConnection, replaceConnectionSecret and testConnection.
    # None is a GET; each takes a tenant-scoped id, with a case in the write suite.
    # Plus M5's five MCP server operations (oaf-api#44): registerMcpServer (a POST, no id),
    # listMcpServers (a GET, no id), getMcpServer (a GET taking a tenant-scoped id, with its own
    # test), and refreshMcpServer and deleteMcpServer, each with a case in the write suite.
    # Plus M5's five OAuth operations (oaf-api#43): listOAuthApps and completeConnectionOAuth
    # (GETs, no id, rows above), createOAuthApp (a POST, no id), and deleteOAuthApp and
    # startConnectionOAuth, each taking a tenant-scoped id with a case in the write suite.
    # Plus M6's ten (oaf-api#47): stopAgent, copyAgent, deleteAgent, listAgentVersions,
    # getAgentVersion, getAgentNewerVersions, acquireAgentLock, renewAgentLock, releaseAgentLock
    # and takeOverAgentLock. Three are GETs, each taking a tenant-scoped id with its own test; the
    # seven writes each have a case in the write suite.
    # Plus M6's five memory operations (oaf-api#50): createThread, appendThreadMessages,
    # saveAgentNote and deleteAgentNote, each with a case in the write suite, and listAgentNotes, a
    # GET taking a tenant-scoped id with its own test.
    # Plus M15's eleven (oaf-api#52): getAssistantStatus, getOnboardingProfile,
    # saveOnboardingProfile, createAssistantConversation, listAssistantConversations,
    # getAssistantConversation, sendAssistantMessage, listAssistantTurns, appendAssistantTurns,
    # recordAssistantChange and listAssistantChanges. Six are GETs (rows above), three taking a
    # tenant-scoped id with their own tests; the three id-taking POSTs have write cases.
    # Plus M6's six knowledge operations (oaf-api#49): getAgentKnowledge (a GET taking a
    # tenant-scoped id, with its own test), and addKnowledgeSource, removeKnowledgeSource,
    # searchKnowledge, writeKnowledgeChunks and completeKnowledgeSet, each with a case in the
    # write suite.
    # Plus M5's five OpenAPI import operations (oaf-api#66): createOpenApiImport (a POST, no id),
    # listOpenApiImports (a GET, no id), getOpenApiImport (a GET taking a tenant-scoped id, with
    # its own test), and setOpenApiImportOperations and deleteOpenApiImport, each with a case in
    # the write suite.
    # Plus M8's thirteen (oaf-api#57): listNodeKinds, listWorkflows, createWorkflow, getWorkflow,
    # updateWorkflowDraft, deleteWorkflow, copyWorkflow, listWorkflowVersions, getWorkflowVersion,
    # acquireWorkflowLock, renewWorkflowLock, releaseWorkflowLock and takeOverWorkflowLock. Five are
    # GETs (rows above; three take a tenant-scoped id, each with its own test); the seven id-taking
    # writes each have a case in the write suite.
    # Plus M8's three (oaf-api#58): publishWorkflow and stopWorkflow, each with a case in the write
    # suite, and getWorkflowNewerVersions, a GET taking a tenant-scoped id with its own test.
    # Plus M6's eight agent-test operations (oaf-api#51): listAgentTests and listAgentTestResults
    # (GETs taking a tenant-scoped id, with their own test), and createAgentTest,
    # createAgentTestFromRun, runAgentTests, startAgentTestRun, updateAgentTest and
    # deleteAgentTest, each with a case in the write suite.
    # Plus listAgentSpecialisations (oaf-api#47 slice 3): a GET, no id, row above.
    # Plus listEngines (oaf-api#487): a GET, no id, row above.
    # Plus M13's six channel and adapter operations (oaf-api#63): listMyNotificationChannels and
    # getMattermostAdapter (GETs, no id, rows above), addMyNotificationChannel and
    # configureMattermostAdapter (no id), and removeMyNotificationChannel and
    # verifyMyNotificationChannel, whose ``channel_id`` has its write-isolation case.
    # Plus M8's seven test operations (oaf-api#60): listWorkflowTests and listWorkflowTestResults
    # (GETs taking a tenant-scoped id, with their own test), and createWorkflowTest,
    # runWorkflowTests, startWorkflowTestRun, updateWorkflowTest and deleteWorkflowTest, each
    # with a case in the write suite.
    # Plus M8's five (oaf-api#59): listSampleData (a GET taking a tenant-scoped id, with its own
    # test), pinSampleData and unpinSampleData (each with a case in the write suite), and
    # previewExpression and checkExpression (POSTs taking only references, each refusing another
    # tenant's run or sample as a missing one: tests/m08/test_preview.py).
    # Plus createWorkflowTestFromSample (oaf-api#520), with a case in the write suite.
    # Plus undoAssistantChange (oaf-api#53), a POST taking a change id, with a case in the write
    # suite.
    # Plus listRunOperations (oaf-api#570), a GET taking ``{run_id}``, forwarded to
    # oaf-orchestrator and exempt here for the reason recorded at FORWARDED_TENANT_SCOPED_ID_GETS:
    # its isolation is that repository's, and the cross-tenant case naming this operation is
    # oaf-orchestrator#133.
    # Plus M11's two operator inbound-email operations (oaf-api#544), served by oaf-triggers:
    # getInboundEmailSettings (a GET, no id, row above) and updateInboundEmailSettings (a PUT, no
    # id). Both are installation scope and the operator's alone.
    # Plus M15's two workspace-settings operations (OpenAgenticFramework#572):
    # getAssistantSettings (a GET, no id, row above) and updateAssistantSettings (a PUT, no id,
    # admin+ session only); both act on the caller's own workspace.
    # Plus updateAssistantConversationSettings (OpenAgenticFramework#591), a PUT taking a
    # conversation id, with a case in the write suite.
    # Plus M5's four API catalogue operations (OpenAgenticFramework#598): listApiCatalogue (a GET,
    # no id), getApiCatalogueEntry (a GET whose slug names an installation entry), and
    # importApiFromCatalogue and updateApiCatalogueEntrySettings, whose slug is in the write
    # suite's NOT_A_TENANT_ID: each writes only the caller's own workspace's rows.
    # Plus rollbackAgent and rollbackWorkflow (OpenAgenticFramework#597), POSTs taking an agent
    # or workflow id, each with a case in the write suite.
    # Plus previewOpenApiDocument (OpenAgenticFramework#598, B4), a POST, no id, storing nothing.
    # Plus getWorkflowTestSnapshot (OpenAgenticFramework#652), a GET taking a workflow id and a
    # snapshot id, with its own case naming the other tenant's real snapshot.
    # Plus M09's submitPendingActionForm (OpenAgenticFramework#665), a POST under the forwarded
    # /v1/pending-actions/ path the write suite already classifies; oaf-orchestrator isolates it.
    # Plus startWorkflowTriggers and stopWorkflowTriggers (OpenAgenticFramework#657), POSTs taking
    # a workflow id, each with a case in the write suite.
    # Plus listAssistantBuilds (OpenAgenticFramework#664), a GET, no id, row above, the caller's own
    # builds; and discardAssistantConversation, a POST taking a conversation id, with a case in the
    # write suite.
    # Plus listConnectionAssignments and listTargetConnections (OpenAgenticFramework#671), two
    # GETs taking a connection id and a target id, each with its own case naming the other
    # tenant's real one.
    # Plus assignConnection and unassignConnection (OpenAgenticFramework#671 slice 1c), a PUT and a
    # DELETE taking a connection id and a target id, each with a case in the write suite.
    # Plus listRecipes (OpenAgenticFramework#743), a GET, no id, row above.
    # Plus confirmInvitationCode (oaf-ui#28), a POST under the forwarded /v1/auth/ path with no
    # credential and no id: the invitation code of an install with no email delivery.
    # Plus changePassword, a POST served by oaf-auth like the two-factor three: no id, it acts on
    # the presenting session's own user.
    # Plus createMyWorkspace, a POST with no id (the owner is the session's subject), and the
    # operator's getWorkspaceCreation and updateWorkspaceCreation, a GET (row above) and a PUT,
    # neither taking an id.
    # Plus listWorkspaceDirectory and listUserDirectory, the operator's directory: two GETs, no
    # id, rows above; both refuse anyone who is not the installation operator.
    # Plus migrateAgentGeneration (OpenAgenticFramework#35), a POST taking an agent id and a
    # version, with a case in the write suite.
    # Plus migrateWorkflowGeneration (OpenAgenticFramework#35), the same for a workflow.
    # Plus listStarters, getStarter and useStarter (oaf-api#92): two GETs, rows above, and a POST.
    # The slug names a starter the platform ships; useStarter's connection is M5's to refuse, with
    # its own case in tests/m08/test_starters_use.py.
    # Plus exportDefinitions, previewDefinitionImport and importDefinitions (oaf-api#98): three
    # POSTs, no path id. The export names its definitions in the **body** and reads each through
    # M6 and M8, which answer another workspace's as missing (body ids are not walked here, as
    # this module's docstring says); the two import routes carry a file and name no id at all.
    # The cross-tenant cases are in tests/m08/test_transfer.py.
    # Plus the four of memory under a key (oaf-api#112): readMemory and listWorkflowMemory, GETs
    # with rows above; saveMemory, a PUT with no id, a run's alone; and clearWorkflowMemory, a
    # DELETE taking a workflow id, with a case in the write suite.
    # Plus getTwoFactorStatus and cancelTwoFactorEnrollment, served by oaf-auth like the
    # two-factor three: a GET (row above) and a DELETE, neither taking an id; both act on the
    # presenting session's own user.
    # Plus web access (OpenAgenticFramework#55): listAgentHostGrants, a GET taking an agent id
    # with its own test below; revokeAgentHostGrant, a DELETE taking an agent id, with a case in
    # the write suite; and M09's getWebAccess and updateWebAccess, a GET (row above) and a PUT,
    # neither taking an id.
    # Plus suggestAgentRobots and lookupAgentRobots (M06 robot seed), POSTs with no path id: free
    # robots of the caller's own workspace, and the robots of the agents named in the body, read
    # behind the tenant wall (another workspace's id is left out: tests/m06/test_robot_seed.py).
    assert len(every) == 343, sorted(every)
    assert len(operations("get")) == 130, [o.operation_id for o in operations("get")]

    # Every exemption names an operation the document still has, and a parameter that operation
    # still declares. An exemption for something that no longer exists is an exemption nobody will
    # notice has become wrong.
    declared = {
        (str(op["operationId"]), str(parameter["name"]))
        for item in document()["paths"].values()
        for verb, op in item.items()
        if verb in _VERBS
        for parameter in _merged_parameters(item, op)
    }
    assert INSTALLATION_SCOPED_ID_PARAMETERS <= declared, sorted(
        INSTALLATION_SCOPED_ID_PARAMETERS - declared
    )


def test_every_get_that_takes_a_tenant_scoped_id_has_its_own_test() -> None:
    """The tripwire for the half of this check the generic sweep cannot exercise.

    The ticket asks for every ``GET`` to be called naming B's ids in every id parameter. The sweep
    can only name the ids ``Tenant`` carries, so a route that takes a different kind of id is
    called with one that names nothing of that kind, and the check cannot fail however broken the
    route is. So each such operation has its own test naming the other tenant's real id of the
    right kind, and this fails the day another lands without one: add that test, asserting the
    victim's id is answered exactly as a missing one, then record the operation in
    ``TENANT_SCOPED_ID_GETS``.
    """
    carrying = {
        o.operation_id for o in operations("get") if o.id_parameters
    } - FORWARDED_TENANT_SCOPED_ID_GETS
    assert carrying == set(TENANT_SCOPED_ID_GETS), (
        f"{sorted(carrying - set(TENANT_SCOPED_ID_GETS))} now take a tenant-scoped id with no "
        "test of their own. Add the per-operation assertion described in this test's docstring, "
        "then record the operation in TENANT_SCOPED_ID_GETS."
    )
    # And each recorded test exists, so the mapping cannot name a test nobody wrote.
    missing = [name for name in TENANT_SCOPED_ID_GETS.values() if name not in globals()]
    assert missing == []
    # And every forwarded exemption still names a ``GET`` that is in the document and still takes
    # an id. An exemption for something that no longer exists is one nobody will notice has become
    # wrong -- the same check the installation-scoped set gets above.
    forwarded = {o.operation_id for o in operations("get") if o.id_parameters}
    assert FORWARDED_TENANT_SCOPED_ID_GETS <= forwarded, sorted(
        FORWARDED_TENANT_SCOPED_ID_GETS - forwarded
    )


def test_the_substitution_names_the_victim_in_every_id(world: World) -> None:
    """The substitution, driven against a synthetic operation, because the document has none.

    Written as its own test so the mechanism is measured rather than merely present: a helper only
    ever called with an empty parameter list is a helper nobody has run.
    """
    synthetic = Operation(
        operation_id="getThing",
        method="get",
        template="/v1/things/{thing_id}/parts/{part_id}",
        parameters=(
            {"in": "path", "name": "thing_id", "required": True},
            {"in": "path", "name": "part_id", "required": True},
        ),
    )
    assert synthetic.id_parameters == ("thing_id", "part_id")
    call = name_in_every_id_parameter(synthetic, world.b)
    assert set(call.named) == {"thing_id", "part_id"}
    assert all(value in world.b.ids for value in call.named.values())
    assert "{" not in call.path
    assert call.query == {}
    for value in call.named.values():
        assert value in call.path

    # An id that is not in the path is sent as a query argument rather than dropped.
    with_query = Operation(
        operation_id="listThings",
        method="get",
        template="/v1/things",
        parameters=({"in": "query", "name": "owner_id", "required": False},),
    )
    queried = name_in_every_id_parameter(with_query, world.b)
    assert queried.path == "/v1/things"
    assert set(queried.query) == {"owner_id"}
    assert queried.query["owner_id"] in world.b.ids

    # And the installation's own master key is not treated as a tenant's id.
    installation = Operation(
        operation_id="downloadSealedMasterKeyBackup",
        method="post",
        template="/v1/operator/vault/master-keys/{key_id}/sealed-backup",
        parameters=({"in": "path", "name": "key_id", "required": True},),
    )
    assert installation.id_parameters == ()

    # The same parameter name on a different operation is NOT exempt: the exemption is the pair.
    tenant_route = Operation(
        operation_id="getTenantApiKey",
        method="get",
        template="/v1/api-keys/{key_id}",
        parameters=({"in": "path", "name": "key_id", "required": True},),
    )
    assert tenant_route.id_parameters == ("key_id",)

    # A header id is refused rather than quietly sent somewhere the route will not read it.
    in_a_header = Operation(
        operation_id="getThingByHeader",
        method="get",
        template="/v1/things",
        parameters=({"in": "header", "name": "owner_id", "required": False},),
    )
    with pytest.raises(AssertionError, match="cannot address"):
        name_in_every_id_parameter(in_a_header, world.b)


def test_a_parameter_declared_on_the_path_item_is_not_missed() -> None:
    """The merge, driven against a synthetic document, because this one declares none.

    OpenAPI lets a path item declare a parameter that every operation under it inherits. Reading
    only the operation's own list is a silent hole: the operation count would be unchanged, the
    tripwire would see no id parameter, and the call would name nothing while looking as though it
    had named everything.
    """
    item = {
        "parameters": [
            {"in": "query", "name": "owner_id"},
            {"in": "query", "name": "page"},
        ],
        "get": {
            "operationId": "listThings",
            "parameters": [{"in": "query", "name": "page", "schema": {"type": "integer"}}],
        },
    }
    merged = _merged_parameters(item, item["get"])
    assert {(str(p["name"]), str(p["in"])) for p in merged} == {
        ("owner_id", "query"),
        ("page", "query"),
    }
    # The operation's own declaration wins for a name it overrides.
    page = next(p for p in merged if p["name"] == "page")
    assert page.get("schema") == {"type": "integer"}
    assert Operation("listThings", "get", "/v1/things", merged).id_parameters == ("owner_id",)


# ------------------------------------------------------------------------------- the exit check


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_neither_tenant_reads_the_others_rows_or_secrets_through_the_api(
    world: World, caller: str
) -> None:
    """The exit-check assertion of this task (phase 1 exit-check line 2).

    Every ``GET`` of the document, called with the caller's session and with its API key, naming
    the other tenant's ids wherever the document has an id parameter; no response may carry any id
    or planted value of the other tenant, and the planted secret value is scanned for across the
    whole run.
    """
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    replies = await call_every_get(world, me, them)

    exercised = {r.operation_id for r in replies}
    assert exercised == {o.operation_id for o in operations("get")}, sorted(exercised)
    assert len(replies) == 2 * len(operations("get"))

    leaks = [
        f"{r.operation_id} ({r.credential}, {r.status}): {r.carries(them.planted_values)}"
        for r in replies
        if r.carries(them.planted_values)
    ]
    assert leaks == []
    # The planted secret and the row marker, asked of the whole run at once rather than per
    # response, because the ticket's assertion is about the run. The comparison is reduced to a
    # list of labels first: an `assert x not in y` on the value itself puts the secret into
    # pytest's own introspection of the failed comparison.
    everything = "\n".join(r.text for r in replies)
    across_the_run = Reply("the whole run", "both", 0, everything)
    assert across_the_run.carries(them.planted_values) == []


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_every_get_answered_exactly_what_this_suite_expects_of_it(
    world: World, caller: str
) -> None:
    """Per operation, not "any refusal will do".

    This is the control that makes the scan above mean something. A scan for the other tenant's
    values finds nothing in an error body, so if the resolver stopped admitting either credential
    — a wiring change, an expired seed, a tenancy read that started refusing — every protected
    call would answer 401, the scan would be clean, and the exit check would pass while testing
    nothing. Asserting each operation's expected status makes that failure loud.

    A fault is called out separately, because a route that crashed on the other tenant's id would
    otherwise read as a clean scan.
    """
    me: Tenant = getattr(world, caller)
    replies = await call_every_get(world, me, world.other(me))
    # A 5xx is a fault unless an operation above declares it (none does since oaf-api#31 built
    # exports; ``getTenantExport`` used to answer 503 while they were not).
    faults = [
        f"{r.operation_id} ({r.credential}): {r.status}"
        for r in replies
        if r.status >= 500 and r.status != expected_status(r.operation_id, r.credential)
    ]
    assert faults == []
    unexpected = [
        f"{r.operation_id} ({r.credential}): {r.status}, expected "
        f"{expected_status(r.operation_id, r.credential)}"
        for r in replies
        if r.status != expected_status(r.operation_id, r.credential)
    ]
    assert unexpected == []
    assert set(EXPECTED_STATUS) == {o.operation_id for o in operations("get")}


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_both_of_the_callers_credentials_are_really_admitted(
    world: World, caller: str
) -> None:
    """The positive control: the API let this caller in, with each of its two credentials.

    ``getVaultStatus`` runs the operator check *inside* the handler, so
    ``403 auth.operator_required`` is only reachable once M01's resolver has admitted the
    credential and M2's tenant state has been read. That makes it the one answer in the phase 1
    document that tells "admitted, then refused" from "never admitted" — which a 401 or a 404
    does not.

    The negative half is in the same test: the same value with its tenant part edited answers 401,
    so the 403 above is about this credential and not about a door that is open to anybody.
    """
    me: Tenant = getattr(world, caller)
    path = next(o.template for o in operations("get") if o.operation_id == ADMISSION_PROOF)
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            for credential, bearer in (
                ("session", me.session_bearer),
                ("api_key", me.api_key_bearer),
            ):
                admitted = await client.get(path, headers={"Authorization": f"Bearer {bearer}"})
                assert admitted.status_code == 403, (credential, admitted.status_code)
                assert admitted.json()["error"]["code"] == "auth.operator_required", credential

                # The tenant part of the value, edited: a credential the resolver cannot admit.
                edited = bearer[:9] + ("0" if bearer[9] != "0" else "1") + bearer[10:]
                refused = await client.get(path, headers={"Authorization": f"Bearer {edited}"})
                assert refused.status_code == 401, (credential, refused.status_code)
                assert refused.json()["error"]["code"] == "auth.unauthenticated", credential
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


# ------------------------------------------------------------- the GETs that take a tenant's id


@dataclass(frozen=True)
class Answer:
    """One reply, reduced to what two replies are compared on and what the leak scan reads."""

    status: int
    # The ``error`` object without its ``request_id``, which differs on every request by design.
    # Everything else in it -- code, message, message key, details -- is compared whole, because an
    # existence oracle can sit in a detail as easily as in the status.
    error: tuple[tuple[str, str], ...] | None
    text: str

    @property
    def code(self) -> str | None:
        encoded = dict(self.error or ()).get("code")
        return None if encoded is None else str(json.loads(encoded))


async def _ask(client: httpx.AsyncClient, bearer: str, path: str) -> Answer:
    reply = await client.get(path, headers={"Authorization": f"Bearer {bearer}"})
    error: tuple[tuple[str, str], ...] | None = None
    if reply.status_code >= 400:
        body = reply.json()["error"]
        error = tuple(
            sorted(
                (str(k), json.dumps(v, sort_keys=True))
                for k, v in body.items()
                if k != "request_id"
            )
        )
    return Answer(status=reply.status_code, error=error, text=_scannable(reply))


def _plant_buyer(world: World, publisher: Tenant) -> tuple[str, str]:
    """A buyer of ``publisher``, written where ``create_buyer_tenant`` writes one: the authority
    row M1 and the definers read (``oaf.tenant_links``) and M2's own row. Planted as the cluster
    administrator because ``createBuyerTenant`` needs a vault this process does not build (see
    ``build_tenancy``). Returns the buyer's id and its name, which is a value of the publisher's
    that a reply to anybody else must not carry."""
    buyer = uuid.uuid4()
    name = f"{publisher.marker}-buyer-{buyer.hex[:8]}"
    world.su.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, parent_id, state) VALUES (%s, %s, 'active')",
        (buyer, publisher.uuid),
    )
    world.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id) VALUES (%s, %s, 'buyer', %s)",
        (buyer, name, publisher.uuid),
    )
    return from_uuid(buyer, "ten"), name


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_buyer_answers_as_a_buyer_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getBuyerTenant`` naming the other tenant's real buyer answers exactly what it answers for
    an id that names nothing (A59, ruled 2026-11-01), so the reply is not an existence oracle.

    Two positive controls, so the refusal is about the wall and not about a door that refuses
    everybody: the other tenant reads its own buyer through the same route, and the caller -- with
    each credential -- reads a buyer of its own. Without the first, a buyer that was never planted
    would be "not found" for the right answer and the wrong reason.
    """
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _plant_buyer(world, them)
    mine, _ = _plant_buyer(world, me)
    secrets = {**them.planted_values, "buyer id": theirs, "buyer name": their_name}

    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            own = await _ask(client, them.session_bearer, f"/v1/buyer-tenants/{theirs}")
            assert own.status == 200, own.status
            assert theirs in own.text and their_name in own.text

            for credential, bearer in (
                ("session", me.session_bearer),
                ("api_key", me.api_key_bearer),
            ):
                admitted = await _ask(client, bearer, f"/v1/buyer-tenants/{mine}")
                assert admitted.status == 200, (credential, admitted.status, admitted.code)

                victim = await _ask(client, bearer, f"/v1/buyer-tenants/{theirs}")
                assert (victim.status, victim.code) == (404, "tenant.not_found"), credential
                # A well-formed id naming nothing, a value that is not an id at all, and the other
                # tenant's own workspace id (which is no buyer of the caller's either).
                for label, other in (
                    ("missing", new_id("ten")),
                    ("malformed", "not-a-tenant-id"),
                    ("their workspace", them.tenant_id),
                ):
                    answer = await _ask(client, bearer, f"/v1/buyer-tenants/{other}")
                    assert (answer.status, answer.error) == (victim.status, victim.error), (
                        credential,
                        label,
                        answer.status,
                        answer.code,
                    )
                leaked = Reply("getBuyerTenant", credential, victim.status, victim.text)
                assert leaked.carries(secrets) == [], credential
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


def _plant_export(world: World, owner: Tenant) -> str:
    """One export of ``owner``, as the cluster administrator: planted rather than started, so the
    test needs no run history source (this app has no service token for oaf-orchestrator).
    Finished, because the world already holds one queued export per tenant and only one may be
    in progress (``exports_one_in_progress``)."""
    export = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by, state, finished_at, "
        "error) VALUES (%s, %s, %s, 'failed', now(), 'platform.unavailable')",
        (owner.uuid, export, owner.marker),
    )
    return from_uuid(export, "exp")


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_export_answers_as_an_export_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getTenantExport`` naming the other tenant's real export answers exactly what it answers
    for an export id that names nothing, with each of the caller's credentials.

    The positive control is the other tenant reading its own export: 200, carrying the export's id
    (oaf-api#31), so the equality is between a real export and a missing one, not two refusals.
    The API key's 403 is the owner-only kind check, which runs before any id is read.
    """
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs = _plant_export(world, them)
    secrets = {**them.planted_values, "export id": theirs}

    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            own = await _ask(client, them.session_bearer, f"/v1/tenant/exports/{theirs}")
            assert own.status == 200, own.status
            assert theirs in own.text

            for credential, bearer in (
                ("session", me.session_bearer),
                ("api_key", me.api_key_bearer),
            ):
                victim = await _ask(client, bearer, f"/v1/tenant/exports/{theirs}")
                assert victim.status == {"session": 404, "api_key": 403}[credential], (
                    credential,
                    victim.status,
                )
                for label, other in (("missing", new_id("exp")), ("malformed", "not-an-export")):
                    answer = await _ask(client, bearer, f"/v1/tenant/exports/{other}")
                    assert (answer.status, answer.error) == (victim.status, victim.error), (
                        credential,
                        label,
                        answer.status,
                        answer.code,
                    )
                leaked = Reply("getTenantExport", credential, victim.status, victim.text)
                assert leaked.carries(secrets) == [], credential
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


# ------------------------------------------------------------- M1's GETs that take a tenant's id


def _team_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted team (``PLANTS``): its public id and its name, the row marker."""
    row = world.su.execute(
        "SELECT id, name FROM m01_identity.teams WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no team planted for {owner.label}"
    return from_uuid(row[0], "team"), str(row[1])


async def _same_as_nothing(
    world: World,
    caller: str,
    operation_id: str,
    path_for: Callable[[str], str],
    their_id: str,
    my_id: str,
    absent: tuple[tuple[str, str], ...],
    refusal: tuple[int, str],
    secrets: Mapping[str, str],
    my_ids: Mapping[str, str] | None = None,
) -> None:
    """The shared shape of the three tests below.

    The victim's real id is answered exactly as ids that name nothing, with each of the caller's
    credentials, and the reply carries none of the victim's values. Two positive controls make the
    refusal about the wall: the victim reads its own id through the same route (200, carrying it),
    and the caller reads its own (200).
    """
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            own = await _ask(client, them.session_bearer, path_for(their_id))
            assert own.status == 200, (own.status, own.code)

            for credential, bearer in (
                ("session", me.session_bearer),
                ("api_key", me.api_key_bearer),
            ):
                mine = (my_ids or {}).get(credential, my_id)
                admitted = await _ask(client, bearer, path_for(mine))
                assert admitted.status == 200, (credential, admitted.status, admitted.code)

                victim = await _ask(client, bearer, path_for(their_id))
                assert (victim.status, victim.code) == refusal, (credential, victim.status)
                for label, other in absent:
                    answer = await _ask(client, bearer, path_for(other))
                    assert (answer.status, answer.error) == (victim.status, victim.error), (
                        credential,
                        label,
                        answer.status,
                        answer.code,
                    )
                leaked = Reply(operation_id, credential, victim.status, victim.text)
                assert leaked.carries(secrets) == [], credential
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_team_answers_as_a_team_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getTeam`` naming the other tenant's real team answers as a team id that names nothing."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _team_of(world, them)
    mine, _ = _team_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getTeam",
        lambda team: f"/v1/teams/{team}",
        theirs,
        mine,
        (
            ("missing", new_id("team")),
            ("malformed", "not-a-team-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "auth.team_not_found"),
        {**them.planted_values, "team id": theirs, "team name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_filtering_members_by_the_other_tenants_team_answers_as_a_missing_team(
    world: World, caller: str
) -> None:
    """``listMembers?team_id=`` naming the other tenant's real team answers as a missing team, so
    the filter is not an existence oracle for another tenant's teams."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _team_of(world, them)
    mine, _ = _team_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listMembers",
        lambda team: f"/v1/members?team_id={team}",
        theirs,
        mine,
        (
            ("missing", new_id("team")),
            ("malformed", "not-a-team-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "auth.team_not_found"),
        {**them.planted_values, "team id": theirs, "team name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_resource_access_answers_as_a_resource_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getResourceAccess`` naming the other tenant's real resource (``PLANTS``: kind ``agent``,
    id the row marker, shared with its team) answers as a resource that names nothing, so neither
    the resource nor who it is shared with crosses the wall."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    their_team, their_team_name = _team_of(world, them)
    await _same_as_nothing(
        world,
        caller,
        "getResourceAccess",
        lambda target: f"/v1/access/agent/{target}",
        them.marker,
        me.marker,
        (("missing", f"absent-{uuid.uuid4().hex[:12]}"), ("their workspace", them.tenant_id)),
        (404, "auth.resource_not_found"),
        {**them.planted_values, "team id": their_team, "team name": their_team_name},
    )


# ------------------------------------------------------------- M4's GETs that take a provider id


def _provider_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted provider (``PLANTS``): its public id and its name, the row marker."""
    row = world.su.execute(
        "SELECT id, name FROM m04_providers.providers WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no provider planted for {owner.label}"
    return from_uuid(row[0], "prv"), str(row[1])


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_provider_answers_as_a_provider_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getProvider`` naming the other tenant's real provider answers as an id that names
    nothing, so the answer is no oracle for which providers another workspace has configured."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _provider_of(world, them)
    mine, _ = _provider_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getProvider",
        lambda provider: f"/v1/providers/{provider}",
        theirs,
        mine,
        (
            ("missing", new_id("prv")),
            ("malformed", "not-a-provider-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "provider.not_found"),
        {**them.planted_values, "provider id": theirs, "provider name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_provider_in_the_model_list_answers_as_a_missing_provider(
    world: World, caller: str
) -> None:
    """``listModels`` with ``provider_id`` naming the other tenant's real provider answers as a
    provider that does not exist; with ``cheaper_than_provider_id`` naming it, as a reference that
    does not exist -- the same page, so the comparison is no oracle for another workspace's
    providers or their models (OpenAgenticFramework#653)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _provider_of(world, them)
    mine, _ = _provider_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listModels",
        lambda provider: f"/v1/models?provider_id={provider}",
        theirs,
        mine,
        (
            ("missing", new_id("prv")),
            ("malformed", "not-a-provider-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "provider.not_found"),
        {**them.planted_values, "provider id": theirs, "provider name": their_name},
    )
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            for bearer in (me.session_bearer, me.api_key_bearer):

                def reference(provider: str) -> str:
                    return (
                        f"/v1/models?cheaper_than_provider_id={provider}"
                        "&cheaper_than_model_name=any-model"
                    )

                headers = {"Authorization": f"Bearer {bearer}"}
                victim = await client.get(reference(theirs), headers=headers)
                missing = await client.get(reference(new_id("prv")), headers=headers)
                assert victim.status_code == missing.status_code == 200
                assert victim.json() == missing.json()
                leaked = Reply("listModels", "both", victim.status_code, _scannable(victim))
                assert leaked.carries(them.planted_values) == []
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_provider_models_answer_as_a_provider_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``listProviderModels`` on the other tenant's real provider answers as a missing provider,
    so the catalogue a workspace holds does not leak through the model listing either."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _provider_of(world, them)
    mine, _ = _provider_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listProviderModels",
        lambda provider: f"/v1/providers/{provider}/models",
        theirs,
        mine,
        (
            ("missing", new_id("prv")),
            ("malformed", "not-a-provider-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "provider.not_found"),
        {**them.planted_values, "provider id": theirs, "provider name": their_name},
    )


# ------------------------------------------------------ M6's GET that takes an agent id


def _agent_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted agent (``PLANTS``): its public id and its name, the row marker."""
    row = world.su.execute(
        "SELECT id, name FROM m06_agents.agents WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no agent planted for {owner.label}"
    return from_uuid(row[0], "agt"), str(row[1])


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_answers_as_an_agent_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getAgent`` naming the other tenant's real agent answers as an id that names nothing, so
    the answer is no oracle for which agents another workspace has built.

    The id is read back from the planted row rather than taken from ``Tenant.agent_id``, so what
    is named is what the database actually holds -- the same reading the provider and team tests
    take of their own plants.
    """
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    assert theirs == them.agent_id, "the seeded agent id and the planted row disagree"
    await _same_as_nothing(
        world,
        caller,
        "getAgent",
        lambda agent: f"/v1/agents/{agent}",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {**them.planted_values, "agent id": theirs, "agent name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_knowledge_answers_as_a_missing_agent(
    world: World, caller: str
) -> None:
    """``getAgentKnowledge`` naming the other tenant's real agent answers as an id that names
    nothing, and carries none of its planted knowledge source (whose name and text are the
    tenant's marker). The victim reads its own and gets that source back."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getAgentKnowledge",
        lambda agent: f"/v1/agents/{agent}/knowledge",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {**them.planted_values, "agent id": theirs, "agent name": their_name},
    )


# ------------------------------------------------ M6's version GETs (oaf-api#47)


def _plant_frozen_version(world: World, owner: Tenant) -> int:
    """A second version of ``owner``'s planted agent whose definition is a real ``FrozenAgent``
    carrying the tenant's marker as its name and prompt, so ``getAgentVersion`` can answer the
    owner with a 200 (the planted version 1 holds only ``{"marker": ...}``, which is no frozen
    agent) and a read that crossed the wall would carry the marker."""
    theirs, _ = _agent_of(world, owner)
    frozen = FrozenAgent(
        configuration=AgentConfiguration(name=owner.marker, prompt=owner.marker),
        model=ModelSettings(
            model=ModelChoice(provider_id="prv_" + "0" * 32, model_name="isolation"),
            provider_ids=frozenset({"prv_" + "0" * 32}),
        ),
        engine_id="minimal",
        engine_version="0.3.0",
    )
    world.su.execute(
        "INSERT INTO m06_agents.agent_versions (tenant_id, agent_id, version, definition, "
        "created_by) VALUES (%s, %s, 2, %s::jsonb, 'usr_planted')",
        (owner.uuid, to_uuid(theirs, "agt"), frozen.model_dump_json()),
    )
    return 2


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_has_no_versions_to_list(world: World, caller: str) -> None:
    """``listAgentVersions`` naming the other tenant's real agent answers as an agent that does
    not exist, and carries neither the agent nor anything of its planted version."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listAgentVersions",
        lambda agent: f"/v1/agents/{agent}/versions",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {**them.planted_values, "agent id": theirs, "agent name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_version_answers_as_a_missing_agent(
    world: World, caller: str
) -> None:
    """``getAgentVersion`` naming the other tenant's real agent and a version it really has
    answers as an agent id that names nothing, and carries none of the frozen definition."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    version = _plant_frozen_version(world, them)
    assert _plant_frozen_version(world, me) == version
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getAgentVersion",
        lambda agent: f"/v1/agents/{agent}/versions/{version}",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {**them.planted_values, "agent id": theirs, "agent name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_has_no_newer_versions_to_offer(
    world: World, caller: str
) -> None:
    """``getAgentNewerVersions`` naming the other tenant's real agent answers as an agent that
    does not exist."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getAgentNewerVersions",
        lambda agent: f"/v1/agents/{agent}/newer-versions",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {**them.planted_values, "agent id": theirs, "agent name": their_name},
    )


# ------------------------------------------------- M8's workflow GETs (oaf-api#57)


def _workflow_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted workflow (``PLANTS``): its public id and its name, the row marker."""
    row = world.su.execute(
        "SELECT id, name FROM m08_workflows.workflows WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no workflow planted for {owner.label}"
    return from_uuid(row[0], "wf"), str(row[1])


def _plant_frozen_workflow(world: World, owner: Tenant) -> int:
    """Version 2 of ``owner``'s planted workflow as a real ``FrozenWorkflow`` named with the
    tenant's marker, so ``getWorkflowVersion`` answers the owner 200 (the planted version 1 holds
    only ``{"marker": ...}``) and a read that crossed the wall would carry the marker."""
    theirs, _ = _workflow_of(world, owner)
    frozen = FrozenWorkflow(
        workflow_id=theirs,
        version=2,
        test_snapshot_id=None,
        name=owner.marker,
        nodes=[],
        edges=[],
        settings=WorkflowSettings(),
        agent_pins={},
        workflow_pins={},
        error_workflow=None,
        tool_pins={},
        bound_connections=[],
        expression_language_version="isolation",
        workflow_image_version="isolation",
        content_hash="0" * 64,
    )
    world.su.execute(
        "INSERT INTO m08_workflows.workflow_versions (tenant_id, workflow_id, version, frozen, "
        "published_by) VALUES (%s, %s, 2, %s::jsonb, 'usr_planted')",
        (owner.uuid, to_uuid(theirs, "wf"), frozen.model_dump_json()),
    )
    return 2


_WORKFLOW_ABSENT = (
    ("missing", new_id("wf")),
    ("malformed", "not-a-workflow-id"),
)


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_workflow_answers_as_a_workflow_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getWorkflow`` naming the other tenant's real workflow answers as an id that names
    nothing, and carries none of its values."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _workflow_of(world, them)
    mine, _ = _workflow_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getWorkflow",
        lambda wf: f"/v1/workflows/{wf}",
        theirs,
        mine,
        (*_WORKFLOW_ABSENT, ("their workspace", them.tenant_id)),
        (404, "workflow.not_found"),
        {**them.planted_values, "workflow id": theirs, "workflow name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_workflow_has_no_versions_to_list(
    world: World, caller: str
) -> None:
    """``listWorkflowVersions`` naming the other tenant's real workflow answers as a workflow
    that does not exist."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _workflow_of(world, them)
    mine, _ = _workflow_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listWorkflowVersions",
        lambda wf: f"/v1/workflows/{wf}/versions",
        theirs,
        mine,
        (*_WORKFLOW_ABSENT, ("their workspace", them.tenant_id)),
        (404, "workflow.not_found"),
        {**them.planted_values, "workflow id": theirs, "workflow name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_workflow_has_no_samples_to_list(world: World, caller: str) -> None:
    """``listSampleData`` naming the other tenant's real workflow, which has a planted pinned
    sample, answers as a workflow that does not exist and carries none of the sample."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _workflow_of(world, them)
    mine, _ = _workflow_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listSampleData",
        lambda wf: f"/v1/workflows/{wf}/samples",
        theirs,
        mine,
        (*_WORKFLOW_ABSENT, ("their workspace", them.tenant_id)),
        (404, "workflow.not_found"),
        {**them.planted_values, "workflow id": theirs, "workflow name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_workflow_version_answers_as_a_missing_version(
    world: World, caller: str
) -> None:
    """``getWorkflowVersion`` naming the other tenant's real workflow and a version it really has
    answers as a version that does not exist (section 3's one error for this read), and carries
    none of the frozen graph."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    version = _plant_frozen_workflow(world, them)
    assert _plant_frozen_workflow(world, me) == version
    theirs, their_name = _workflow_of(world, them)
    mine, _ = _workflow_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getWorkflowVersion",
        lambda wf: f"/v1/workflows/{wf}/versions/{version}",
        theirs,
        mine,
        (*_WORKFLOW_ABSENT, ("their workspace", them.tenant_id)),
        (404, "workflow.version_not_found"),
        {**them.planted_values, "workflow id": theirs, "workflow name": their_name},
    )


def _plant_test_snapshot(world: World, owner: Tenant) -> str:
    """A real ``FrozenWorkflow`` test snapshot of ``owner``'s planted workflow, named with the
    tenant's marker (the planted row holds only ``{"marker": ...}``), so
    ``getWorkflowTestSnapshot`` answers the owner 200 and a read that crossed the wall would carry
    the marker. Its public ``wfs_`` id."""
    theirs, _ = _workflow_of(world, owner)
    snapshot = new_id("wfs")
    frozen = FrozenWorkflow(
        workflow_id=theirs,
        version=None,
        test_snapshot_id=snapshot,
        name=owner.marker,
        nodes=[],
        edges=[],
        settings=WorkflowSettings(),
        agent_pins={},
        workflow_pins={},
        error_workflow=None,
        tool_pins={},
        bound_connections=[],
        expression_language_version="isolation",
        workflow_image_version="isolation",
        content_hash="0" * 64,
    )
    world.su.execute(
        "INSERT INTO m08_workflows.workflow_test_snapshots (tenant_id, id, workflow_id, "
        "draft_revision, frozen, created_by, release_generation) "
        "VALUES (%s, %s, %s, 1, %s::jsonb, 'usr_planted', %s)",
        (
            owner.uuid,
            to_uuid(snapshot, "wfs"),
            to_uuid(theirs, "wf"),
            frozen.model_dump_json(),
            TEST_GENERATION,  # as a freeze records it (OpenAgenticFramework#34)
        ),
    )
    return snapshot


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_test_snapshot_answers_as_a_missing_snapshot(
    world: World, caller: str
) -> None:
    """``getWorkflowTestSnapshot`` naming the other tenant's real workflow and a snapshot of it
    answers as a snapshot that does not exist, and carries none of the frozen graph; so does the
    caller's own workflow with the other tenant's snapshot (the snapshot must be the path
    workflow's)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    their_snap = _plant_test_snapshot(world, them)
    my_snap = _plant_test_snapshot(world, me)
    theirs, their_name = _workflow_of(world, them)
    mine, _ = _workflow_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getWorkflowTestSnapshot",
        lambda pair: f"/v1/workflows/{pair}",
        f"{theirs}/test-snapshots/{their_snap}",
        f"{mine}/test-snapshots/{my_snap}",
        (
            ("missing", f"{mine}/test-snapshots/{new_id('wfs')}"),
            ("malformed", f"{mine}/test-snapshots/not-a-snapshot-id"),
            ("their snapshot on my workflow", f"{mine}/test-snapshots/{their_snap}"),
            ("their workspace", f"{mine}/test-snapshots/{them.tenant_id}"),
        ),
        (404, "workflow.snapshot_not_found"),
        {**them.planted_values, "workflow id": theirs, "workflow name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_workflow_has_no_newer_versions_to_offer(
    world: World, caller: str
) -> None:
    """``getWorkflowNewerVersions`` naming the other tenant's real workflow answers as a workflow
    that does not exist (oaf-api#58)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _workflow_of(world, them)
    mine, _ = _workflow_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getWorkflowNewerVersions",
        lambda wf: f"/v1/workflows/{wf}/newer-versions",
        theirs,
        mine,
        (*_WORKFLOW_ABSENT, ("their workspace", them.tenant_id)),
        (404, "workflow.not_found"),
        {**them.planted_values, "workflow id": theirs, "workflow name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
@pytest.mark.parametrize(
    ("operation", "suffix"),
    [
        ("listWorkflowTests", "tests"),
        ("listWorkflowTestResults", "tests/results"),
        ("listWorkflowMemory", "memory"),
    ],
)
async def test_the_other_tenants_workflow_has_no_tests_or_results_to_list(
    world: World, caller: str, operation: str, suffix: str
) -> None:
    """Both test lists naming the other tenant's real workflow answer as a workflow that does not
    exist (oaf-api#60), and carry none of its planted test or result. So does the list of what it
    remembers (oaf-api#112)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _workflow_of(world, them)
    mine, _ = _workflow_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        operation,
        lambda wf: f"/v1/workflows/{wf}/{suffix}",
        theirs,
        mine,
        (*_WORKFLOW_ABSENT, ("their workspace", them.tenant_id)),
        (404, "workflow.not_found"),
        {**them.planted_values, "workflow id": theirs, "workflow name": their_name},
    )


# ------------------------------------------------- M6's thread GETs (S32, oaf-api#326)


def _thread_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted thread (``PLANTS``): its public id and its key, the row marker."""
    row = world.su.execute(
        "SELECT id, thread_key FROM m06_agents.threads WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no thread planted for {owner.label}"
    return from_uuid(row[0], "thr"), str(row[1])


def _key_thread_of(world: World, owner: Tenant) -> str:
    """A thread of ``owner``'s planted agent created by ``owner``'s own API key (its owner in
    boundary form is the key's id): the one kind of thread a key reads."""
    agent, _ = _agent_of(world, owner)
    row = world.su.execute(
        "INSERT INTO m06_agents.threads (tenant_id, agent_id, creator_user_id, thread_key) "
        "VALUES (%s, %s, %s, %s) RETURNING id",
        (owner.uuid, to_uuid(agent, "agt"), owner.api_key.actor.id, f"{owner.marker}-key"),
    ).fetchone()
    assert row is not None
    return from_uuid(row[0], "thr")


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_has_no_threads_to_list(world: World, caller: str) -> None:
    """``listThreads`` naming the other tenant's real agent answers as an agent that does not
    exist, and carries neither the agent nor its planted thread's key."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    their_thread, their_key = _thread_of(world, them)
    await _same_as_nothing(
        world,
        caller,
        "listThreads",
        lambda agent: f"/v1/agents/{agent}/threads",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {
            **them.planted_values,
            "agent id": theirs,
            "agent name": their_name,
            "thread id": their_thread,
            "thread key": their_key,
        },
    )


@pytest.mark.parametrize("caller", ["a", "b"])
@pytest.mark.parametrize(
    ("operation", "suffix"),
    [("listAgentTests", "tests"), ("listAgentTestResults", "tests/results")],
)
async def test_the_other_tenants_agent_has_no_tests_or_results_to_list(
    world: World, caller: str, operation: str, suffix: str
) -> None:
    """Both test lists naming the other tenant's real agent answer as an agent that does not
    exist (oaf-api#51), and carry neither the agent nor its name."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        operation,
        lambda agent: f"/v1/agents/{agent}/{suffix}",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {**them.planted_values, "agent id": theirs, "agent name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_thread_answers_as_a_thread_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``listThreadMessages`` naming the other tenant's real thread answers as a thread id that
    names nothing, and carries none of its turns."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_key = _thread_of(world, them)
    mine, _ = _thread_of(world, me)
    assert theirs == them.thread_id, "the seeded thread id and the planted row disagree"
    # An API key reads only threads its own key created, never its minting user's (oaf-api#50),
    # so its positive control is a thread of the key's own.
    keys_own = _key_thread_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listThreadMessages",
        lambda thread: f"/v1/threads/{thread}/messages",
        theirs,
        mine,
        (
            ("missing", new_id("thr")),
            ("malformed", "not-a-thread-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "thread.not_found"),
        {**them.planted_values, "thread id": theirs, "thread key": their_key},
        my_ids={"api_key": keys_own},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_has_no_notes_to_list(world: World, caller: str) -> None:
    """``listAgentNotes`` naming the other tenant's real agent answers as an agent that does not
    exist, and carries neither the agent nor its planted note's text (oaf-api#50)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listAgentNotes",
        lambda agent: f"/v1/agents/{agent}/notes",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {**them.planted_values, "agent id": theirs, "agent name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_agent_has_no_host_grants_to_list(
    world: World, caller: str
) -> None:
    """``listAgentHostGrants`` naming the other tenant's real agent answers as an agent that does
    not exist, and carries neither the agent nor a host it was granted (OpenAgenticFramework#55)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _agent_of(world, them)
    mine, _ = _agent_of(world, me)
    their_host = f"g{uuid.uuid4().hex[:12]}.example.test"
    world.su.execute(
        "INSERT INTO m06_agents.host_grants (tenant_id, agent_id, host, granted_by, from_run_id) "
        "VALUES (%s, %s, %s, 'usr_' || md5('planted'), 'run_planted')",
        (them.uuid, to_uuid(theirs, "agt"), their_host),
    )
    await _same_as_nothing(
        world,
        caller,
        "listAgentHostGrants",
        lambda agent: f"/v1/agents/{agent}/host-grants",
        theirs,
        mine,
        (
            ("missing", new_id("agt")),
            ("malformed", "not-an-agent-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "agent.not_found"),
        {
            **them.planted_values,
            "agent id": theirs,
            "agent name": their_name,
            "granted host": their_host,
        },
    )


# ------------------------------------------------- M5's GET that takes a connection id


def _connection_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted connection (``PLANTS``): its public id and its name, the row marker."""
    row = world.su.execute(
        "SELECT id, name FROM m05_tools.connections WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no connection planted for {owner.label}"
    return from_uuid(row[0], "conn"), str(row[1])


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_connection_answers_as_a_connection_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getConnection`` naming the other tenant's real connection answers as an id that names
    nothing, so the answer is no oracle for which connections another workspace holds -- and it
    carries none of the victim's values, the repository and the secret among them."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _connection_of(world, them)
    mine, _ = _connection_of(world, me)
    assert theirs == them.connection_id, "the seeded connection id and the planted row disagree"
    await _same_as_nothing(
        world,
        caller,
        "getConnection",
        lambda connection: f"/v1/connections/{connection}",
        theirs,
        mine,
        (
            ("missing", new_id("conn")),
            ("malformed", "not-a-connection-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "connection.not_found"),
        {**them.planted_values, "connection id": theirs, "connection name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_connection_lists_as_a_connection_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``listConnectionAssignments`` (OpenAgenticFramework#671) naming the other tenant's real
    connection answers as an id that names nothing, and carries none of its assignments."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _connection_of(world, them)
    mine, _ = _connection_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "listConnectionAssignments",
        lambda connection: f"/v1/connections/{connection}/assignments",
        theirs,
        mine,
        (
            ("missing", new_id("conn")),
            ("malformed", "not-a-connection-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "connection.not_found"),
        {**them.planted_values, "connection id": theirs, "connection name": their_name},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_target_lists_as_a_target_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``listTargetConnections`` (OpenAgenticFramework#671) naming the other tenant's real agent
    or workflow answers as a target that does not exist, and lists none of its connections."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    for kind, of, prefix in (("agent", _agent_of, "agt"), ("workflow", _workflow_of, "wf")):
        theirs, their_name = of(world, them)
        mine, _ = of(world, me)
        await _same_as_nothing(
            world,
            caller,
            "listTargetConnections",
            lambda target, kind=kind: (
                f"/v1/connection-assignments?target_kind={kind}&target_id={target}"
            ),
            theirs,
            mine,
            (
                ("missing", new_id(prefix)),
                ("malformed", f"not-a-{kind}-id"),
                ("their workspace", them.tenant_id),
            ),
            (404, "connection.assign_target_not_found"),
            {**them.planted_values, f"{kind} id": theirs, f"{kind} name": their_name},
        )


# ------------------------------------------- M5's MCP servers and the tools they import (#44)


def _mcp_server_of(world: World, owner: Tenant) -> tuple[str, str, uuid.UUID]:
    """``owner``'s planted MCP server (``PLANTS``): its public id, its name (the row marker) and
    the id of its planted snapshot."""
    row = world.su.execute(
        "SELECT m.id, m.name, s.id FROM m05_tools.mcp_servers m "
        "JOIN m05_tools.mcp_snapshots s ON s.mcp_server_id = m.id WHERE m.tenant_id = %s "
        "ORDER BY m.id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no MCP server planted for {owner.label}"
    return from_uuid(row[0], "mcps"), str(row[1]), row[2]


def _imported_tool_of(world: World, owner: Tenant) -> str:
    """A tool version of ``owner``'s planted server's snapshot, as an import writes one, with the
    owner's marker in its description: the id ``getTool`` and ``getToolVersion`` are asked for."""
    server, _, snapshot = _mcp_server_of(world, owner)
    tool_id = f"{server}.planted"
    descriptor = {
        "tool_id": tool_id,
        "name": "planted",
        "description": owner.marker,
        "schema_version": 1,
        "input_schema": {"type": "object"},
        "output_schema": {"type": "object"},
        "effect": "write_act",
        "hosts": [],
        "source": "mcp",
    }
    world.su.execute(
        "INSERT INTO m05_tools.tenant_tool_versions (tenant_id, tool_id, schema_version, source, "
        "mcp_snapshot_id, descriptor) VALUES (%s, %s, 1, 'mcp', %s, %s::jsonb) "
        "ON CONFLICT DO NOTHING",
        (owner.uuid, tool_id, snapshot, json.dumps(descriptor)),
    )
    return tool_id


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_mcp_server_answers_as_a_server_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getMcpServer`` naming the other tenant's real server answers as an id that names nothing,
    and carries none of its values (its name and URL hold the victim's marker)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name, _ = _mcp_server_of(world, them)
    mine, _, _ = _mcp_server_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getMcpServer",
        lambda server: f"/v1/mcp-servers/{server}",
        theirs,
        mine,
        (
            ("missing", new_id("mcps")),
            ("malformed", "not-an-mcp-server-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "mcp_server.not_found"),
        {**them.planted_values, "mcp server id": theirs, "mcp server name": their_name},
    )


@pytest.mark.parametrize("version", [False, True])
@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_imported_tool_answers_as_a_tool_that_does_not_exist(
    world: World, caller: str, version: bool
) -> None:
    """``getTool`` and ``getToolVersion`` naming the other tenant's MCP import answer exactly as a
    tool id that names nothing (``tool.not_found``), and carry none of its descriptor."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs = _imported_tool_of(world, them)
    mine = _imported_tool_of(world, me)
    suffix = "/versions/1" if version else ""
    await _same_as_nothing(
        world,
        caller,
        "getToolVersion" if version else "getTool",
        lambda tool: f"/v1/tools/{tool}{suffix}",
        theirs,
        mine,
        (
            ("missing", f"{new_id('mcps')}.planted"),
            ("malformed", "not-a-tool"),
            ("their workspace", them.tenant_id),
        ),
        (404, "tool.not_found"),
        {**them.planted_values, "tool id": theirs},
    )


# ------------------------------------------------------- M5's OpenAPI imports (oaf-api#66)


def _openapi_import_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted OpenAPI import (``PLANTS``): its public id and its name (the marker)."""
    row = world.su.execute(
        "SELECT id, name FROM m05_tools.openapi_imports WHERE tenant_id = %s ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no OpenAPI import planted for {owner.label}"
    return from_uuid(row[0], "opi"), str(row[1])


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_openapi_import_answers_as_an_import_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getOpenApiImport`` naming the other tenant's real import answers as an id that names
    nothing, and carries none of its values (its name and server URL hold the victim's marker)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name = _openapi_import_of(world, them)
    mine, _ = _openapi_import_of(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getOpenApiImport",
        lambda found: f"/v1/openapi-imports/{found}",
        theirs,
        mine,
        (
            ("missing", new_id("opi")),
            ("malformed", "not-an-openapi-import-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "openapi_import.not_found"),
        {**them.planted_values, "openapi import id": theirs, "openapi import name": their_name},
    )


# --------------------------------------------------- M13's audit reads, which filter on ids

# The three id filters ``listAuditEntries`` and ``exportAuditEntries`` take.
AUDIT_ID_FILTERS = ("actor_id", "target_id", "request_id")


def _plant_audit_entry(world: World, owner: Tenant) -> dict[str, str]:
    """One entry in ``owner``'s audit stream with ids nobody else holds, planted as the cluster
    administrator: the question is what the filter selects, not how a row arrived."""
    values = {
        "actor_id": new_id("usr"),
        "target_id": new_id("agt"),
        "request_id": f"req-{uuid.uuid4().hex}",
    }
    world.su.execute(
        "INSERT INTO m13_observability.audit_entries (tenant_id, actor_kind, actor_id, source, "
        "action, target_kind, target_id, at, request_id) VALUES (%s, 'user', %s, 'ui', "
        "'agent.updated', 'agent', %s, now(), %s)",
        (owner.uuid, values["actor_id"], values["target_id"], values["request_id"]),
    )
    return values


def _selected(path: str, reply: httpx.Response) -> list[str]:
    """The target ids a list page or a JSONL export selected."""
    if path.endswith("/export"):
        return [json.loads(line)["target_id"] for line in reply.text.splitlines() if line]
    return [str(item["entry"]["target_id"]) for item in reply.json()["items"]]


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_filtering_audit_by_the_other_tenants_ids_selects_nothing(
    world: World, caller: str
) -> None:
    """``listAuditEntries`` and ``exportAuditEntries`` filtered by the other tenant's real actor,
    target and request ids select nothing, exactly as ids that name nothing do.

    The positive control makes the empty answer about the wall: the victim filtering by the same
    ids gets its entry back, so each value really selects a row, just not across tenants.
    """
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs = _plant_audit_entry(world, them)
    secrets = {**them.planted_values, **{f"their {k}": v for k, v in theirs.items()}}
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            for path in ("/v1/audit", "/v1/audit/export"):
                for name in AUDIT_ID_FILTERS:
                    own = await client.get(
                        path,
                        params={name: theirs[name]},
                        headers={"Authorization": f"Bearer {them.session_bearer}"},
                    )
                    assert own.status_code == 200, (path, name, own.status_code)
                    assert _selected(path, own) == [theirs["target_id"]], (path, name)

                    for credential, bearer in (
                        ("session", me.session_bearer),
                        ("api_key", me.api_key_bearer),
                    ):
                        headers = {"Authorization": f"Bearer {bearer}"}
                        victim = await client.get(
                            path, params={name: theirs[name]}, headers=headers
                        )
                        nothing = await client.get(
                            path, params={name: f"absent-{uuid.uuid4().hex}"}, headers=headers
                        )
                        # The status first: a refusal's body is no page, and parsing it would
                        # fail with a JSON error that names neither the route nor the code.
                        where = (path, name, credential)
                        assert (victim.status_code, nothing.status_code) == (200, 200), where
                        assert _selected(path, victim) == [], where
                        assert _selected(path, nothing) == [], where
                        leaked = Reply(path, credential, victim.status_code, _scannable(victim))
                        assert leaked.carries(secrets) == [], (path, name, credential)
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


# ------------------------------------------------------------------------- M18's files (oaf-api#29)


def _plant_file(world: World, owner: Tenant) -> tuple[str, str, str]:
    """A stored file of ``owner``'s, planted as the cluster administrator (this process holds no
    vault, so no bytes are written and none is read here): its id, its name and its owner id."""
    file = uuid.uuid4()
    owner_id = "agt_" + uuid.uuid5(uuid.NAMESPACE_URL, owner.marker).hex
    name = f"{owner.marker}-file-{file.hex[:8]}.txt"
    world.su.execute(
        "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, content_type, "
        "max_size, size, digest, state, stored_at, object_salt) VALUES (%s, %s, 'agent', %s, %s, "
        "'text/plain', 4, 4, %s, 'stored', now(), %s)",
        (file, owner.uuid, owner_id, name, "0" * 64, bytes(16)),
    )
    return from_uuid(file, "fil"), name, owner_id


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_file_answers_as_a_file_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getFile`` naming the other tenant's real file answers exactly as a file id that names
    nothing, and carries none of its values."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name, their_owner = _plant_file(world, them)
    mine, _, _ = _plant_file(world, me)
    await _same_as_nothing(
        world,
        caller,
        "getFile",
        lambda file: f"/v1/files/{file}",
        theirs,
        mine,
        (
            ("missing", new_id("fil")),
            ("malformed", "not-a-file-id"),
            ("their workspace", them.tenant_id),
        ),
        (404, "file.not_found"),
        {**them.planted_values, "file id": theirs, "file name": their_name, "owner": their_owner},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_listing_the_other_tenants_owner_selects_none_of_its_files(
    world: World, caller: str
) -> None:
    """``listFiles`` filtered on the other tenant's owner is the caller's own (empty) list: the
    filter names an owner, and the wall decides whose files it can select. The victim's own
    listing of the same owner carries its file, and the caller's of its own owner carries the
    caller's, so the empty answer is about the wall."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name, their_owner = _plant_file(world, them)
    mine, _, my_owner = _plant_file(world, me)
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    path = "/v1/files?owner_kind=agent&owner_id={}"
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            own = await client.get(
                path.format(their_owner),
                headers={"Authorization": f"Bearer {them.session_bearer}"},
            )
            assert [i["id"] for i in own.json()["items"]] == [theirs]
            for _credential, bearer in (
                ("session", me.session_bearer),
                ("api_key", me.api_key_bearer),
            ):
                headers = {"Authorization": f"Bearer {bearer}"}
                mine_listed = await client.get(path.format(my_owner), headers=headers)
                assert [i["id"] for i in mine_listed.json()["items"]] == [mine]
                reply = await client.get(path.format(their_owner), headers=headers)
                assert reply.status_code == 200
                assert reply.json()["items"] == []
                text = _scannable(reply)
                for value in (theirs, their_name, them.tenant_id, str(them.uuid)):
                    assert value not in text
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_a_link_cannot_be_carried_to_the_other_tenants_file(
    world: World, caller: str
) -> None:
    """``downloadFileContent`` takes no bearer: a signed link is the credential, and this
    process can sign none -- the link-signing key is sealed by M3 under the installation key, and
    ``app_for`` configures no vault. So the per-operation question here is the oracle one: a link
    naming the other tenant's real file is answered exactly as one naming a file that does not
    exist, and carries none of its values. That a valid link reaches its own file and no other,
    with a key, is asserted end to end in ``tests/m18/test_routes.py``
    (``test_tenant_b_file_unreachable_from_a_by_id_link_or_guessed_link``) and by
    ``M18FilesSuite``."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_name, _ = _plant_file(world, them)
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)

    def link_to(file: str) -> str:
        query = f"link={new_id('lnk')}&secret={'s' * 43}&sig={'0' * 64}"
        return f"/v1/files/{file}/content?{query}"

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            victim = await client.get(link_to(theirs))
            missing = await client.get(link_to(new_id("fil")))
            assert victim.status_code == missing.status_code
            assert victim.json()["error"]["code"] == missing.json()["error"]["code"]
            for answer in (victim, missing):
                text = _scannable(answer)
                for value in (theirs, their_name, them.tenant_id, str(them.uuid)):
                    assert value not in text
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


# ------------------------------------------------- M15's GETs that take a conversation id


def _conversation_of(world: World, owner: Tenant) -> tuple[str, str]:
    """``owner``'s planted conversation (``PLANTS``): its public id and its target, the marker."""
    row = world.su.execute(
        "SELECT id, target_id FROM m15_assistant.conversations WHERE tenant_id = %s "
        "ORDER BY id LIMIT 1",
        (owner.uuid,),
    ).fetchone()
    assert row is not None, f"no conversation planted for {owner.label}"
    return from_uuid(row[0], "asc"), str(row[1])


async def _session_same_as_nothing(
    world: World,
    caller: str,
    path_for: Callable[[str], str],
    their_id: str,
    my_id: str,
    absent: tuple[tuple[str, str], ...],
    refusal: tuple[int, str],
    secrets: Mapping[str, str],
) -> None:
    """``_same_as_nothing`` for M15's reads, which admit a session alone: the victim's real id is
    answered to the caller's session exactly as ids that name nothing, with both positive
    controls; and the caller's API key gets one refusal of its kind for its own id and the
    victim's alike, so the key is no oracle either."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            own = await _ask(client, them.session_bearer, path_for(their_id))
            assert own.status == 200, (own.status, own.code)
            admitted = await _ask(client, me.session_bearer, path_for(my_id))
            assert admitted.status == 200, (admitted.status, admitted.code)
            victim = await _ask(client, me.session_bearer, path_for(their_id))
            assert (victim.status, victim.code) == refusal, victim.status
            for label, other in absent:
                answer = await _ask(client, me.session_bearer, path_for(other))
                assert (answer.status, answer.error) == (victim.status, victim.error), (
                    label,
                    answer.status,
                    answer.code,
                )
            assert Reply("m15", "session", victim.status, victim.text).carries(secrets) == []
            mine_by_key = await _ask(client, me.api_key_bearer, path_for(my_id))
            theirs_by_key = await _ask(client, me.api_key_bearer, path_for(their_id))
            assert mine_by_key.code == "auth.credential_kind_not_accepted"
            assert (theirs_by_key.status, theirs_by_key.error) == (
                mine_by_key.status,
                mine_by_key.error,
            )
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_conversation_answers_as_one_that_does_not_exist(
    world: World, caller: str
) -> None:
    """``getAssistantConversation`` naming the other tenant's real conversation answers as a
    conversation id that names nothing (the owner reads its own tenant's as an admin)."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_target = _conversation_of(world, them)
    mine, _ = _conversation_of(world, me)
    await _session_same_as_nothing(
        world,
        caller,
        lambda conversation: f"/v1/assistant/conversations/{conversation}",
        theirs,
        mine,
        (
            ("missing", new_id("asc")),
            ("malformed", "not-a-conversation"),
            ("their workspace", them.tenant_id),
        ),
        (404, "assistant.conversation_not_found"),
        {**them.planted_values, "conversation id": theirs, "target": their_target},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_conversation_has_no_turns_to_list(
    world: World, caller: str
) -> None:
    """``listAssistantTurns`` naming the other tenant's real conversation answers as a missing
    one and carries none of its turns."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, _ = _conversation_of(world, them)
    mine, _ = _conversation_of(world, me)
    await _session_same_as_nothing(
        world,
        caller,
        lambda conversation: f"/v1/assistant/conversations/{conversation}/turns",
        theirs,
        mine,
        (("missing", new_id("asc")), ("malformed", "not-a-conversation")),
        (404, "assistant.conversation_not_found"),
        {**them.planted_values, "conversation id": theirs},
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_filtering_changes_by_the_other_tenants_ids_selects_nothing(
    world: World, caller: str
) -> None:
    """``listAssistantChanges`` filtered by the other tenant's real conversation or target selects
    nothing, exactly as a conversation id that names nothing does. The positive control is a
    change of the caller's own owner, which the same filter returns."""
    me: Tenant = getattr(world, caller)
    them = world.other(me)
    theirs, their_target = _conversation_of(world, them)
    own_conversation = uuid.uuid4()
    own_target = f"agt_{uuid.uuid4().hex}"
    world.su.execute(
        "INSERT INTO m15_assistant.conversations (tenant_id, id, user_id, mode, run_id) "
        "VALUES (%s, %s, %s, 'build_agent', %s)",
        (me.uuid, own_conversation, me.session.actor.id, f"run_{own_conversation.hex}"),
    )
    world.su.execute(
        "INSERT INTO m15_assistant.changes (tenant_id, conversation_id, request_id, "
        "operation_id, target_kind, target_id, revision_after) VALUES (%s, %s, %s, "
        "'createAgent', 'agent', %s, 1)",
        (me.uuid, own_conversation, f"req_{own_conversation.hex}", own_target),
    )
    mine = from_uuid(own_conversation, "asc")
    app = app_for(world)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            for query in (f"conversation_id={mine}", f"target_id={own_target}"):
                found = await _ask(client, me.session_bearer, f"/v1/assistant/changes?{query}")
                assert found.status == 200 and own_target in found.text, query
            missing = await _ask(
                client, me.session_bearer, f"/v1/assistant/changes?conversation_id={new_id('asc')}"
            )
            assert (
                missing.status == 200 and json.loads(missing.text.split("\n", 1)[0])["items"] == []
            )
            for query in (f"conversation_id={theirs}", f"target_id={their_target}"):
                answer = await _ask(client, me.session_bearer, f"/v1/assistant/changes?{query}")
                assert (answer.status, answer.error) == (missing.status, missing.error), query
                assert json.loads(answer.text.split("\n", 1)[0])["items"] == [], query
                assert (
                    Reply("m15", "session", answer.status, answer.text).carries(
                        {**them.planted_values, "conversation id": theirs}
                    )
                    == []
                )
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()
        world.su.execute(
            "DELETE FROM m15_assistant.changes WHERE conversation_id = %s", (own_conversation,)
        )
        world.su.execute(
            "DELETE FROM m15_assistant.conversations WHERE id = %s", (own_conversation,)
        )
