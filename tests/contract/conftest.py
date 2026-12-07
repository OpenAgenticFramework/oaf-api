# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The contract suites against the real modules.

``M03VaultSuite`` is one suite for both vault tasks. Until Task 18 (oaf-api#11) lands, its names
are deselected here, by name, and reported as deselected; nothing is skipped. Task 18 empties
``TASK_18_NAMES``.

A runner module may instead name the suite tests its tasks have built in a module-level ``BUILT``
(``test_m01_real.py``); every other test of its suite is deselected the same way. Such a module
brings its own ``harness`` fixture.
"""

import pytest

from tests.m03.fixtures import harness

__all__ = ["harness"]

TASK_18_NAMES = frozenset(
    {
        # The internal listener's own suite name. oaf-api#120 built that listener
        # (``m03_vault/internal.py``) and this name stays deselected anyway, because it asserts more
        # than any internal contract declares. Through the suite's service facade it calls
        # ``rotate_installation_key`` and ``create_tenant_key_for`` as internal operations, which
        # no contract declares, and it expects ``vault.service_not_allowed`` where the declared
        # ``Literal["totp_seed"]`` makes a wrong purpose a 422 by design, where the adapter refuses
        # a foreign caller with ``auth.forbidden``, and where ``report_sealed_values`` carries no
        # owner to refuse (oaf-kernel#142). Turning it on needs the suite changed, not this
        # repository: the six declared ``oaf-auth`` operations are asserted over HTTP against the
        # real adapter in ``tests/m03/test_internal.py`` (the two OQ 7 ones since oaf-api#360).
        "test_auth_service_reads_sign_in_secret_only_through_internal_call",
        # The EXECUTE list is finished here (oaf-api#117: A107, A108, A112-A119, A122, A125, A126),
        # and the whole list is asserted in this repository by
        # ``test_vault_service_login_executes_exactly_its_list`` (tests/db, installation definers).
        # This name stays deselected because its body lives in the kernel's suite and still
        # compares against the two-entry list it was written with (A107, A108), so it would fail
        # against the contract's amended list. Turning it on needs that suite changed in
        # oaf-kernel, not this repository.
        "test_vault_service_login_has_only_its_two_executes",
    }
)


# The phase 2 names oaf-kernel#146 (kernel 93077ee) wrote into the six suites this repository runs,
# each deselected by name until the ticket that builds its behaviour turns it on -- runner file ->
# suite test -> that ticket. Never a skip, never a weakened assertion: the test stays the kernel's
# and runs the moment its name leaves this map. ``test_phase2_deferrals_name_real_tests`` keeps the
# map honest (every name exists in that suite, none is also in the runner's ``BUILT``). Pinning the
# kernel at 93077ee is oaf-api#25; the one name of the batch it builds itself is the M01 guard test,
# in ``test_m01_real.BUILT``. oaf-api#26's twelve run-credential names and oaf-api#27's sixteen
# file_link and bound job names left this map for ``BUILT``, and oaf-api#28 turned on thirteen of
# its seventeen M03 names. ``test_m04_real.py`` has no entry any more: its one name,
# ``test_bedrock_takes_access_key_pair_and_region``, was turned on by oaf-api#369, and
# ``test_m17_real.py`` none either: oaf-api#33 turned on its two runner-check names and moved
# ``test_no_operation_takes_tenant_id`` to that runner's own list of what it does not build, with
# the reason (the kernel's operation set lacks ``getLastUpgradeCheck``). oaf-api#29 turned on three
# of M13's four ``record_link_audit`` names with A104 (the fourth waits on oaf-kernel#148),
# oaf-api#37 M13's stalled-purge name (the alert names wait on oaf-kernel#154 and #157), and
# oaf-api#429 the three M03 webhook names.
_PUBLISHER_KEYS = "oaf-api#81"  # Phase 5 Task 6a: publisher signing keys (M3)
_FILES = "oaf-api#29"  # Task 1: files and links (M18), with M13's record_link_audit in its pair
_HEALTH_TELEMETRY = "oaf-api#36"  # Task 10: platform health and OpenTelemetry export (M13)
# The M13 suite's job-credential table test contradicts R38 on the outbox (found by oaf-api#37).
_JOB_TABLES = "oaf-kernel#154"
# The M13 suite's alert tests plant subject ids no contract mints (found in review of oaf-api#423).
_PLANTED_IDS = "oaf-kernel#157"
# M11's tenancy consumer: both M2 names need a module's ``on_tenant_lifecycle`` definer and
# triggers, which only oaf-triggers ships; no oaf-api ticket owns running them here yet.
_M11_CONSUMER = "oaf-triggers#2"

PHASE_2_DEFERRED: dict[str, dict[str, str]] = {
    "test_m02_real.py": dict.fromkeys(
        (
            "test_lifecycle_event_reaches_consumer_through_m2_reader",
            "test_restore_reenables_no_triggers_or_deliveries",
        ),
        _M11_CONSUMER,
    ),
    "test_m03_real.py": {
        # The webhook half of oaf-api#28 (ruling R24) was turned on by oaf-api#429 (A91 and
        # verify_webhook_signature): its three names run.
        # Reads all seven tables a job reaches, and two of them do not exist before their phase:
        # minted_tokens (phase 3, oaf-api#40) and publisher_keys (phase 5, the later of the two).
        "test_job_credential_reaches_secrets_only_through_listed_tables": _PUBLISHER_KEYS,
    },
    "test_m13_real.py": {
        # Its body compares ``proargtypes::regtype[]::text`` with ``{text}``; an oidvector is
        # 0-based, so Postgres 16 prints ``[0:0]={text}`` for any one-argument function and the
        # test fails against the real A104 whatever it does (oaf-kernel#148). Turned on with the
        # kernel pin that carries the fix; its three siblings run.
        "test_record_link_audit_cannot_record_another_actor": _FILES,
        # oaf-api#37 turned on the stalled-purge warning. This one reads
        # ``m13_observability.outbox`` as ``oaf_worker``, which rulings R33 and R38 forbid (the
        # worker reaches an outbox only through its reader definer;
        # ``tests/events/test_worker.py`` pins that). Turned on when the suite measures the
        # outbox's admission of a job some other way (oaf-kernel#154); the three other tables'
        # half is asserted in ``tests/m13/test_alerts.py``.
        "test_job_credential_writes_audit_and_alerts_only_through_listed_tables": _JOB_TABLES,
        # Both plant ``wfl_planted`` / ``wat_planted``; a subject is a generated id of its kind
        # (``wf_``/``trg_`` and 32 hex, oaf-api#423 review), so they are refused. Turned on when
        # the suite plants real ids (oaf-kernel#157); the same behaviour runs with real ids in
        # ``tests/m13/test_alerts.py`` and ``tests/events/test_worker.py``.
        **dict.fromkeys(
            ("test_alert_raised_for_each_condition", "test_alert_delivered_on_rule_channel"),
            _PLANTED_IDS,
        ),
        # oaf-api#36 turned on the two telemetry-settings names. The cross-service trace needs the
        # API's routes instrumented, a follow-up that ticket records.
        "test_trace_spans_services_with_traceparent": _HEALTH_TELEMETRY,
    },
}


# The phase 3 names kernel 5057a17 (oaf-kernel#168, Task 0f) took out of ``DEFERRED`` in suites this
# repository runs without a ``BUILT`` list. oaf-api#46 moved the pin there for M01's three names (in
# ``test_m01_real.BUILT``); the rest are other tickets' behaviour and are deselected by name, the
# same way and for the same reason as the map above, until that ticket turns them on. oaf-api#48
# turned on M04's two (the embedding default and ``provider.in_use`` for published versions).
# oaf-api#45 moved the pin on to a649f7e (0b and 0c, oaf-kernel#167 and #169), which adds no name
# here: M5's new names deselect through ``test_m05_real.BUILT``, and M6's new suite has no runner
# here until oaf-api#47. oaf-api#40 turned on M03's six (minted tokens and the installation root
# key) and moved the pin to 3f52d7a. Kept apart from ``PHASE_2_DEFERRED`` so that map's count still
# describes oaf-kernel#146's batch alone.
# oaf-api#54 turned on M13's two names (a run credential's own audit entries by request id, and
# usage by agent through the trusted version_ref): the map is empty, and stays here for the next
# kernel pin's phase 3 names.
PHASE_3_DEFERRED: dict[str, dict[str, str]] = {}


# The phase 4 names kernel f92b3c4 (oaf-kernel#199, phase 4 fakes part 1) wrote into M13's suite:
# notification channels, the Mattermost and Telegram adapters, notification and approval links.
# oaf-api#63's first slice (channels, codes and the Mattermost adapter) turned on five, and its
# second (``notify_pending_action`` with its approval links and the ``pending_action`` email, at
# kernel cb3ce36, oaf-kernel#233) seven more, with the three caller names that kernel adds. The
# Telegram adapter is deferred and its two names stay deselected by name, the same way and for the
# same reason as the maps above.
_CHAT_APPROVALS = "oaf-api#63"  # Phase 4 Task 5d: M13 chat and email approvals, its Telegram part

# Kernel 27f57dc (oaf-kernel#247, glue#372), which ea402d2 carries, added the workflow-channel
# delivery name. The delivery itself is built and measured in ``tests/m13`` (oaf-api#64 part 2,
# oaf-api#550); this runner's harness does not yet have the two steps the name needs
# (``publish_workflow`` and ``workflow_runs``), so it stays deselected until that harness lands.
_WORKFLOW_ALERTS = "oaf-api#64"

PHASE_4_DEFERRED: dict[str, dict[str, str]] = {
    "test_m13_real.py": {
        **dict.fromkeys(
            (
                # The Telegram adapter (the first configures it beside Mattermost).
                "test_channel_kind_unavailable_until_adapter_configured",
                "test_telegram_adapter_operator_only",
            ),
            _CHAT_APPROVALS,
        ),
        "test_alert_delivered_on_workflow_channel": _WORKFLOW_ALERTS,
    },
    # OpenAgenticFramework#671 (oaf-api#695): one step of this name gives a builder API key
    # ``connection.read`` by a share, which M1 cannot hold for a key (shares name users and teams).
    # Every other line of it runs in ``tests/m05/test_assignment_lists.py``.
    "test_assignments_real.py": {
        "test_a_connections_assignments_are_listed_only_for_who_may_read_it": "oaf-kernel#334",
    },
}


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    keep, drop = [], []
    for item in items:
        name = getattr(item, "originalname", item.name)
        in_suite = "test_m03_real.py" in str(item.path)
        built = getattr(getattr(item, "module", None), "BUILT", None)
        unbuilt = built is not None and name not in built
        deferred = (
            name in PHASE_2_DEFERRED.get(item.path.name, {})
            or name in PHASE_3_DEFERRED.get(item.path.name, {})
            or name in PHASE_4_DEFERRED.get(item.path.name, {})
        )
        (drop if (in_suite and name in TASK_18_NAMES) or unbuilt or deferred else keep).append(item)
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep
