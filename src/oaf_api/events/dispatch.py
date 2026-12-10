# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the module event worker subscribes to, and which handler runs each event job.

Phase 1 subscribes to M2 only (architecture section 1): M13's consumer of
``tenancy.buyer.restored``. Phase 2 (oaf-api#37) adds M9's ``run.run.failed``, M11's
``trigger.watcher.stopped`` and M18's installation-stream ``file.tenant_purge.stalled``. Each is
subscribed when its source is wired into the worker; M9's and M11's readers live in their own
repositories (oaf-orchestrator#51, oaf-triggers#16), and until their migrations have run that
emitter's poll fails alone (``Worker.drain``).

Phase 3 (oaf-api#54) adds ``phase_three``: M2's ``tenancy.tenant.created`` (a new workspace's
default alert rules), and M5's ``tools.connection.needs_attention``, M3's
``vault.secret.mint_failed`` and M4's ``provider.spend_limit.passed``, each subscribed when its
emitter's source is wired into the worker. Those three sources return the event's subject id
beside its type, as M9's and M11's do (oaf-api#472); a source that cannot say which connection or
provider an event is about is not wired, because a consumer told nothing raises nothing. Their
subscriptions start at the emitter's head (``Subscription.from_head``): an installation upgraded to
this release has M3, M4 and M5 history that was never meant to alert.
"""

import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from oaf_kernel.context import TenantContext

from oaf_api.events.reader import InlineHandler, SubjectOf, default_subject
from oaf_api.m02_tenancy.access import SupportGrantRequestMail
from oaf_api.m02_tenancy.outbox import TenancyEventSource
from oaf_api.m06_agents.events import RUN_ENDED
from oaf_api.m13_observability.consumers import (
    BUYER_RESTORED,
    CONNECTION_NEEDS_ATTENTION,
    MINT_FAILED,
    PURGE_STALLED,
    RUN_FAILED,
    SPEND_LIMIT_PASSED,
    SUPPORT_GRANT_REQUESTED,
    TENANT_CREATED,
    WATCHER_STOPPED,
    AlertConsumer,
    BuyerRestoredMail,
    DefaultRulesConsumer,
    Members,
    PurgeStalledRecorder,
    RestoredBuyers,
    SendsEmail,
)
from oaf_api.m15_assistant.events import RUN_ENDED as ASSISTANT_RUN_ENDED

#: A handler takes the job's credential and the id of the event the job is for.
Handler = Callable[[TenantContext, uuid.UUID], Awaitable[object]]

#: The consumer the phase 1 worker serves: A92's name for M13.
M13 = "m13"


@dataclass(frozen=True)
class Subscription:
    """One consumer's interest in one emitter: the event types it queues jobs for."""

    consumer: str
    emitter: str
    types: frozenset[str]
    #: Installation-stream types, handled on the poll's connection rather than as jobs.
    inline: Mapping[str, InlineHandler] = field(default_factory=dict)
    #: The cursor, the first time it is polled, starts at the emitter's head and not at ``0``: a
    #: subscription added to a running installation does not act on the emitter's past events.
    from_head: bool = False
    #: How the subject recorded with a job is taken from the reader's row.
    subject_of: SubjectOf = default_subject
    #: An event with no subject queues no job.
    needs_subject: bool = False


class Dispatch:
    """One consumer's handlers, by event type. An event type with no handler is not dispatched."""

    def __init__(
        self,
        consumer: str,
        handlers: Mapping[str, Handler],
        subscriptions: tuple[Subscription, ...],
    ) -> None:
        if any(s.consumer != consumer for s in subscriptions):
            raise ValueError("a dispatch serves one consumer")
        if any(t not in handlers for s in subscriptions for t in s.types):
            raise ValueError("every subscribed event type needs a handler")
        self.consumer = consumer
        self.subscriptions = subscriptions
        self._handlers = dict(handlers)

    def handler(self, event_type: str) -> Handler | None:
        return self._handlers.get(event_type)


def phase_one(members: Members, email: SendsEmail, buyers: RestoredBuyers) -> Dispatch:
    """M13 <- M2 ``tenancy.buyer.restored`` -> ``send_email("buyer_restored")``."""
    mail = BuyerRestoredMail(members, email, buyers)
    return Dispatch(
        M13,
        {BUYER_RESTORED: mail.deliver},
        (Subscription(M13, TenancyEventSource.name, frozenset({BUYER_RESTORED})),),
    )


#: The emitter names the worker files these cursors under (each source's ``name``).
M09 = "m09_orchestrator"
M11 = "m11_triggers"
M18 = "m18_files"
M03 = "m03_vault"
M04 = "m04_providers"
M05 = "m05_tools"


def phase_two(
    members: Members,
    email: SendsEmail,
    buyers: RestoredBuyers,
    alerts: AlertConsumer,
    *,
    emitters: frozenset[str],
) -> Dispatch:
    """Phase one, plus each phase 2 consumer whose emitter is in ``emitters`` (those with a source
    wired in): M9 -> ``workflow_failed``, M11 -> ``watcher_stopped``, M18 -> the stalled-purge
    installation entry. M2's ``tenancy.support_grant.requested`` mail rides along with
    ``tenancy.buyer.restored``: same emitter, same kind of job."""
    handlers, subs = _phase_two_parts(members, email, buyers, alerts, emitters)
    return Dispatch(M13, handlers, tuple(subs))


def _phase_two_parts(
    members: Members,
    email: SendsEmail,
    buyers: RestoredBuyers,
    alerts: AlertConsumer,
    emitters: frozenset[str],
) -> tuple[dict[str, Handler], list[Subscription]]:
    mail = BuyerRestoredMail(members, email, buyers)
    # M2's support request: a job bound to the buyer mails its owners and admins (M02 section 4).
    support = SupportGrantRequestMail(members, email)
    handlers: dict[str, Handler] = {
        BUYER_RESTORED: mail.deliver,
        SUPPORT_GRANT_REQUESTED: support.deliver,
    }
    subs = [
        Subscription(
            M13, TenancyEventSource.name, frozenset({BUYER_RESTORED, SUPPORT_GRANT_REQUESTED})
        )
    ]
    if M09 in emitters:
        handlers[RUN_FAILED] = alerts.handler("workflow_failed", "workflow")
        subs.append(Subscription(M13, M09, frozenset({RUN_FAILED})))
    if M11 in emitters:
        handlers[WATCHER_STOPPED] = alerts.handler("watcher_stopped", "watcher")
        subs.append(Subscription(M13, M11, frozenset({WATCHER_STOPPED})))
    if M18 in emitters:
        subs.append(
            Subscription(M13, M18, frozenset(), inline={PURGE_STALLED: PurgeStalledRecorder()})
        )
    return handlers, subs


def phase_three(
    members: Members,
    email: SendsEmail,
    buyers: RestoredBuyers,
    alerts: AlertConsumer,
    defaults: DefaultRulesConsumer,
    *,
    emitters: frozenset[str],
) -> Dispatch:
    """Phase two, plus M2 -> a new tenant's default rules, and each phase 3 alert consumer whose
    emitter is in ``emitters``: M5 and M3 -> ``connection_needs_attention`` on the connection,
    M4 -> ``soft_spend_limit_passed`` on the provider."""
    handlers, two = _phase_two_parts(members, email, buyers, alerts, emitters)
    handlers[TENANT_CREATED] = defaults
    subs = [
        Subscription(M13, s.emitter, s.types | {TENANT_CREATED}, s.inline)
        if s.emitter == TenancyEventSource.name
        else s
        for s in two
    ]
    needs_attention = alerts.handler("connection_needs_attention", "connection")
    if M05 in emitters:
        handlers[CONNECTION_NEEDS_ATTENTION] = needs_attention
        subs.append(Subscription(M13, M05, frozenset({CONNECTION_NEEDS_ATTENTION}), from_head=True))
    if M03 in emitters:
        handlers[MINT_FAILED] = needs_attention
        subs.append(Subscription(M13, M03, frozenset({MINT_FAILED}), from_head=True))
    if M04 in emitters:
        handlers[SPEND_LIMIT_PASSED] = alerts.handler("soft_spend_limit_passed", "provider")
        subs.append(Subscription(M13, M04, frozenset({SPEND_LIMIT_PASSED}), from_head=True))
    return Dispatch(M13, handlers, tuple(subs))


#: M6's consumer (A92's name): the ``run.run.*`` job that records an agent test run's outcome,
#: and fails a knowledge set its ingestion run left unfinished (oaf-api#49).
M06 = "m06"


def agent_run_id(row: Sequence[Any]) -> str | None:
    """The run id of an agent's run from M9's reader once it returns run ids and kinds
    (oaf-orchestrator#88: ``(xact, event_id, event_type, subject_id, run_id, run_kind)``), and
    ``None`` for any other run, or a row without them."""
    if len(row) < 6 or row[4] is None or row[5] != "agent":
        return None
    return str(row[4])


def m06_run_id(row: Sequence[Any]) -> str | None:
    """The run id M6's consumer queues a job for: an agent's run (its test outcomes) or a system
    run (``knowledge_ingestion``, whose unfinished set it fails; run kind ``system``)."""
    if len(row) < 6 or row[4] is None or row[5] not in ("agent", "system"):
        return None
    return str(row[4])


def agent_tests(handler: Handler) -> Dispatch:
    """M6 <- M9's four run-end events -> ``record_test_run`` (oaf-api#51) for an agent's run,
    ``fail_unfinished_ingestion`` (oaf-api#49) for a system run. A job is queued only for those
    two kinds, with the run id as the job's subject. Subscribed by the worker only when M9's
    source returns run ids (``OrchestratorEventSource.run_ids``)."""
    return Dispatch(
        M06,
        dict.fromkeys(RUN_ENDED, handler),
        (Subscription(M06, M09, RUN_ENDED, subject_of=m06_run_id, needs_subject=True),),
    )


#: M8's consumer (A92's name): the ``run.run.*`` job that records a workflow test run's outcome.
M08 = "m08"


def workflow_run_id(row: Sequence[Any]) -> str | None:
    """The run id of a workflow's run from M9's reader (``agent_run_id``'s row shape), and
    ``None`` for any other run, or a row without them."""
    if len(row) < 6 or row[4] is None or row[5] != "workflow":
        return None
    return str(row[4])


def workflow_tests(handler: Handler) -> Dispatch:
    """M8 <- M9's four run-end events -> ``record_workflow_test_run`` (oaf-api#60). A job is
    queued only for a workflow's run, with the run id as its subject; subscribed by the worker
    only when M9's source returns run ids, as M6's."""
    return Dispatch(
        M08,
        dict.fromkeys(RUN_ENDED, handler),
        (Subscription(M08, M09, RUN_ENDED, subject_of=workflow_run_id, needs_subject=True),),
    )


#: M15's consumer (A92's name): the ``run.run.*`` job that closes an assistant run's conversation.
M15 = "m15"


def assistant_run_id(row: Sequence[Any]) -> str | None:
    """The run id of an assistant conversation's run from M9's reader (``agent_run_id``'s row
    shape; M9 starts it with ``DefinitionRef(kind="assistant")``), and ``None`` for any other run,
    or a row without them."""
    if len(row) < 6 or row[4] is None or row[5] != "assistant":
        return None
    return str(row[4])


def assistant_runs(handler: Handler) -> Dispatch:
    """M15 <- M9's four run-end events -> close the run's conversation (``m15_assistant.events``,
    oaf-api#599). A job is queued only for an assistant's run, with the run id as its subject.
    It needs nothing from M9 but the event, so the worker subscribes it whenever M9's source
    returns run ids, with or without an orchestrator client. Its cursor starts at ``0``: an
    installation upgraded to this release closes the conversations whose run already ended."""
    return Dispatch(
        M15,
        dict.fromkeys(ASSISTANT_RUN_ENDED, handler),
        (
            Subscription(
                M15, M09, ASSISTANT_RUN_ENDED, subject_of=assistant_run_id, needs_subject=True
            ),
        ),
    )
