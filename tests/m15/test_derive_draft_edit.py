# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``derive_draft_edit_reversal`` (oaf-api#53): the reversal of an ``updateWorkflowDraft`` names
M8's draft edit and carries no value, and it is derived only from an entry that describes exactly
the claimed call. Pure: no database."""

from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor
from oaf_kernel.contracts.m15_assistant import ChangeIn, ReversingCall

from oaf_api.m15_assistant.undo import derive, derive_draft_edit_reversal, draft_edit_reference

WF = "wf_" + "a" * 32
REQ = "req_one"


def _entry(**over: Any) -> AuditEntry:
    fields: dict[str, Any] = {
        "tenant_id": "ten_" + "1" * 32,
        "actor": Actor(kind="user", id="usr_" + "2" * 32),
        "source": "assistant",
        "action": "workflows.draft.updated",
        "target_kind": "workflow",
        "target_id": WF,
        "before": {"revision": 4, "changed": ["graph", "name"]},
        "after": {"revision": 5, "changed": ["graph", "name"]},
        "at": datetime.now(UTC),
        "request_id": REQ,
    }
    fields.update(over)
    return AuditEntry(**fields)


def _change(**over: Any) -> ChangeIn:
    fields: dict[str, Any] = {
        "request_id": REQ,
        "operation_id": "updateWorkflowDraft",
        "target_kind": "workflow",
        "target_id": WF,
        "revision_after": 5,
    }
    fields.update(over)
    return ChangeIn(**fields)


def test_the_reversal_names_the_edit_and_carries_no_value() -> None:
    call = derive(_entry(), _change())
    assert call == ReversingCall(
        operation_id="updateWorkflowDraft",
        target_kind="workflow",
        target_id=WF,
        body={"restore_edit": {"revision_before": 4, "fields": ["graph", "name"]}},
        if_match=5,
    )
    assert draft_edit_reference(call) == (4, ("graph", "name"))


@pytest.mark.parametrize(
    ("entry", "change"),
    [
        (_entry(source="ui"), _change()),
        (_entry(request_id="req_other"), _change()),
        (_entry(action="workflows.workflow.created"), _change()),
        (_entry(target_id="wf_" + "b" * 32), _change()),
        (_entry(), _change(revision_after=6)),
        (_entry(), _change(operation_id="createWorkflow")),
        (_entry(), _change(target_kind="agent")),
        # The two sides disagree on what changed.
        (_entry(after={"revision": 5, "changed": ["graph"]}), _change()),
        # A revision before that is not the one just before.
        (_entry(before={"revision": 3, "changed": ["graph", "name"]}), _change()),
        # A field M8's draft does not have.
        (
            _entry(
                before={"revision": 4, "changed": ["owner"]},
                after={"revision": 5, "changed": ["owner"]},
            ),
            _change(),
        ),
        # An entry that carries values is not this shape (the kernel's derivation reads those).
        (
            _entry(
                before={"revision": 4, "changed": ["graph"], "graph": {}},
                after={"revision": 5, "changed": ["graph"], "graph": {}},
            ),
            _change(),
        ),
    ],
)
def test_an_entry_that_does_not_describe_the_call_derives_nothing(
    entry: AuditEntry, change: ChangeIn
) -> None:
    assert derive_draft_edit_reversal(entry, change) is None


def test_a_reversal_that_carries_values_is_no_reference() -> None:
    call = ReversingCall(
        operation_id="updateAgentDraft",
        target_kind="agent",
        target_id="agt_" + "c" * 32,
        body={"prompt": "first"},
        if_match=2,
    )
    assert draft_edit_reference(call) is None
