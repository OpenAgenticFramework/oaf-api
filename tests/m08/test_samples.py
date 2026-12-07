# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's pinned samples over the real database (oaf-api#59): pin, list, unpin.

Real M8 (``WorkflowSamples`` on ``m08_workflows.pinned_samples`` as ``oaf_app``), M1 and M13; M9's
run reads and M18's file calls are ``tests/m08/harness.py``'s stand-ins. The suite's sample names
run in ``tests/contract/test_m08_real.py``; these measure the rulings the suite does not reach.
"""

import json
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import BYTES_PER_MB
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m08_workflows import graph

from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _error(awaitable: object) -> ApiError:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc
    raise AssertionError("expected a refusal")


async def _workflow(h: RealWorkflowsHarness, ctx: TenantContext) -> str:
    g = graph(["trigger.webhook:hook", "data.code:keep"], [("hook", "keep")])
    return (await h.service.create_workflow(ctx, "wf", graph=g)).id


def _share_read(
    h: RealWorkflowsHarness, owner: TenantContext, wf: str, user: TenantContext
) -> None:
    """A share of ``wf`` with ``user`` for ``workflow.read`` only (M1's ``shares``), planted."""
    h.su.execute(
        "INSERT INTO m01_identity.shares (tenant_id, target_kind, target_id, user_id, actions) "
        "VALUES (%s, 'workflow', %s, %s, ARRAY['workflow.read'])",
        (to_uuid(owner.tenant_id, "ten"), wf, to_uuid(user.actor.id, "usr")),
    )


def _rows(h: RealWorkflowsHarness, workflow_id: str) -> int:
    row = h.su.execute(
        "SELECT count(*) FROM m08_workflows.pinned_samples WHERE workflow_id = %s",
        (h.row_id(workflow_id),),
    ).fetchone()
    assert row is not None
    return int(row[0])


async def test_pinned_sample_from_summary_only_run_is_refused(
    harness: RealWorkflowsHarness,
) -> None:
    """P4S-14: a summary-only run gives no sample, and nothing is written; M9 is not even asked
    for the items. A run that kept its data gives one."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"a": 1}]}, summary_only=True)
    refused = await _error(harness.samples.pin_sample(ana, wf, run, "keep"))
    assert (refused.code, refused.status) == ("workflow.run_data_not_kept", 409)
    assert ("get_step_items", run) not in harness.run_data.calls
    assert _rows(harness, wf) == 0
    kept = harness.run_data.plant(ana, wf, node_items={"keep": [{"a": 1}]})
    sample = await harness.samples.pin_sample(ana, wf, kept, "keep")
    assert sample.id.startswith("smp_") and sample.items == [{"a": 1}]
    assert (sample.workflow_id, sample.node_id, sample.source_run_id) == (wf, "keep", kept)
    assert sample.item_count == 1 and sample.file_id is None and sample.created_by == ana.actor.id


async def test_large_sample_stored_as_file(harness: RealWorkflowsHarness) -> None:
    """Over the run's item-reference threshold the items go to M18 as JSON Lines, owner kind
    ``workflow``, and the row keeps the file id; at or under it they stay inline."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    harness.run_data.threshold_mb = 1
    big = [{"b": "x" * BYTES_PER_MB}, {"b": "small"}]
    run = harness.run_data.plant(ana, wf, node_items={"keep": big})
    sample = await harness.samples.pin_sample(ana, wf, run, "keep")
    assert sample.items is None and sample.file_id is not None and sample.item_count == 2
    _, owner, name, content_type, body = harness.files.files[sample.file_id]
    assert (owner.kind, owner.id) == ("workflow", wf)
    assert (name, content_type) == ("sample-keep.jsonl", "application/x-ndjson")
    assert [json.loads(line) for line in body.splitlines()] == big
    row = harness.su.execute(
        "SELECT items, file_id FROM m08_workflows.pinned_samples WHERE file_id = %s",
        (sample.file_id,),
    ).fetchone()
    assert row == (None, sample.file_id)
    # Read back through M18 for preview and check.
    loaded = await harness.samples.load_sample(ana, sample.id)
    assert loaded.items == big
    small = harness.run_data.plant(ana, wf, node_items={"keep": [{"b": 1}]})
    inline = await harness.samples.pin_sample(ana, wf, small, "keep")
    assert inline.items == [{"b": 1}] and inline.file_id is None


async def test_file_of_a_sample_whose_row_failed_is_removed(
    harness: RealWorkflowsHarness,
) -> None:
    """A sample's file is stored before its row; when the row cannot be written (the workflow was
    deleted in between) the file is deleted again, so no orphan is left behind."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    harness.run_data.threshold_mb = 1
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"b": "x" * BYTES_PER_MB}]})
    original = harness.files.store_file

    async def store_then_delete_workflow(*args: object, **kw: object) -> object:
        meta = await original(*args, **kw)  # type: ignore[arg-type]
        await harness.service.delete_workflow(ana, wf)
        return meta

    harness.files.store_file = store_then_delete_workflow  # type: ignore[method-assign]
    refused = await _error(harness.samples.pin_sample(ana, wf, run, "keep"))
    assert refused.code == "workflow.not_found"
    assert harness.files.files == {} and len(harness.files.deleted) == 1


async def test_pin_refuses_every_run_it_may_not_use_with_one_body(
    harness: RealWorkflowsHarness,
) -> None:
    """An unknown run, another tenant's, one M9 hides from the caller, another workflow's and an
    agent's run are all the same ``run.not_found``, with no details to tell them apart."""
    ana = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t2", "session", "builder")
    wf = await _workflow(harness, ana)
    other_wf = await _workflow(harness, ana)
    items = {"keep": [{"a": 1}]}
    runs = [
        "run_" + "0" * 32,
        harness.run_data.plant(stranger, wf, node_items=items),
        harness.run_data.plant(ana, other_wf, node_items=items),
        harness.run_data.plant(ana, "agt_" + "1" * 32, node_items=items, kind="agent"),
    ]
    hidden = harness.run_data.plant(ana, wf, node_items=items)
    harness.run_data.hide(hidden)
    runs.append(hidden)
    for run in runs:
        refused = await _error(harness.samples.pin_sample(ana, wf, run, "keep"))
        assert (refused.code, refused.status) == ("run.not_found", 404)
        assert not refused.details
    assert _rows(harness, wf) == 0


async def test_pin_answers_m9s_step_not_found_for_a_node_without_items(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"a": 1}]})
    refused = await _error(harness.samples.pin_sample(ana, wf, run, "other"))
    assert refused.code == "run.step_not_found"


async def test_pin_needs_edit_and_admits_session_and_api_key_only(
    harness: RealWorkflowsHarness,
) -> None:
    """``workflow.edit`` (builder): a viewer is ``auth.forbidden``; another tenant's workflow is
    not found; the assistant's run credential is not a kind section 3 lists for samples."""
    ana = await harness.context("t1", "session", "builder")
    viewer = await harness.context("t1", "session", "viewer")
    stranger = await harness.context("t2", "session", "builder")
    key = await harness.context("t1", "api_key", "builder")
    wf = await _workflow(harness, ana)
    _share_read(harness, ana, wf, viewer)
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"a": 1}]})
    assert (await _error(harness.samples.pin_sample(viewer, wf, run, "keep"))).code == (
        "auth.forbidden"
    )
    assert (await _error(harness.samples.pin_sample(stranger, wf, run, "keep"))).code == (
        "workflow.not_found"
    )
    assistant = await harness.assistant(ana)
    assert (await _error(harness.samples.pin_sample(assistant, wf, run, "keep"))).code == (
        "auth.credential_kind_not_accepted"
    )
    keys = await _workflow(harness, key)
    keys_run = harness.run_data.plant(key, keys, node_items={"keep": [{"a": 1}]})
    by_key = await harness.samples.pin_sample(key, keys, keys_run, "keep")
    assert by_key.items == [{"a": 1}]


async def test_list_newest_first_by_node_and_paged(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    viewer = await harness.context("t1", "session", "viewer")
    stranger = await harness.context("t2", "session", "builder")
    wf = await _workflow(harness, ana)
    _share_read(harness, ana, wf, viewer)
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"a": 1}], "hook": [{"h": True}]})
    first = await harness.samples.pin_sample(ana, wf, run, "keep")
    second = await harness.samples.pin_sample(ana, wf, run, "hook")
    third = await harness.samples.pin_sample(ana, wf, run, "keep")
    every = await harness.samples.list_samples(viewer, wf, None, PageParams(limit=50))
    assert [s.id for s in every.items] == [third.id, second.id, first.id]
    keep = await harness.samples.list_samples(viewer, wf, "keep", PageParams(limit=50))
    assert [s.id for s in keep.items] == [third.id, first.id]
    page = await harness.samples.list_samples(ana, wf, None, PageParams(limit=2))
    assert [s.id for s in page.items] == [third.id, second.id] and page.next_cursor
    rest = await harness.samples.list_samples(
        ana, wf, None, PageParams(limit=2, cursor=page.next_cursor)
    )
    assert [s.id for s in rest.items] == [first.id] and rest.next_cursor is None
    assert (await _error(harness.samples.list_samples(stranger, wf, None, PageParams()))).code == (
        "workflow.not_found"
    )


async def test_unpin_deletes_the_row_and_its_file(harness: RealWorkflowsHarness) -> None:
    """Unpin removes the row, and a sample stored as a file has its file deleted through M18. A
    second unpin, another workflow's sample and another tenant's caller are ``sample.not_found``."""
    ana = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t2", "session", "builder")
    viewer = await harness.context("t1", "session", "viewer")
    wf = await _workflow(harness, ana)
    other = await _workflow(harness, ana)
    _share_read(harness, ana, wf, viewer)
    harness.run_data.threshold_mb = 1
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"b": "x" * BYTES_PER_MB}]})
    sample = await harness.samples.pin_sample(ana, wf, run, "keep")
    assert sample.file_id is not None
    for caller, workflow, code in (
        (stranger, wf, "sample.not_found"),
        (ana, other, "sample.not_found"),
        (viewer, wf, "auth.forbidden"),
    ):
        refused = await _error(harness.samples.unpin_sample(caller, workflow, sample.id))
        assert refused.code == code
    await harness.samples.unpin_sample(ana, wf, sample.id)
    assert _rows(harness, wf) == 0
    assert harness.files.deleted == [sample.file_id]
    again = await _error(harness.samples.unpin_sample(ana, wf, sample.id))
    assert (again.code, again.status) == ("sample.not_found", 404)


async def test_samples_are_audited_by_ids_never_items(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    secret = "a value only the items hold"
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"note": secret}]})
    sample = await harness.samples.pin_sample(ana, wf, run, "keep")
    await harness.samples.unpin_sample(ana, wf, sample.id)
    actions = [a for a, _ in harness.audit_actions(wf)]
    assert "workflows.sample.pinned" in actions and "workflows.sample.unpinned" in actions
    text = harness.su.execute(
        "SELECT string_agg(coalesce(after::text, ''), ' ') FROM m13_observability.audit_entries "
        "WHERE target_id = %s",
        (wf,),
    ).fetchone()
    assert text is not None and sample.id in text[0] and secret not in text[0]


async def test_sample_wall_hides_another_tenants_rows(harness: RealWorkflowsHarness) -> None:
    """The row is behind the tenant wall: another tenant's caller cannot load it by id."""
    ana = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t2", "session", "builder")
    wf = await _workflow(harness, ana)
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"a": 1}]})
    sample = await harness.samples.pin_sample(ana, wf, run, "keep")
    refused = await _error(harness.samples.load_sample(stranger, sample.id))
    assert (refused.code, refused.status) == ("sample.not_found", 404)


async def test_unpin_of_a_sample_whose_file_is_already_gone(harness: RealWorkflowsHarness) -> None:
    """The file was deleted elsewhere first: unpin still removes the row and is audited."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    harness.run_data.threshold_mb = 1
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"b": "x" * BYTES_PER_MB}]})
    sample = await harness.samples.pin_sample(ana, wf, run, "keep")
    assert sample.file_id is not None
    await harness.files.delete_file(ana, sample.file_id)
    await harness.samples.unpin_sample(ana, wf, sample.id)
    assert _rows(harness, wf) == 0
    assert "workflows.sample.unpinned" in [a for a, _ in harness.audit_actions(wf)]
