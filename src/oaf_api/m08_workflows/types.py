# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The public shapes of M8's routes (contract M08 section 3, *Response models*).

The graph, the settings, a graph problem, a frozen version and a node kind are the kernel's own
models (``oaf_kernel.contracts.m08_workflows``, ``oaf_kernel.workflows.node_kinds``): they are
what another repository compiles against, so the document names them as the kernel defines them.
``Workflow``, ``WorkflowSummary`` and ``WorkflowVersion`` are this document's response shapes and
live with the routes, as M6's do. ``Lock`` **is** M6's (section 3: "``Lock`` as M06's"): one
schema in the document for one shape, rather than two that could drift apart.

``revision`` is an integer, the draft revision, monotonic per workflow: the value the ``ETag``
carries, ``If-Match`` takes back, and an approval names (as M9's ``ConfirmedCall.revision`` and
the kernel's ``approval_view(revision: int)``).
"""

from typing import Any, Literal

from oaf_kernel.contracts.m05_tools import NewerTool
from oaf_kernel.contracts.m06_agents import NewerAgent
from oaf_kernel.contracts.m08_workflows import (
    FrozenWorkflow,
    GraphProblem,
    LastTest,
    NewerNodeKind,
    NewerWorkflow,
    WorkflowGraph,
    WorkflowSettings,
    WorkflowTestInputSource,
    WorkflowTestRunSample,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.testformat import Assertion
from oaf_kernel.workflows.node_kinds import NodeKind as KernelNodeKind
from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic.types import AwareDatetime

from oaf_api.m06_agents.types import Lock
from oaf_api.m08_workflows.trio import Trio, TrioField

__all__ = [
    "CopyWorkflowRequest",
    "CreateWorkflowRequest",
    "Lock",
    "NodeKindPage",
    "NodeKind",
    "OutputShapeVariant",
    "OverrideFailingTests",
    "PinSampleRequest",
    "PinnedSample",
    "PinnedSamplePage",
    "PublishWorkflowRequest",
    "StopWorkflowRequest",
    "Workflow",
    "WorkflowDraftChange",
    "WorkflowNewerVersions",
    "StartWorkflowTestRunRequest",
    "WorkflowTest",
    "WorkflowTestCreate",
    "WorkflowTestFromSample",
    "WorkflowTestPage",
    "WorkflowTestResult",
    "WorkflowTestResultPage",
    "WorkflowTestRunStarted",
    "WorkflowTestUpdate",
    "WorkflowTestsStarted",
    "WorkflowPage",
    "WorkflowSummary",
    "WorkflowVersion",
    "WorkflowVersionPage",
    "WorkflowVersionSummary",
]

WorkflowState = Literal["draft", "published"]
# ``wf_`` at the boundary (rules.md 7).
WorkflowId = Field(min_length=1, max_length=80)
#: ``Node.id`` (the kernel's ``NODE_ID_PATTERN``), as a path or body field.
NODE_ID = r"^[a-z][a-z0-9_]{0,63}$"


class Workflow(BaseModel):
    """One workflow as ``getWorkflow``, ``createWorkflow``, ``updateWorkflowDraft`` and
    ``copyWorkflow`` answer it. ``problems`` are the graph's problems at this revision: warnings on
    a draft, never a refusal (P4S-22)."""

    id: str = WorkflowId
    name: str
    description: str
    state: WorkflowState
    published_version: int | None = Field(default=None, ge=1)
    #: When the workflow was first published, kept through a stop (OpenAgenticFramework#597).
    first_published_at: AwareDatetime | None = None
    #: The live version, or for a stopped workflow the one live when it stopped
    #: (OpenAgenticFramework#597). A publish or a roll back moves it; a stop keeps it.
    last_live_version: int | None = Field(default=None, ge=1)
    #: Whether the draft differs from the live version (OpenAgenticFramework#597); ``False``
    #: while no version is live.
    unpublished_changes: bool = False
    #: The current draft's latest completed test (OpenAgenticFramework#628): what publish step
    #: 10b decides on; ``null`` when the draft has none.
    last_test: LastTest | None = None
    revision: int = Field(ge=1)
    graph: WorkflowGraph
    settings: WorkflowSettings
    lock: Lock | None = None
    problems: list[GraphProblem]
    created_by: str
    team_id: str | None = None
    created_at: AwareDatetime
    updated_at: AwareDatetime


class WorkflowSummary(BaseModel):
    """One row of ``listWorkflows``: ``Workflow`` without ``graph`` and ``problems``, plus the
    workflow's trio (``m08_workflows.trio``)."""

    # The trio's document name is ``trio.FIELD``; the attribute keeps its own name.
    model_config = ConfigDict(populate_by_name=True)

    id: str = WorkflowId
    name: str
    description: str
    state: WorkflowState
    published_version: int | None = Field(default=None, ge=1)
    revision: int = Field(ge=1)
    settings: WorkflowSettings
    lock: Lock | None = None
    created_by: str
    team_id: str | None = None
    created_at: AwareDatetime
    updated_at: AwareDatetime
    trio: Trio | None = TrioField


class WorkflowPage(BaseModel):
    """``listWorkflows``' response; titled, for the reason M6's ``AgentPage`` gives."""

    model_config = ConfigDict(title="WorkflowPage")

    items: list[WorkflowSummary]
    next_cursor: str | None = None


class WorkflowVersion(BaseModel):
    """One published version: the frozen graph, who published it and when."""

    workflow_id: str = WorkflowId
    version: int = Field(ge=1)
    frozen: FrozenWorkflow
    published_by: str
    published_at: AwareDatetime
    tests_overridden: bool
    #: The person's reason for publishing past a failing or missing test
    #: (OpenAgenticFramework#628); ``null`` unless ``tests_overridden``.
    override_reason: str | None = None


class WorkflowVersionSummary(BaseModel):
    """One row of ``listWorkflowVersions``: ``WorkflowVersion`` without ``frozen``."""

    workflow_id: str = WorkflowId
    version: int = Field(ge=1)
    published_by: str
    published_at: AwareDatetime
    tests_overridden: bool
    #: The release generation the version is frozen against, as ``listAgentVersions`` gives it
    #: (oaf-ui#358); null only for a version from before generations were recorded.
    release_generation: str | None = None


class WorkflowVersionPage(BaseModel):
    """``listWorkflowVersions``' response, newest first."""

    model_config = ConfigDict(title="WorkflowVersionPage")

    items: list[WorkflowVersionSummary]
    next_cursor: str | None = None
    #: The installation's current release generation, as on ``listAgentVersions`` (oaf-ui#358).
    current_release_generation: str | None = None


class OutputShapeVariant(BaseModel):
    """One settings-dependent output shape of a node kind (OpenAgenticFramework#628)."""

    model_config = ConfigDict(title="OutputShapeVariant")

    when: dict[str, str]
    shape: dict[str, Any]


class NodeKind(BaseModel):
    """Section 3's ``NodeKind``: the kernel's catalogue entry without the expression slots, which
    are ``graph.validate``'s business and not the canvas's."""

    model_config = ConfigDict(title="NodeKind")

    slug: str
    version: int = Field(ge=1)
    group: str
    step: Literal["platform", "box"]
    default_mode: Literal["per_item", "all_items"]
    modes: list[Literal["per_item", "all_items"]]
    inputs: list[str]
    outputs: list[str]
    settings_schema: dict[str, Any]
    label_key: str
    deprecated: bool
    #: The item every output port carries, in the expression check's shape form, or ``null``
    #: when the kind does not know; a variant applies when its ``when`` settings match
    #: (OpenAgenticFramework#628).
    output_shape: dict[str, Any] | None = None
    output_shape_variants: list[OutputShapeVariant] = Field(default_factory=list)

    @classmethod
    def of(cls, kind: KernelNodeKind) -> "NodeKind":
        return cls(
            slug=kind.slug,
            version=kind.version,
            group=kind.group,
            step=kind.step,
            default_mode=kind.default_mode,
            modes=list(kind.modes),
            inputs=list(kind.inputs),
            outputs=list(kind.outputs),
            settings_schema=kind.settings_schema,
            label_key=kind.label_key,
            deprecated=kind.deprecated,
            output_shape=kind.output_shape,
            output_shape_variants=[
                OutputShapeVariant(when=dict(v.when), shape=v.shape)
                for v in kind.output_shape_variants
            ],
        )


class NodeKindPage(BaseModel):
    """``listNodeKinds``' response: the installed catalogue, every version."""

    model_config = ConfigDict(title="NodeKindPage")

    items: list[NodeKind]
    next_cursor: str | None = None


class CreateWorkflowRequest(BaseModel):
    """``createWorkflow``'s body."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    graph: WorkflowGraph | None = None
    settings: WorkflowSettings | None = None


class WorkflowDraftChange(BaseModel):
    """``updateWorkflowDraft``'s body: any of the four fields; a given field replaces that field
    whole (section 3). A field left out is not changed. ``null`` is not a value any of them
    takes, so it is refused rather than read as "leave alone" or "clear"."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    graph: WorkflowGraph | None = None
    settings: WorkflowSettings | None = None

    @model_validator(mode="after")
    def _no_nulls(self) -> "WorkflowDraftChange":
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("a draft field is replaced with a value, never with null")
        return self

    def changes(self) -> dict[str, Any]:
        """The fields this request actually carried, absent ones left out."""
        return {name: getattr(self, name) for name in sorted(self.model_fields_set)}


class RollbackWorkflowRequest(BaseModel):
    """``rollbackWorkflow``'s body (OpenAgenticFramework#597): the retained version to make
    live."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)


class CopyWorkflowRequest(BaseModel):
    """``copyWorkflow``'s body: the copy's name, or the original's with " (copy)"."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)


class OverrideFailingTests(BaseModel):
    """``publishWorkflow``'s override of failing tests and of a draft whose latest test did not
    pass: the reason is audited and kept on the version (section 3 step 10; at most 500
    characters and only from a person's own credential, OpenAgenticFramework#628, refused
    ``request.validation`` otherwise)."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)


class MigrateWorkflowGenerationRequest(BaseModel):
    """``migrateWorkflowGeneration``'s optional body (OpenAgenticFramework#35): the generation to
    move to (the current one when omitted) and ``override_failing_tests`` as ``publishWorkflow``
    takes it. ``approved_action_id`` is accepted for the contract's shape; no assistant run is
    admitted."""

    model_config = ConfigDict(extra="forbid")

    target_generation: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    override_failing_tests: OverrideFailingTests | None = None
    approved_action_id: str | None = Field(default=None, min_length=1, max_length=80)


class PublishWorkflowRequest(BaseModel):
    """``publishWorkflow``'s body. ``approved_action_id`` is the meta assistant's approved
    ``assistant_change`` (R20, R26), required from its ``run (on-behalf-of)`` and used once."""

    model_config = ConfigDict(extra="forbid")

    override_failing_tests: OverrideFailingTests | None = None
    approved_action_id: str | None = Field(default=None, min_length=1, max_length=80)


class StopWorkflowRequest(BaseModel):
    """``stopWorkflow``'s body."""

    model_config = ConfigDict(extra="forbid")

    cancel_running: bool = False


class WorkflowNewerVersions(BaseModel):
    """``getWorkflowNewerVersions``: what is newer than each pin; offered, never applied."""

    model_config = ConfigDict(title="WorkflowNewerVersions")

    agents: list[NewerAgent]
    workflows: list[NewerWorkflow]
    tools: list[NewerTool]
    node_kinds: list[NewerNodeKind]


# --- tests and test runs (section 3 *Pinned samples, tests and test runs*; oaf-api#60) -----------

#: ``Node.id``'s pattern (section 2): the node a test's assertions read.
NodeIdField = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,63}$")


class WorkflowTest(BaseModel):
    """One saved test: an input and its assertions, the kernel's shared ``TestCase``. ``node_id``
    null applies the assertions to the run's output, otherwise to that node's output items, as
    ``{"items": [...]}`` (paths start at ``items``)."""

    __test__ = False  # not a pytest class

    id: str
    workflow_id: str
    name: str
    input: dict[str, Any]
    node_id: str | None
    assertions: list[Assertion]


class WorkflowTestPage(BaseModel):
    """``listWorkflowTests``, oldest first."""

    model_config = ConfigDict(title="WorkflowTestPage")

    items: list[WorkflowTest]
    next_cursor: str | None = None


class WorkflowTestCreate(BaseModel):
    """``createWorkflowTest``'s body."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    input: dict[str, Any]
    node_id: str | None = NodeIdField
    assertions: list[Assertion] = Field(min_length=1, max_length=50)


class WorkflowTestFromSample(BaseModel):
    """``createWorkflowTestFromSample``'s body, which may be left out: the test's name (default
    ``from sample <sample id>``). The input, node and assertions are the sample's."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)


class WorkflowTestUpdate(BaseModel):
    """``updateWorkflowTest``: any of the create fields; a field left out is unchanged, and
    ``node_id: null`` moves the assertions back to the run's output."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    input: dict[str, Any] | None = None
    node_id: str | None = NodeIdField
    assertions: list[Assertion] | None = Field(default=None, min_length=1, max_length=50)


class WorkflowTestsStarted(BaseModel):
    """``runWorkflowTests``: the one test snapshot every run executes, and one run per test."""

    test_snapshot_id: str
    run_ids: list[str]


class WorkflowTestResult(BaseModel):
    """One test run's recorded outcome. ``failures`` are the failed assertions' reason keys
    (``testformat.*``), or ``run.run.<status>`` for a run that did not succeed. ``created_at`` is
    when the outcome was recorded. A run still going has no result yet."""

    id: str
    test_id: str
    run_id: str
    test_snapshot_id: str
    passed: bool
    failures: list[str]
    created_at: AwareDatetime


class WorkflowTestResultPage(BaseModel):
    """``listWorkflowTestResults``, newest first."""

    model_config = ConfigDict(title="WorkflowTestResultPage")

    items: list[WorkflowTestResult]
    next_cursor: str | None = None


class StartWorkflowTestRunRequest(BaseModel):
    """``startWorkflowTestRun``: one test run of the draft as it is now. ``approved_action_id``
    is required from the meta assistant's ``run (on-behalf-of)`` and used once (R20, R26)."""

    model_config = ConfigDict(extra="forbid")

    #: Absent, the test uses a real sample from the trigger the run starts at (2026-11-28,
    #: OpenAgenticFramework#612): a feed's newest item, a schedule's current slot. An explicit
    #: ``{}`` is still an empty sample.
    input: dict[str, Any] | None = None
    #: ``given`` when ``input`` is present, ``trigger`` when it is absent; ``input`` with
    #: ``trigger`` is ``request.validation``.
    input_source: WorkflowTestInputSource | None = None
    approved_action_id: str | None = Field(default=None, min_length=1, max_length=80)

    def source(self) -> WorkflowTestInputSource:
        """The input source this request asks for, or ``request.validation``."""
        if self.input_source == "trigger" and self.input is not None:
            raise ApiError("request.validation", status=400, details={"field": "input"})
        if self.input_source == "given" and self.input is None:
            raise ApiError("request.validation", status=400, details={"field": "input"})
        if self.input_source is not None:
            return self.input_source
        return "given" if self.input is not None else "trigger"


class WorkflowTestRunStarted(BaseModel):
    """``startWorkflowTestRun``'s answer: the run, the snapshot it executes, and the sample it
    was given (OpenAgenticFramework#612)."""

    run_id: str
    test_snapshot_id: str
    sample: WorkflowTestRunSample | None = None


class PinSampleRequest(BaseModel):
    """``pinSampleData``'s body: the run and the node whose output items are pinned. A reference,
    never item data: the items are read from M9 under the caller's credential."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=1, max_length=80)
    node_id: str = Field(pattern=NODE_ID)


class PinnedSample(BaseModel):
    """Section 3's ``PinnedSample``: a node's output items pinned from a past run. ``items`` is
    ``null`` when the items were over the run's item-reference threshold and are kept as an M18
    file (owner kind ``workflow``) named by ``file_id``."""

    model_config = ConfigDict(title="PinnedSample")

    id: str
    workflow_id: str = WorkflowId
    node_id: str
    source_run_id: str
    item_count: int = Field(ge=0)
    items: list[dict[str, Any]] | None
    file_id: str | None
    created_by: str
    created_at: AwareDatetime


class PinnedSamplePage(BaseModel):
    """``listSampleData``'s response, newest first."""

    model_config = ConfigDict(title="PinnedSamplePage")

    items: list[PinnedSample]
    next_cursor: str | None = None
