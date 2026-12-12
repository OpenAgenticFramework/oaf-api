# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The transfer file, and what the three routes take and answer (oaf-api#98).

**The file refers to things by local name, never by id.** An agent, a workflow, a connection and a
model each have a ``name`` inside the file that is unique among its own kind, and every reference
-- a workflow node's ``agent_id``, a sub-workflow's ``workflow_id``, a node's ``connection_id``,
an ``agent.quick`` node's ``provider_id``, an agent's ``child_agents``, the error workflow -- holds
that local name in the place the id would be. So the file names nothing of the install it came
from, and the import fills the same places with the ids of what it creates and with the choices
the caller made for the blanks.

**What the file never holds** (6 of the ticket): a secret, and the id of a connection, a provider,
a file, a person or a workspace. A connection becomes a blank with its kind; a model becomes its
name and its provider's kind. ``pack.scrub`` is the net under that: any value anywhere in the
finished document that still has the shape of one of this install's ids is removed and the path
recorded in ``removed_ids``, so a node kind that grows an id field this release does not know
cannot leak one quietly.

**What is left out**, and said in the file (``left_out``): knowledge files, the picture, notes and
conversation memory, run history, tests, pinned samples and every published version. Only the
current draft travels.

**What may still hold a secret** (``may_hold_secrets``): a workflow's variables and a step's tool
settings are copied as they are, and a person may have typed a password into one. Each item lists
where, so the screen can warn before the file is shared. It is where to look and not a guarantee
about the rest: any text field can hold anything, and the file carries a draft as it was written.
"""

from typing import Annotated, Any, Literal

from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from pydantic import BaseModel, ConfigDict, Field
from pydantic.types import AwareDatetime

from oaf_api.m06_agents.types import (
    MAX_ALLOWED_HOSTS,
    MAX_CHILD_AGENTS,
    MAX_CONNECTIONS,
    MAX_EXAMPLES,
    MAX_RUNNER_LABELS,
    MAX_TEXT,
    MAX_TOOLS,
    AgentMemory,
    DraftExample,
    EngineChoice,
)

__all__ = [
    "FORMAT_VERSION",
    "MAX_BUNDLE_BYTES",
    "MAX_ITEMS",
    "BundleAgent",
    "BundleConnectionBlank",
    "BundleModelBlank",
    "BundleTool",
    "BundleWorkflow",
    "DefinitionBundle",
    "DefinitionImportPreview",
    "ExportDefinitionsRequest",
    "ImportDefinitionsRequest",
    "ImportedAgent",
    "ImportedDefinitions",
    "ImportedModelChoice",
    "ImportedWorkflow",
    "MissingDependency",
    "PreviewDefinitionImportRequest",
    "SecretsNote",
]

#: The only format this release writes and the only one it reads. A file carrying anything else is
#: refused (``request.validation``, ``format_version``) rather than read as if it were this one.
FORMAT_VERSION = 1
#: The most agents plus workflows one file holds, the dependencies it pulled in included.
MAX_ITEMS = 50
#: The longest file the import reads, as its canonical JSON. A person moves a handful of
#: definitions; this is generous for that and small enough that a hostile file is cheap to refuse.
MAX_BUNDLE_BYTES = 1_000_000

#: A name inside the file: an item's own, or a blank's. Never an id.
LocalName = Annotated[str, Field(min_length=1, max_length=200)]
#: Where something that may hold a secret sits, or where a value was removed: a path such as
#: ``settings.vars`` or ``nodes.send.args``.
Where = Annotated[str, Field(min_length=1, max_length=300)]


class _Bundled(BaseModel):
    """Every model of the file: unknown fields are refused, because a file is untrusted input and
    a field read as nothing is a field a reader thinks travelled."""

    model_config = ConfigDict(extra="forbid")


class BundleTool(_Bundled):
    """One tool an agent of the file asks for, always at an exact schema version: the version the
    draft named where it was exported, so the import either has it or is refused."""

    tool_id: str = Field(min_length=1, max_length=100)
    schema_version: int = Field(ge=1)
    approval_off: bool = False
    safe_after_untrusted: bool = False


class BundleConnectionBlank(_Bundled):
    """One connection the file left blank: its kind, and where it was used.

    ``kind`` is what the import offers a replacement of; it is ``null`` only when the export could
    not read the kind. ``used_by`` is for the screen, so a person filling three blanks can tell
    which is which without opening the file.
    """

    name: LocalName
    kind: str | None = Field(default=None, min_length=1, max_length=60)
    used_by: list[Where] = Field(default_factory=list, max_length=200)


class BundleModelBlank(_Bundled):
    """One model the file left blank: the model's name and its provider's **kind**, never the
    provider's id. ``provider_kind`` is ``null`` when the provider was already gone where the file
    was made."""

    name: LocalName
    model_name: str = Field(min_length=1, max_length=200)
    provider_kind: str | None = Field(default=None, min_length=1, max_length=60)
    used_by: list[Where] = Field(default_factory=list, max_length=200)


class BundleAgent(_Bundled):
    """One agent's current draft as the file holds it.

    The draft fields of ``updateAgentDraft``, with every id replaced: ``model`` and each entry of
    ``fallback`` name a model blank, ``connections`` names connection blanks, ``child_agents``
    names other agents of this file, and a connection inside ``engine_settings`` names a
    connection blank in the place its id was. ``max_spend`` is a decimal **string**, so the file
    and the request that carries it back describe one type.
    """

    name: LocalName
    specialisation: str | None = Field(default=None, min_length=1, max_length=60)
    role: str | None = Field(default=None, max_length=MAX_TEXT)
    purpose: str | None = Field(default=None, max_length=MAX_TEXT)
    background_knowledge: str | None = Field(default=None, max_length=MAX_TEXT)
    prompt: str = Field(default="", max_length=MAX_TEXT)
    guidelines: str | None = Field(default=None, max_length=MAX_TEXT)
    examples: list[DraftExample] = Field(default_factory=list, max_length=MAX_EXAMPLES)
    model: LocalName | None = None
    fallback: list[LocalName] | Literal["use_tenant"] = "use_tenant"
    reasoning_strategy: str | None = Field(default=None, min_length=1, max_length=60)
    creativity: float | None = Field(default=None, ge=0, le=1)
    max_tokens: int | None = Field(default=None, ge=1)
    engine: EngineChoice | None = None
    engine_settings: AgentEngineSettings = AgentEngineSettings()
    tools: list[BundleTool] = Field(default_factory=list, max_length=MAX_TOOLS)
    connections: list[LocalName] = Field(default_factory=list, max_length=MAX_CONNECTIONS)
    runner_labels: list[Annotated[str, Field(min_length=1, max_length=63)]] = Field(
        default_factory=list, max_length=MAX_RUNNER_LABELS
    )
    allowed_hosts: list[Annotated[str, Field(min_length=1, max_length=253)]] = Field(
        default_factory=list, max_length=MAX_ALLOWED_HOSTS
    )
    output_schema: dict[str, Any] | None = None
    input_schema: dict[str, Any] | None = None
    summary_only: bool = False
    max_steps: int | None = Field(default=None, ge=1)
    #: A decimal as text (``"2.50"``); see the class docstring.
    max_spend: str | None = Field(default=None, pattern=r"^[0-9]{1,12}(\.[0-9]{1,6})?$")
    long_lived: bool = False
    idle_pause: int | None = Field(default=None, ge=1)
    child_agents: list[LocalName] = Field(default_factory=list, max_length=MAX_CHILD_AGENTS)
    memory: AgentMemory = AgentMemory()
    max_run_time: int | None = Field(default=None, ge=1)
    left_out: list[str] = Field(default_factory=list, max_length=20)
    may_hold_secrets: list[Where] = Field(default_factory=list, max_length=200)


class BundleWorkflow(_Bundled):
    """One workflow's current draft as the file holds it: the graph and the settings, with every
    id replaced by a local name (see the module docstring)."""

    name: LocalName
    description: str = Field(default="", max_length=2000)
    graph: WorkflowGraph = WorkflowGraph()
    settings: WorkflowSettings = WorkflowSettings()
    left_out: list[str] = Field(default_factory=list, max_length=20)
    may_hold_secrets: list[Where] = Field(default_factory=list, max_length=200)


class DefinitionBundle(_Bundled):
    """The file: what ``exportDefinitions`` writes and what the two import routes take back."""

    model_config = ConfigDict(extra="forbid", title="DefinitionBundle")

    format_version: int = Field(ge=1)
    exported_at: AwareDatetime | None = None
    agents: list[BundleAgent] = Field(default_factory=list, max_length=MAX_ITEMS)
    workflows: list[BundleWorkflow] = Field(default_factory=list, max_length=MAX_ITEMS)
    connections: list[BundleConnectionBlank] = Field(default_factory=list, max_length=MAX_ITEMS)
    models: list[BundleModelBlank] = Field(default_factory=list, max_length=MAX_ITEMS)
    #: Paths whose value still had the shape of an id of the install the file was made on and was
    #: removed. Empty for a file this release wrote from definitions it understands whole.
    removed_ids: list[Where] = Field(default_factory=list, max_length=200)


class ExportDefinitionsRequest(_Bundled):
    """``exportDefinitions``: the agents and workflows to take. What they depend on is taken too,
    so a short list can answer with a longer file."""

    agent_ids: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(
        default_factory=list, max_length=MAX_ITEMS
    )
    workflow_ids: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(
        default_factory=list, max_length=MAX_ITEMS
    )


class MissingDependency(_Bundled):
    """One thing the file needs that this install does not have: a tool version or a step kind.
    ``ref`` is ``<id or slug>@<version>``."""

    kind: Literal["tool", "node_kind"]
    ref: str = Field(min_length=1, max_length=200)
    #: Where it is needed: ``agent:<name>`` or ``workflow:<name>.nodes.<node id>``.
    needed_by: list[Where] = Field(default_factory=list, max_length=200)


class SecretsNote(_Bundled):
    """One item of the file that carries values a person may have typed a secret into."""

    item: Where
    where: list[Where] = Field(default_factory=list, max_length=200)


class PreviewDefinitionImportRequest(_Bundled):
    """``previewDefinitionImport``: the file, read and checked, nothing written."""

    bundle: DefinitionBundle


class DefinitionImportPreview(_Bundled):
    """What the import would make, what has to be filled in, and what this install is missing.

    ``missing`` is not empty means ``importDefinitions`` will refuse this file: it is reported
    here so a person sees every one at once rather than the first.
    """

    model_config = ConfigDict(extra="forbid", title="DefinitionImportPreview")

    format_version: int = Field(ge=1)
    agents: list[LocalName] = Field(default_factory=list, max_length=MAX_ITEMS)
    workflows: list[LocalName] = Field(default_factory=list, max_length=MAX_ITEMS)
    connections: list[BundleConnectionBlank] = Field(default_factory=list, max_length=MAX_ITEMS)
    models: list[BundleModelBlank] = Field(default_factory=list, max_length=MAX_ITEMS)
    missing: list[MissingDependency] = Field(default_factory=list, max_length=200)
    may_hold_secrets: list[SecretsNote] = Field(default_factory=list, max_length=MAX_ITEMS * 2)


class ImportedModelChoice(_Bundled):
    """The provider and model one model blank is filled with."""

    provider_id: str = Field(min_length=1, max_length=80)
    model_name: str = Field(min_length=1, max_length=200)


class ImportDefinitionsRequest(_Bundled):
    """``importDefinitions``: the same file, and the choice for every blank it lists.

    ``connections`` maps each connection blank's ``name`` to a connection of **this** workspace
    the caller may use; ``models`` maps each model blank's ``name`` to a provider of this
    workspace and the model to run on it. Every blank the file lists must appear, and a name no
    blank has is refused: a choice that reached nothing would be a silent half-import.

    **A connection's kind must match the blank's; a model's provider kind need not.** A tool
    declares the connection kind it needs, so a connection of another kind is a draft that cannot
    publish -- the import refuses it rather than making one. A model is only a name on a provider,
    and nothing says an ``openai`` model cannot be replaced by an ``anthropic`` one; so
    ``provider_kind`` on the blank is a hint for whoever fills it, and the import checks only that
    the provider is this workspace's.
    """

    bundle: DefinitionBundle
    connections: dict[str, Annotated[str, Field(min_length=1, max_length=80)]] = Field(
        default_factory=dict, max_length=MAX_ITEMS
    )
    models: dict[str, ImportedModelChoice] = Field(default_factory=dict, max_length=MAX_ITEMS)


class ImportedAgent(_Bundled):
    """One agent the import created, and the name it had in the file."""

    name: LocalName
    agent_id: str = Field(min_length=1, max_length=80)


class ImportedWorkflow(_Bundled):
    """One workflow the import created, and the name it had in the file."""

    name: LocalName
    workflow_id: str = Field(min_length=1, max_length=80)


class ImportedDefinitions(_Bundled):
    """``importDefinitions``' answer: the drafts it created. Nothing is published."""

    model_config = ConfigDict(extra="forbid", title="ImportedDefinitions")

    agents: list[ImportedAgent] = Field(default_factory=list, max_length=MAX_ITEMS)
    workflows: list[ImportedWorkflow] = Field(default_factory=list, max_length=MAX_ITEMS)
