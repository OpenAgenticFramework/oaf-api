# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What a starter is, and what the three routes answer (oaf-api#92).

A starter is a tested agent or workflow with blanks. Using one fills the blanks and creates
ordinary drafts that belong to the person; nothing links them back to the starter. It never holds
a secret or the id of a connection, a provider or an agent.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from pydantic import BaseModel, ConfigDict, Field

from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    AgentState,
    proposed_seed,
)

__all__ = [
    "AgentDraft",
    "Built",
    "KeyConnection",
    "KeyRequest",
    "Language",
    "LocalText",
    "Starter",
    "StarterField",
    "StarterPage",
    "StarterSpec",
    "UseStarterRequest",
    "UsedAgent",
    "UsedStarter",
]

Language = Literal["en", "es"]
FieldKind = Literal[
    "text", "text_list", "url_list", "email_list", "time", "time_zone", "connection", "switch"
]


class LocalText(BaseModel):
    """One text in the platform's two languages."""

    model_config = ConfigDict(frozen=True)

    en: str = Field(min_length=1)
    es: str = Field(min_length=1)


class KeyRequest(BaseModel):
    """One exact request a new connection is allowed to make."""

    model_config = ConfigDict(frozen=True)

    method: str = "GET"
    path: str
    query_keys: tuple[str, ...] = ()


class KeyConnection(BaseModel):
    """What a person's new connection to one outside service needs besides their own key, so the
    page asks for the key alone (oaf-api#110). A kind made for the service knows its own address,
    header and requests, so only a generic one gives them."""

    model_config = ConfigDict(frozen=True)

    #: The service's name, and the new connection's.
    service: str
    #: Where a person gets their key.
    key_url: str
    kind: str = "http_api_key"
    base_url: str | None = None
    header_name: str | None = None
    #: The first ``GET`` is also the connection's test, so it takes no query.
    limits: tuple[KeyRequest, ...] = ()


class StarterField(BaseModel):
    """One blank of the form."""

    model_config = ConfigDict(frozen=True)

    name: str
    kind: FieldKind
    label: LocalText
    help: LocalText | None = None
    required: bool = True
    #: The most entries a list takes.
    max_items: int | None = None
    #: The connection kinds a ``connection`` field accepts.
    connection_kinds: tuple[str, ...] = ()
    #: For one outside service: how to make the connection from a key. A connection that fits the
    #: field has the same ``base_url``, when one is given.
    key_connection: KeyConnection | None = None


class Starter(BaseModel):
    """One starter as ``listStarters`` and ``getStarter`` answer it."""

    model_config = ConfigDict(frozen=True)

    slug: str = Field(pattern=r"^[a-z][a-z0-9-]{1,63}$")
    kind: Literal["agent", "workflow"]
    title: LocalText
    summary: LocalText
    #: What the person does to the new agent before publishing it, when there is something.
    before_publish: LocalText | None = None
    fields: tuple[StarterField, ...]


class StarterPage(BaseModel):
    items: list[Starter]


class UseStarterRequest(BaseModel):
    """The filled form: each field's value by the field's ``name``."""

    model_config = ConfigDict(extra="forbid")

    values: dict[str, Any] = Field(max_length=50)
    #: The robot picked in the form, for a starter that makes exactly one agent; ignored otherwise.
    avatar_seed: str = proposed_seed(
        "The robot of the agent this starter makes, as `suggestAgentRobots` offered it, for a "
        "starter that makes exactly one agent (ignored otherwise). Left out, the API picks a free "
        "one. If that robot is already used by another live agent of the workspace, a free one is "
        "stored instead: `agents[].avatar_seed` says which."
    )


class UsedAgent(BaseModel):
    """An agent the starter's workflow uses, or the one it made. ``reused`` is whether the caller
    had it already, the same as the one the starter would have made."""

    id: str
    name: str
    state: AgentState
    reused: bool
    #: The agent's robot, as ``getAgent`` answers it.
    avatar_seed: str


class UsedStarter(BaseModel):
    """What was created. An agent whose ``state`` is ``draft`` is published before the workflow
    that uses it can be tested. ``agent_ids`` is the ids of ``agents``."""

    workflow_id: str | None
    agent_ids: list[str]
    agents: list[UsedAgent]


@dataclass(frozen=True)
class AgentDraft:
    """An agent to create; the graph refers to it by the ``key`` it is listed under."""

    name: str
    change: AgentDraftChange


@dataclass(frozen=True)
class Built:
    """A starter with its blanks filled. ``graph`` is called with each agent's new id by key."""

    name: str
    description: str
    agents: dict[str, AgentDraft]
    graph: Callable[[dict[str, str]], WorkflowGraph] | None
    settings: WorkflowSettings = field(default_factory=WorkflowSettings)


#: ``(checked values, connection kind by field name, model, language, user id)`` to what is created.
#: The user is who fills the form, or None for an API key.
Build = Callable[[dict[str, Any], dict[str, str], AgentModelChoice, Language, str | None], Built]


@dataclass(frozen=True)
class StarterSpec:
    starter: Starter
    build: Build
