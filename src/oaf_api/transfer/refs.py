# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Where a definition holds an id, and how to swap it for a local name and back (oaf-api#98).

One table and three walks, used by **both** directions, so the export and the import cannot
disagree about where an id lives. Node settings are an open map by design -- each step kind
declares its own, and an installed package or a later release adds kinds this one has never seen
-- so the walks are driven by **the field name and the value's shape together**, never by the
step kind:

* the field name must be one of ``NAMES`` (``agent_id``, ``workflow_id``, ``connection_id``,
  ``error_workflow_id``, ``recipients``), or the value must be a model reference (a map carrying
  both ``provider_id`` and ``model_name``);
* **and** the value must have the shape of one of this install's ids
  (``<2-5 letters>_<32 hex>``) with that field's prefix.

Both halves matter. Without the names, a mapping field a person called ``connection_id`` whose
value is an expression would be rewritten. Without the shape, a ``data.set`` field genuinely named
``connection_id`` and holding text would be read as an id. Together they match the places a
platform id really sits and leave a person's own text alone -- and because they look at the field
rather than at the kind, a step kind that grows a ``connection_id`` this release has never heard
of is carried correctly rather than leaked.

``pack.scrub`` is the net under all of it: whatever these walks did not recognise, it removes.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "MODEL_FIELDS",
    "NAMES",
    "Found",
    "found_in",
    "id_shaped",
    "is_id",
    "scrub",
    "with_ids",
    "with_names",
]

#: Every id of this platform: a 2-5 letter prefix and a uuid's 32 hex digits (``oaf_kernel.ids``).
#: Used as a search, so ``scrub`` finds one inside a longer string too.
id_shaped = re.compile(r"[a-z]{2,5}_[0-9a-f]{32}")

#: Settings field name -> (what its id names, the prefix that kind of id carries). ``recipients``
#: names people, which never travel: ``with_names`` drops them.
NAMES: dict[str, tuple[str, str]] = {
    "agent_id": ("agent", "agt"),
    "workflow_id": ("workflow", "wf"),
    "error_workflow_id": ("workflow", "wf"),
    "connection_id": ("connection", "conn"),
    "recipients": ("person", "usr"),
}
#: A map carrying both of these is a model reference (``agent.quick``'s ``quick_agent.model``).
MODEL_FIELDS = ("provider_id", "model_name")


def is_id(value: Any, prefix: str) -> bool:
    """Whether ``value`` is exactly one id with this prefix."""
    return (
        isinstance(value, str)
        and value.startswith(f"{prefix}_")
        and id_shaped.fullmatch(value) is not None
    )


@dataclass
class Found:
    """What one definition's settings point at, in the order they were met, each once."""

    agents: list[str] = field(default_factory=list)
    workflows: list[str] = field(default_factory=list)
    connections: list[str] = field(default_factory=list)
    #: ``(provider id, model name)`` pairs: a model is the two together, never the provider alone.
    models: list[tuple[str, str]] = field(default_factory=list)
    people: list[str] = field(default_factory=list)

    def _add(self, where: list[Any], value: Any) -> None:
        if value not in where:
            where.append(value)

    def add_agent(self, value: str) -> None:
        self._add(self.agents, value)

    def add_workflow(self, value: str) -> None:
        self._add(self.workflows, value)

    def add_connection(self, value: str) -> None:
        self._add(self.connections, value)

    def add_model(self, value: tuple[str, str]) -> None:
        self._add(self.models, value)

    def add_person(self, value: str) -> None:
        self._add(self.people, value)


def _model_ref(node: Any) -> tuple[str, str] | None:
    """``node`` as a model reference, or None. The provider id must be one, so a mapping field
    pair that happens to carry these two names is left alone."""
    if not isinstance(node, Mapping) or any(name not in node for name in MODEL_FIELDS):
        return None
    provider, model = node["provider_id"], node["model_name"]
    if not is_id(provider, "prv") or not isinstance(model, str) or not model:
        return None
    return provider, model


def found_in(node: Any, into: Found | None = None) -> Found:
    """Every id ``node`` holds, however deep."""
    out = Found() if into is None else into
    if isinstance(node, Mapping):
        pair = _model_ref(node)
        if pair is not None:
            out.add_model(pair)
        for key, value in node.items():
            what = NAMES.get(str(key))
            if what is not None:
                _collect(out, what, value)
            found_in(value, out)
    elif isinstance(node, (list, tuple)):
        for item in node:
            found_in(item, out)
    return out


def _collect(out: Found, what: tuple[str, str], value: Any) -> None:
    kind, prefix = what
    for one in value if isinstance(value, (list, tuple)) else [value]:
        if not is_id(one, prefix):
            continue
        if kind == "agent":
            out.add_agent(one)
        elif kind == "workflow":
            out.add_workflow(one)
        elif kind == "connection":
            out.add_connection(one)
        else:
            out.add_person(one)


def with_names(
    node: Any,
    *,
    agents: Mapping[str, str],
    workflows: Mapping[str, str],
    connections: Mapping[str, str],
    models: Mapping[tuple[str, str], str],
) -> Any:
    """``node`` with every id replaced by its local name.

    A person's id is never named: the field it sat in is dropped (the whole field, when every
    entry of it was a person). An id with no name in the maps is left for ``scrub`` to remove,
    which is the fail-closed half: a name this call could not find is not a value to keep.
    """
    if isinstance(node, Mapping):
        pair = _model_ref(node)
        if pair is not None and pair in models:
            return {**dict(node), "provider_id": models[pair], "model_name": node["model_name"]}
        out: dict[str, Any] = {}
        for key, value in node.items():
            what = NAMES.get(str(key))
            if what is None:
                out[key] = with_names(
                    value,
                    agents=agents,
                    workflows=workflows,
                    connections=connections,
                    models=models,
                )
                continue
            kind, prefix = what
            if kind == "person":
                kept = [one for one in _as_list(value) if not is_id(one, prefix)]
                if kept:  # a list that was not only people keeps what was not a person
                    out[key] = kept if isinstance(value, (list, tuple)) else kept[0]
                continue
            named = _named(kind, agents, workflows, connections)
            out[key] = _renamed(value, prefix, named)
        return out
    if isinstance(node, (list, tuple)):
        return [
            with_names(
                item, agents=agents, workflows=workflows, connections=connections, models=models
            )
            for item in node
        ]
    return node


def with_ids(
    node: Any,
    *,
    agents: Mapping[str, str],
    workflows: Mapping[str, str],
    connections: Mapping[str, str],
    models: Mapping[str, tuple[str, str]],
) -> Any:
    """``node`` with every local name replaced by the id this install gave it.

    **A name none of the maps has is left exactly as it is**, and that is not a leak: a file
    holding a value with the shape of an install's id is refused whole (``unpack.check``), so what
    is left here is a plain name the file itself did not define.

    Where that is caught, exactly: for an agent's child agents, connections and models -- which
    ``unpack.check`` can name precisely -- up front, as ``unknown_reference``. For a step's
    settings, **not here and not by ``graph.validate``**, which checks the graph's shape and its
    expressions and says nothing about whether an ``agent_id`` names anything: the draft is
    created with the name in it, reads back with no problems, and ``publishWorkflow`` is what
    refuses it. Only a hand-edited file gets there -- one this release wrote resolves every
    reference it carries.
    """
    if isinstance(node, Mapping):
        provider = node.get("provider_id")
        if (
            all(name in node for name in MODEL_FIELDS)
            and isinstance(provider, str)
            and provider in models
        ):
            chosen = models[provider]
            return {**dict(node), "provider_id": chosen[0], "model_name": chosen[1]}
        out: dict[str, Any] = {}
        for key, value in node.items():
            what = NAMES.get(str(key))
            if what is None or what[0] == "person":
                out[key] = with_ids(
                    value,
                    agents=agents,
                    workflows=workflows,
                    connections=connections,
                    models=models,
                )
                continue
            given = _named(what[0], agents, workflows, connections)
            out[key] = _renamed(value, None, given)
        return out
    if isinstance(node, (list, tuple)):
        return [
            with_ids(
                item, agents=agents, workflows=workflows, connections=connections, models=models
            )
            for item in node
        ]
    return node


def _as_list(value: Any) -> Sequence[Any]:
    return value if isinstance(value, (list, tuple)) else [value]


def _named(
    kind: str,
    agents: Mapping[str, str],
    workflows: Mapping[str, str],
    connections: Mapping[str, str],
) -> Mapping[str, str]:
    return {"agent": agents, "workflow": workflows, "connection": connections}[kind]


def _renamed(value: Any, prefix: str | None, known: Mapping[str, str]) -> Any:
    """``value``, which is one name or a list of them, with each one the map knows replaced.

    ``prefix`` is the id prefix a value must carry to be replaced (the export direction); ``None``
    accepts any string the map knows (the import direction, where the value is a local name).
    """

    def one(item: Any) -> Any:
        if not isinstance(item, str) or item not in known:
            return item
        if prefix is not None and not is_id(item, prefix):
            return item
        return known[item]

    if isinstance(value, (list, tuple)):
        return [one(item) for item in value]
    return one(value)


def scrub(node: Any, at: str = "") -> tuple[Any, list[str]]:
    """``node`` with every value that still has the shape of one of this install's ids removed,
    and the paths it removed them at.

    The net under the walks above, and the reason the file can be said to carry no id of the
    install it came from however odd a definition is: a step kind nobody here knows, a variable
    holding an id, an engine setting this release has never seen. A string that **contains** one
    is emptied whole rather than edited, because half of a value is not a value.

    Names are not walked: an item's, a blank's and a node's own ``id`` are the file's own
    structure, and a node id may legitimately have an id's shape (``send_`` and 32 hex digits is
    a valid node id).
    """
    skip = ("id", "name", "from_node", "to_node", "from_port", "to_port", "slug", "tool_id")
    if isinstance(node, Mapping):
        out: dict[str, Any] = {}
        removed: list[str] = []
        for key, value in node.items():
            where = f"{at}.{key}" if at else str(key)
            if str(key) in skip:
                out[key] = value
                continue
            kept, gone = scrub(value, where)
            out[key] = kept
            removed.extend(gone)
        return out, removed
    if isinstance(node, (list, tuple)):
        items: list[Any] = []
        removed = []
        for index, item in enumerate(node):
            kept, gone = scrub(item, f"{at}[{index}]")
            items.append(kept)
            removed.extend(gone)
        return items, removed
    if isinstance(node, str) and id_shaped.search(node):
        return "", [at or "."]
    return node, []
