# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the starters build their agents and graphs from."""

import json
from typing import Any
from urllib.parse import urlsplit

from oaf_kernel.contracts.m06_agents import check_allowed_host
from oaf_kernel.contracts.m08_workflows import Edge, Mapping, Node, NodeKindRef, Position
from oaf_kernel.errors import ApiError

__all__ = ["cel", "edge", "node", "site_hosts"]


def site_hosts(addresses: list[str]) -> list[str]:
    """Each address's host, with and without ``www.``: sites redirect between the two, and a
    redirect is followed only to an allowed host."""
    hosts: dict[str, None] = {}
    for address in addresses:
        host = (urlsplit(address).hostname or "").lower()
        hosts[host] = None
        twin = host.removeprefix("www.") if host.startswith("www.") else f"www.{host}"
        try:
            hosts[check_allowed_host(twin)] = None
        except ApiError:  # an IP address, or a name of one part, has no such twin
            continue
    return list(hosts)


def cel(value: Any) -> str:
    """``value`` as a CEL literal; JSON's strings and lists are CEL's."""
    return json.dumps(value, ensure_ascii=False)


def node(name: str, slug: str, settings: dict[str, Any], mode: str, x: int, **more: Any) -> Node:
    return Node.model_validate(
        {
            "id": name,
            "kind": NodeKindRef(slug=slug, version=1),
            "settings": settings,
            "position": Position(x=x, y=0),
            "mode": mode,
            **more,
        }
    )


def edge(source: str, target: str, task: str | None = None, port: str = "main") -> Edge:
    return Edge(
        from_node=source,
        from_port=port,
        to_node=target,
        to_port="main",
        mapping=None if task is None else Mapping(fields={"task": task}),
    )


def into(source: str, target: str, place: int) -> Edge:
    """An edge into one of a merge step's places, counted from 1."""
    return Edge(from_node=source, from_port="main", to_node=target, to_port=f"in_{place}")
