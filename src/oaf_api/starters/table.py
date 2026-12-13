# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow that reads pages and saves one CSV file (oaf-api#100).

start -> pages (one item each) -> reader agent -> table -> save

The agent reads one page and returns its rows as data; the ``table`` step writes the CSV. An agent
asked to write the file itself left a comma unquoted and repeated a row. One page for each call
also keeps a long page from crowding out the others.
"""

import re
from collections.abc import Callable
from typing import Any

from oaf_kernel.contracts.m08_workflows import WorkflowGraph

from oaf_api.starters.parts import edge, node
from oaf_api.starters.types import Language

__all__ = ["CELL", "rows_schema", "table_graph", "table_source"]

_PAGE = {"en": "Page", "es": "Página"}
_UNREAD = {"en": "(this page could not be read)", "es": "(no se pudo leer esta página)"}

#: A step's ``cell``: every CSV a starter writes goes through it. It needs ``re``.
CELL = '''\
def cell(value):
    """The value, tidied. Text a spreadsheet would run as a formula gets a quote in front."""
    lines = (" ".join(line.split()) for line in str("" if value is None else value).splitlines())
    text = "\\n".join(line for line in lines if line)
    sum_like = text[:1] in ("+", "-") and not re.fullmatch(r"[+-][\\d\\s().,%/-]*", text)
    return "'" + text if text[:1] in ("=", "@") or sum_like else text
'''

_TABLE = (
    """\
import csv
import io
import re

PAGES = __PAGES__
COLUMNS = __COLUMNS__
BEST_FIRST = __BEST_FIRST__
PAGE = __PAGE__
UNREAD = __UNREAD__


"""
    + CELL
    + '''

def plain(address):
    """The address without what an agent may drop or add when it repeats it."""
    return re.sub(r"^(https?://)?(www\\.)?", "", str(address).strip().lower()).rstrip("/")


def score(row):
    try:
        return float(row.get(BEST_FIRST) or 0)
    except (TypeError, ValueError):
        return 0.0


def run(items):
    known = {plain(page): page for page in PAGES}
    found, read = [], set()
    for item in items:
        data = item.get("data") or {}
        if not data.get("read"):
            continue
        page = known.get(plain(data.get("page")), data.get("page") or "")
        read.add(page)
        found += [(row, page) for row in data.get("items") or [] if isinstance(row, dict)]
    if not read:
        raise ValueError("none of the pages could be read")
    if BEST_FIRST:
        found.sort(key=lambda pair: -score(pair[0]))
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([cell(title) for _, title in COLUMNS] + [PAGE])
    seen = set()
    for row, page in found:
        cells = tuple(cell(row.get(key)) for key, _ in COLUMNS)
        if cells not in seen and any(cells):
            seen.add(cells)
            writer.writerow([*cells, page])
    for page in PAGES:
        if page not in read:
            writer.writerow([UNREAD] + [""] * (len(COLUMNS) - 1) + [page])
    # Excel reads accents and currency signs right only with this mark at the start.
    return [{"text": "\\ufeff" + out.getvalue()}]
'''
)


def table_source(
    pages: list[str],
    columns: list[tuple[str, str]],
    language: Language,
    best_first: str | None = None,
) -> str:
    """The ``table`` step's code. ``columns`` are each field's key and its title in the file;
    ``best_first`` is the number field to sort by."""
    blanks = {
        "__PAGES__": pages,
        "__COLUMNS__": columns,
        "__BEST_FIRST__": best_first,
        "__PAGE__": _PAGE[language],
        "__UNREAD__": _UNREAD[language],
    }
    # In one pass, so a blank's name inside the person's own words is left alone.
    return re.sub("|".join(blanks), lambda found: repr(blanks[found[0]]), _TABLE)


def rows_schema(row: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """What the reader agent returns for one page: the fields of ``row`` for each row."""
    return {
        "type": "object",
        "properties": {
            "page": {"type": "string", "description": "The address given as the task, unchanged."},
            "read": {"type": "boolean", "description": "False when the page could not be read."},
            "items": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": row,
                    "required": list(row),
                    "additionalProperties": False,
                },
            },
        },
        "required": ["page", "read", "items"],
        "additionalProperties": False,
    }


def table_graph(
    pages: list[str], source: str, file_name: str
) -> Callable[[dict[str, str]], WorkflowGraph]:
    """The graph, waiting for the id of the agent listed as ``reader``."""
    rows = repr([{"url": page} for page in pages])

    def graph(agents: dict[str, str]) -> WorkflowGraph:
        return WorkflowGraph(
            nodes=[
                node("start", "trigger.manual", {}, "all_items", 0),
                node(
                    "pages",
                    "data.code",
                    {"source": f"def run(items):\n    return {rows}\n"},
                    "all_items",
                    220,
                ),
                node(
                    "read",
                    "agent.published",
                    {"agent_id": agents["reader"]},
                    "per_item",
                    440,
                    on_error="continue",
                ),
                node("table", "data.code", {"source": source}, "all_items", 660),
                node(
                    "save",
                    "output.write_file",
                    {"name": file_name, "content_type": "text/csv", "content": "item.text"},
                    "per_item",
                    880,
                ),
            ],
            edges=[
                edge("start", "pages"),
                edge("pages", "read", "item.url"),
                edge("read", "table"),
                edge("table", "save"),
            ],
        )

    return graph
