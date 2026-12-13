# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The lead finder starter: a kind of business and some cities in, one CSV of businesses out
(oaf-api#110).

start -> choose -> look -> find -> pages -> search -> table -> save

A model only turns the person's words into the service's categories (``choose``), and ``look``
keeps just the ones that exist. Every name, phone and address is copied by code from the service's
answer, so none can be made up.

The places are OpenStreetMap's, read through Geoapify with the person's own key. Another service
means another ``SERVICE``, and the code of ``look``, ``pages`` and ``table``.
"""

import re
from typing import Any

from oaf_kernel.contracts.m08_workflows import WorkflowGraph

from oaf_api.m06_agents.types import AgentModelChoice
from oaf_api.starters.lead_finder_kinds import KINDS
from oaf_api.starters.parts import cel, edge, node
from oaf_api.starters.table import CELL
from oaf_api.starters.types import (
    Built,
    KeyConnection,
    KeyRequest,
    Language,
    LocalText,
    Starter,
    StarterField,
    StarterSpec,
)

__all__ = ["LEAD_FINDER"]

#: The most businesses of one run, shared between its cities. What one step hands to the next must
#: stay under 1 MiB (oaf-box#21); the service sends about 2 KB for each.
MOST_PLACES = 250

SERVICE = KeyConnection(
    service="Geoapify",
    key_url="https://myprojects.geoapify.com/",
    base_url="https://api.geoapify.com",
    header_name="x-api-key",
    limits=(
        KeyRequest(path="/v1/ipinfo"),
        KeyRequest(path="/v1/geocode/search", query_keys=("text", "format", "limit", "lang")),
        KeyRequest(path="/v2/places", query_keys=("categories", "filter", "limit", "lang")),
    ),
)

STARTER = Starter(
    slug="lead-finder",
    kind="workflow",
    title=LocalText(en="Lead finder", es="Buscador de clientes"),
    summary=LocalText(
        en="Finds businesses of one kind in the cities you pick and saves them as one table, with "
        "phone, email and website when they are known. The data is OpenStreetMap's: some cities "
        "have few phones or websites.",
        es="Encuentra negocios de un tipo en las ciudades que elijas y los guarda en una tabla, "
        "con teléfono, correo y sitio web cuando se conocen. Los datos son de OpenStreetMap: "
        "algunas ciudades tienen pocos teléfonos o sitios web.",
    ),
    fields=(
        StarterField(name="name", kind="text", label=LocalText(en="Name", es="Nombre")),
        StarterField(
            name="business",
            kind="text",
            label=LocalText(en="Kind of business", es="Tipo de negocio"),
            help=LocalText(
                en="For example: dentists, or Italian restaurants.",
                es="Por ejemplo: dentistas, o restaurantes italianos.",
            ),
        ),
        StarterField(
            name="cities",
            kind="text_list",
            max_items=5,
            label=LocalText(en="Cities", es="Ciudades"),
            help=LocalText(
                en="One per line with its country: Austin, Texas, USA. At most 250 in all.",
                es="Una por línea, con el país: Valparaíso, Chile. Hasta 250 en total.",
            ),
        ),
        StarterField(
            name="connection_id",
            kind="connection",
            connection_kinds=(SERVICE.kind,),
            key_connection=SERVICE,
            label=LocalText(en="Geoapify key", es="Clave de Geoapify"),
            help=LocalText(
                en="Your own key, from a free Geoapify account. It finds the businesses.",
                es="Tu propia clave, de una cuenta gratis de Geoapify. Con ella se buscan los "
                "negocios.",
            ),
        ),
    ),
)

_CHOOSE = {
    "en": "The task names a kind of business. Reply with the categories from the list below that "
    "mean that kind, at most 5, separated by commas, and nothing else. Many places are listed only "
    "under a wider category, so add the wider one when most of what it holds is that kind: for "
    "gyms, sport.fitness with sport.fitness.gym; for Italian restaurants, only "
    "catering.restaurant.italian. A category that is only near that kind is not it: if none means "
    "it, reply: none\n\n",
    "es": "La tarea nombra un tipo de negocio. Responde con las categorías de la lista de abajo "
    "que significan ese tipo, 5 como máximo, separadas por comas, y nada más. Muchos lugares están "
    "solo en una categoría más amplia, así que agrega la más amplia cuando casi todo lo que "
    "contiene es de ese tipo: para gimnasios, sport.fitness con sport.fitness.gym; para "
    "restaurantes italianos, solo catering.restaurant.italian. Una categoría que solo se acerca a "
    "ese tipo no sirve: si ninguna lo significa, responde: none\n\n",
}
_DESCRIPTION = {
    "en": "Finds businesses of one kind in some cities and saves them as one CSV file.",
    "es": "Encuentra negocios de un tipo en algunas ciudades y los guarda en un CSV.",
}
_FILE = {"en": "leads.csv", "es": "clientes.csv"}
_COLUMNS = {
    "en": ["Name", "Kind", "Phone", "Email", "Website", "Address", "City", "Country", "Source"],
    "es": [
        "Nombre",
        "Tipo",
        "Teléfono",
        "Correo",
        "Sitio web",
        "Dirección",
        "Ciudad",
        "País",
        "Fuente",
    ],
}
_SOURCE = {
    "en": "© OpenStreetMap contributors, via Geoapify",
    "es": "© colaboradores de OpenStreetMap, vía Geoapify",
}
#: What a person reads when the run stops.
_SAID = {
    "en": {
        "kind": "no category of the service means this kind of business; try other words: ",
        "key": "the service refused the key; check it in Connections",
        "spent": "the key has no searches left for now; try again tomorrow",
        "failed": "the service answered with an error: ",
        "city": "this city was not found; add its country: ",
        "empty": "no business of this kind was found in these cities",
    },
    "es": {
        "kind": "ninguna categoría del servicio significa este tipo de negocio; prueba con otras "
        "palabras: ",
        "key": "el servicio rechazó la clave; revísala en Conexiones",
        "spent": "a la clave no le quedan búsquedas por ahora; inténtalo mañana",
        "failed": "el servicio respondió con un error: ",
        "city": "no se encontró esta ciudad; agrega su país: ",
        "empty": "no se encontró ningún negocio de este tipo en estas ciudades",
    },
}

#: One item for each city. ``categories`` is the same in all of them.
_LOOK = """\
import re
from urllib.parse import urlencode

KINDS = __KINDS__
BUSINESS = __BUSINESS__
CITIES = __CITIES__
LANG = __LANG__
SAID = __SAID__


def run(items):
    said = re.findall(r"[a-z0-9_.]+", str(items[0].get("answer") or "").lower())
    known = set(KINDS)
    chosen = [word for word in dict.fromkeys(w.strip(".") for w in said) if word in known][:5]
    if not chosen:
        raise ValueError(SAID["kind"] + BUSINESS)
    return [
        {
            "categories": ",".join(chosen),
            "path": "/v1/geocode/search?"
            + urlencode({"text": city, "format": "json", "limit": 1, "lang": LANG}),
        }
        for city in CITIES
    ]
"""

_ANSWER = '''\
def answer(item):
    """The service's answer as data, or the reason there is none."""
    status = item.get("status")
    if status in (401, 403):
        raise ValueError(SAID["key"])
    if status in (402, 429):
        raise ValueError(SAID["spent"])
    if status != 200 or item.get("truncated"):
        raise ValueError(SAID["failed"] + str(status) + " " + str(item.get("body"))[:200])
    return json.loads(item["body"])
'''

#: One search for each city. The categories are added at the end of ``path`` by the next step.
_PAGES = (
    """\
import json
from urllib.parse import urlencode

CITIES = __CITIES__
LANG = __LANG__
MOST = __MOST__
SAID = __SAID__


"""
    + _ANSWER
    + """

def run(items):
    paths = []
    for city, item in zip(CITIES, items):
        found = answer(item).get("results") or []
        if not found:
            raise ValueError(SAID["city"] + city)
        asked = {
            "filter": "place:" + found[0]["place_id"],
            "limit": MOST // len(CITIES),
            "lang": LANG,
        }
        paths.append({"path": "/v2/places?" + urlencode(asked) + "&categories="})
    return paths
"""
)

_TABLE = (
    """\
import csv
import io
import json
import re

KINDS = set(__KINDS__)
COLUMNS = __COLUMNS__
SOURCE = __SOURCE__
SAID = __SAID__


"""
    + CELL
    + """

"""
    + _ANSWER
    + """

def row(place):
    raw = (place.get("datasource") or {}).get("raw") or {}
    contact = place.get("contact") or {}

    def known(key):
        return place.get(key) or contact.get(key) or raw.get(key) or raw.get("contact:" + key)

    # The longest is the most exact. The service also lists what is not a kind, as wheelchair.yes.
    kinds = [c for c in place.get("categories") or [] if c in KINDS]
    kind = max(kinds, key=lambda c: (c.count("."), len(c)), default="")
    return (
        place.get("name"),
        kind.partition(".")[2].replace(".", " ").replace("_", " "),
        known("phone"),
        known("email"),
        known("website"),
        place.get("formatted"),
        place.get("city"),
        place.get("country"),
        SOURCE,
    )


def run(items):
    places = [f.get("properties") or {} for i in items for f in answer(i).get("features") or []]
    rows = dict.fromkeys(tuple(map(cell, row(place))) for place in places if place.get("name"))
    if not rows:
        raise ValueError(SAID["empty"])
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(COLUMNS)
    # The ones a person can reach come first.
    writer.writerows(sorted(rows, key=lambda r: -sum(map(bool, r[2:5]))))
    # Excel reads accents right only with this mark at the start.
    return [{"text": "\\ufeff" + out.getvalue()}]
"""
)


def _filled(source: str, blanks: dict[str, Any]) -> str:
    # In one pass, so a blank's name inside the person's own words is left alone.
    return re.sub("|".join(blanks), lambda found: repr(blanks[found[0]]), source)


def build(
    values: dict[str, Any],
    kinds: dict[str, str],
    model: AgentModelChoice,
    language: Language,
    user_id: str | None,
) -> Built:
    blanks = {
        "__KINDS__": KINDS,
        "__BUSINESS__": values["business"],
        "__CITIES__": values["cities"],
        "__LANG__": language,
        "__MOST__": MOST_PLACES,
        "__COLUMNS__": _COLUMNS[language],
        "__SOURCE__": _SOURCE[language],
        "__SAID__": _SAID[language],
    }

    def code(name: str, source: str, x: int) -> Any:
        return node(name, "data.code", {"source": _filled(source, blanks)}, "all_items", x)

    def ask(name: str, path: str, x: int) -> Any:
        settings = {
            "tool": {"tool_id": "http.get", "schema_version": 1},
            "connection_id": values["connection_id"],
            "args": {"fields": {"path": path}},
        }
        return node(name, "tool.call", settings, "per_item", x)

    chooser = {"prompt": _CHOOSE[language] + "\n".join(KINDS), "model": model.model_dump()}

    def graph(agents: dict[str, str]) -> WorkflowGraph:
        return WorkflowGraph(
            nodes=[
                node("start", "trigger.manual", {}, "all_items", 0),
                node("choose", "agent.quick", {"quick_agent": chooser}, "per_item", 220),
                code("look", _LOOK, 440),
                ask("find", "item.path", 660),
                code("pages", _PAGES, 880),
                ask("search", "item.path + node.look[0].categories", 1100),
                code("table", _TABLE, 1320),
                node(
                    "save",
                    "output.write_file",
                    {
                        "name": _FILE[language],
                        "content_type": "text/csv",
                        "content": "item.text",
                    },
                    "per_item",
                    1540,
                ),
            ],
            edges=[
                edge("start", "choose", cel(values["business"])),
                edge("choose", "look"),
                edge("look", "find"),
                edge("find", "pages"),
                edge("pages", "search"),
                edge("search", "table"),
                edge("table", "save"),
            ],
        )

    return Built(name=values["name"], description=_DESCRIPTION[language], agents={}, graph=graph)


LEAD_FINDER = StarterSpec(starter=STARTER, build=build)
