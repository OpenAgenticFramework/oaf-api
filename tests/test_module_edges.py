# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The Python half of the module edges (phase 3 Task 13, oaf-api#56): ``oaf-api`` imports no file
parser.

Files a tenant uploads (knowledge sources, attachments) are read inside boxes, by the ingestion
run's image, never by the platform process (phase 3 plan Task 13; ADR 0005): a parser in this
process would put untrusted document bytes through native code next to the platform database's
credentials. So no module under ``src/oaf_api`` may import one, and none may be in the locked
dependency set, where a transitive import could reach it without any line here naming it.

The database half -- no foreign key or SQL across module schemas -- is ``tests/db/
test_module_edges.py``.
"""

import ast
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "oaf_api"

#: Top-level import names of document and office-file parsers. A name here is matched against the
#: first dotted part of every ``import`` and ``from ... import`` in the package.
PARSER_MODULES = frozenset(
    {
        "pypdf",
        "PyPDF2",
        "pdfminer",
        "pdfplumber",
        "fitz",
        "pymupdf",
        "pikepdf",
        "docx",
        "docx2txt",
        "openpyxl",
        "xlrd",
        "pptx",
        "odf",
        "ebooklib",
        "unstructured",
        "textract",
        "tika",
        "markitdown",
        "bs4",
        "lxml",
        "html5lib",
        "magic",
    }
)

#: The same parsers by distribution name, as ``uv.lock`` lists them (normalised: lower case,
#: ``_`` and ``.`` as ``-``).
PARSER_DISTRIBUTIONS = frozenset(
    {
        "pypdf",
        "pypdf2",
        "pdfminer-six",
        "pdfplumber",
        "pymupdf",
        "pikepdf",
        "python-docx",
        "docx2txt",
        "openpyxl",
        "xlrd",
        "python-pptx",
        "odfpy",
        "ebooklib",
        "unstructured",
        "textract",
        "tika",
        "markitdown",
        "beautifulsoup4",
        "lxml",
        "html5lib",
        "python-magic",
    }
)


def imported_parsers(source: str) -> set[str]:
    """The parser modules ``source`` imports, by top-level name."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        else:
            continue
        found |= {n.split(".")[0] for n in names} & PARSER_MODULES
    return found


def locked_parsers(lock_text: str) -> set[str]:
    """The parser distributions a ``uv.lock`` resolves."""
    lock = tomllib.loads(lock_text)
    names = {str(p["name"]).lower().replace("_", "-").replace(".", "-") for p in lock["package"]}
    return names & PARSER_DISTRIBUTIONS


def test_oaf_api_imports_no_file_parser() -> None:
    modules = sorted(SOURCE.rglob("*.py"))
    assert len(modules) > 100, "the instrument found no package to scan"
    offenders = {
        str(path.relative_to(ROOT)): sorted(found)
        for path in modules
        if (found := imported_parsers(path.read_text(encoding="utf-8")))
    }
    assert offenders == {}


def test_no_file_parser_is_in_the_locked_dependencies() -> None:
    lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    assert "fastapi" in lock, "the instrument read no lock file"
    assert locked_parsers(lock) == set()


def test_the_scan_sees_a_planted_parser_import() -> None:
    """The negative controls: each import form, and a locked distribution, is caught."""
    assert imported_parsers("import pypdf\n") == {"pypdf"}
    assert imported_parsers("from docx.document import Document\n") == {"docx"}
    assert imported_parsers("import os, openpyxl.reader as r\n") == {"openpyxl"}
    assert imported_parsers("from . import docx\n") == set()  # a local module, not the parser
    planted = '[[package]]\nname = "fastapi"\n\n[[package]]\nname = "PDFMiner.six"\n'
    assert locked_parsers(planted) == {"pdfminer-six"}
