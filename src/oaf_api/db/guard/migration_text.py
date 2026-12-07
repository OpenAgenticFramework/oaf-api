# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Expected definer functions, read from the reviewed migration text (never from the catalog).

A migration keeps each function definition whole in one Python string literal. Every string
literal in the file is read; every function definition in it must have the one shape below, or the
file is refused (``MigrationTextError``) rather than read partly. The signature is normalised to
what ``p.oid::regprocedure`` prints under ``search_path = pg_catalog``.
"""

import ast
import hashlib
import importlib
import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from alembic.script import ScriptDirectory

# ``manifest`` imports nothing from here, so this direction carries no cycle.
from oaf_api.db.guard.manifest import EXTERNAL_MODULES
from oaf_api.db.migrations import MIGRATION_PACKAGES


class MigrationTextError(Exception):
    """A migration's text could not be read the way the guard needs."""


# How a definer's body is reduced before it is hashed, and the name of that decision so an artefact
# generated under the old one is refused rather than compared across the change.
#
# **Exact, after one round of this ticket shipped a version that collapsed runs of whitespace.**
# That version was sensitive to the harmless change and blind to the dangerous one, which is the
# wrong way round in both directions at once:
#
#   BEGIN                                        BEGIN
#     -- guard                                     -- guard IF NOT allowed() THEN RAISE ...; END IF;
#     IF NOT allowed() THEN RAISE ...; END IF;     PERFORM privileged_work();
#     PERFORM privileged_work();                 END
#   END
#
# A newline collapses to a space, so the comment on the right swallows the authorisation check and
# the two bodies hash identically -- a definer with its guard commented out, accepted. Meanwhile
# ``RETURN 1+2`` and ``RETURN 1 + 2`` hashed differently, so the tolerance it was bought for was
# not even delivered. Collapsing whitespace inside a ``'string literal'`` changed values too.
#
# What a safe tolerant reduction would need, stated no more strongly than it is true: **lexical**
# awareness of where comments and string literals begin and end. Not a full parser -- that was the
# first claim here and it was too strong -- but a plpgsql lexer handling ``--``, ``/* */``, quoted
# identifiers, ``'...'`` with doubled quotes, and dollar-quoting with arbitrary tags. That is a
# real component with its own failure modes, and a partial one would read as rigour while being
# wrong in exactly the cases that matter.
#
# The cheap near-miss, since it is the first thing anybody will reach for: stripping only leading
# indentation per line, ``re.sub(r"(?m)^[ \t]+", "", body)``, does preserve the comment boundary
# above, because it never removes a newline. It is still unsafe -- it rewrites the indentation
# inside a multi-line string or dollar-quoted literal, so it changes values -- which is the same
# class of defect as the collapse it replaces, just rarer and therefore worse to discover.
#
# So the digest binds the body byte for byte. The cost is real and is stated where it lands: a
# purely cosmetic reformat over there moves the digest and this repository goes red until the
# artefact is regenerated. That is one command, on a file generated from the migration being
# reformatted anyway, and it is the safe direction of being wrong.
NORMALISATION = "exact-v1"
_DIGEST = re.compile(rf"{re.escape(NORMALISATION)}:[0-9a-f]{{64}}")


def body_digest(body: str) -> str:
    """``sha256`` of the body exactly as written, prefixed with the reduction it was taken under.

    The prefix is not decoration: ``external_chain`` refuses an artefact whose declared reduction
    is not this one **and** any individual digest that does not carry this prefix and a sha256, so
    this string is what makes the change above a loud failure rather than a silent mis-comparison
    that would read exactly like a tampered definer. The second half of that was missing when this
    docstring first claimed it, and a mixed-reduction artefact was accepted and compared.
    """
    return f"{NORMALISATION}:{hashlib.sha256(body.encode()).hexdigest()}"


@dataclass(frozen=True)
class ExpectedFunction:
    """What a revision says a definer should be.

    ``body`` is the reviewed text, for a module whose migrations this release ships. For an
    **external** module it is ``None`` and ``body_digest`` carries a hash of that text
    instead, read from that module's published chain (``external/``): oaf-api holds no other
    repository's SQL, and a change over there fails loudly here rather than drifting silently.
    Exactly one of the two is set.
    """

    signature: str
    security_definer: bool
    language: str
    volatility: str  # "i", "s" or "v"
    proconfig: str
    body: str | None = None
    body_digest: str | None = None

    def __post_init__(self) -> None:
        """Enforce the exclusivity the docstring above claims.

        With neither set, every body comparison in ``_check_definers`` is skipped **and** the
        unanchored report stays quiet, because that report asks whether the signature is in the
        expectation mapping at all. So an expectation with no anchor is the one shape that is
        neither enforced nor reported -- the exact state this whole change exists to remove, and
        the constructor permitted it while the docstring denied it. Checked here rather than at
        each use so membership in the mapping is a sufficient test for being anchored, which is
        what the callers rely on.
        """
        if (self.body is None) == (self.body_digest is None):
            raise MigrationTextError(
                f"{self.signature}: exactly one of body and body_digest must be set"
            )


_ANY_DEFINITION = re.compile(r"\bcreate\s+(?:or\s+replace\s+)?function\b", re.IGNORECASE)
_DEFINITION = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+"
    r"(?P<name>[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)\s*\((?P<args>[^()]*)\)\s*"
    r"RETURNS\s+(?P<returns>.+?)\s+"
    r"LANGUAGE\s+(?P<language>[a-z]+)\s+"
    r"(?P<volatility>STABLE|VOLATILE|IMMUTABLE)\s+"
    r"(?P<definer>SECURITY\s+DEFINER\s+)?"
    r"SET\s+search_path\s*=\s*(?P<path>[a-z_][a-z0-9_]*(?:\s*,\s*[a-z_][a-z0-9_]*)*)\s+"
    r"AS\s+(?P<tag>\$[a-z_]*\$)(?P<body>.*?)(?P=tag)",
    re.IGNORECASE | re.DOTALL,
)
_VOLATILITY = {"stable": "s", "volatile": "v", "immutable": "i"}
_MODES = {"in", "out", "inout", "variadic"}
_DEFAULT = re.compile(r"\s+(?:default\b|=).*$", re.IGNORECASE | re.DOTALL)

# Type spellings accepted in a definer's arguments, mapped to how regprocedure prints them.
_TYPES = {
    "uuid": "uuid",
    "text": "text",
    "bigint": "bigint",
    "int8": "bigint",
    "integer": "integer",
    "int": "integer",
    "int4": "integer",
    "smallint": "smallint",
    "boolean": "boolean",
    "bool": "boolean",
    "bytea": "bytea",
    "jsonb": "jsonb",
    "interval": "interval",
    "timestamptz": "timestamp with time zone",
    "timestamp with time zone": "timestamp with time zone",
    "date": "date",
}


def _canonical_type(spelling: str) -> str | None:
    words = " ".join(spelling.lower().split())
    suffix = ""
    while words.endswith("[]"):
        words, suffix = words[:-2].rstrip(), suffix + "[]"
    base = _TYPES.get(words)
    return None if base is None else base + suffix


def _argument_type(argument: str, where: str) -> str | None:
    """The regprocedure spelling of one argument's type, or ``None`` for an OUT argument."""
    text = _DEFAULT.sub("", argument.strip())
    words = text.split()
    if words and words[0].lower() in _MODES:
        if words[0].lower() == "out":
            return None
        words = words[1:]
    for start in (0, 1):  # with or without a parameter name in front of the type
        found = _canonical_type(" ".join(words[start:]))
        if found is not None:
            return found
    raise MigrationTextError(f"{where}: cannot read argument {argument.strip()!r}")


def _is_definer_ish(span: str) -> bool:
    """Whether an unreadable definition might be a ``SECURITY DEFINER``, erring towards yes.

    This decides whether to **skip** a definition the parser cannot read or to refuse the file, so
    being wrong permissively drops a definer out of the artefact silently, leaves its pin
    unanchored, and makes the resulting report prescribe a regeneration that reproduces the same
    omission. It therefore answers "can I be sure this is **not** a definer", not "does it look
    like one".

    A literal ``"security definer" in span.lower()`` was the first attempt and failed open on three
    spellings Postgres accepts -- ``SECURITY  DEFINER`` with two spaces, the two words on separate
    lines, and ``SECURITY /*x*/ DEFINER`` -- all three measured being skipped. So the rule is
    inverted: only an explicit ``SECURITY INVOKER``, or no ``SECURITY`` clause at all, is
    confidently not a definer. Anything else, a comment between the two words included, is refused
    and named. That is occasionally over-strict and it is the side to be wrong on.
    """
    if not re.search(r"\bsecurity\b", span, re.IGNORECASE):
        return False
    return not re.search(r"\bsecurity\s+invoker\b", span, re.IGNORECASE)


def parse_functions(
    text: str, where: str, *, definers_only: bool = False
) -> dict[str, ExpectedFunction]:
    """Every function definition in the string literals of a migration file's ``text``.

    Strict by default: a ``CREATE FUNCTION`` this parser cannot read is an error, because for
    **our own** migrations the parser is the guard — a definition it cannot read is a definition
    nobody pinned, and oaf-api decides the form of its own SQL.

    ``definers_only`` is for an **external** module, and the difference is a question of standing.
    oaf-api pins another repository's definers, so it must be able to read those; it has no say
    over the rest of their SQL, and refusing their whole migration over an ordinary
    ``LANGUAGE sql`` helper makes the artefact unregenerable and blocks their release. Measured: a
    one-line helper in a synthetic oaf-runner migration refused the generator outright. So an
    unreadable definition that is **confidently not** a definer is skipped, and anything that
    might be one is still an error — the thing we pin has to be legible, and silently dropping a
    definer would leave its pin unanchored with nobody told why, while the report would tell an
    operator to regenerate, which reproduces the omission. ``_is_definer_ish`` draws that line and
    errs towards refusing.
    """
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise MigrationTextError(f"{where}: cannot parse ({exc.msg})") from None
    found: dict[str, ExpectedFunction] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
            continue
        literal = node.value
        matches = list(_DEFINITION.finditer(literal))
        unreadable = [
            start
            for start in (m.start() for m in _ANY_DEFINITION.finditer(literal))
            if not any(m.start() == start for m in matches)
        ]
        if unreadable and definers_only:
            # Each unreadable definition's own span: from its ``CREATE FUNCTION`` to the next
            # definition or the end of the literal, so the question below is about that definition
            # and not its neighbours. Cutting at the next definition can shorten the span of one
            # whose body contains another ``CREATE FUNCTION``, which is harmless here: a
            # ``SECURITY`` clause precedes ``AS $tag$``, so it is inside the span either way.
            bounds = sorted(m.start() for m in _ANY_DEFINITION.finditer(literal)) + [len(literal)]
            unreadable = [
                start
                for start in unreadable
                if _is_definer_ish(literal[start : bounds[bounds.index(start) + 1]])
            ]
        if unreadable:
            raise MigrationTextError(
                f"{where}, line {node.lineno}: a function definition is not in the form the "
                "guard reads (schema-qualified name, RETURNS, LANGUAGE, volatility, "
                "SET search_path, AS $tag$ body $tag$)"
            )
        for m in matches:
            types = [
                t
                for a in m["args"].split(",")
                if a.strip()
                for t in [_argument_type(a, where)]
                if t is not None
            ]
            signature = f"{m['name'].lower()}({','.join(types)})"
            path = ", ".join(p.strip().lower() for p in m["path"].split(","))
            found[signature] = ExpectedFunction(
                signature=signature,
                security_definer=m["definer"] is not None,
                language=m["language"].lower(),
                volatility=_VOLATILITY[m["volatility"].lower()],
                proconfig=f"search_path={path}",
                body=m["body"],
            )
    return found


# ------------------------------------------------------------------------ external chains

# Where the published chains live. A module-level name rather than a constant folded into the
# loader, so a test can point it at a chain it publishes itself: a test that simulates a future
# external revision has to publish that revision too, or it is simulating a world this release
# does not describe -- which the guard then correctly refuses.
EXTERNAL_DIR = Path(__file__).parent / "external"


def forget_external_chains() -> None:
    """Drop every cache that reads ``EXTERNAL_DIR``, after it is repointed.

    All three caches below derive from that directory, so a helper that cleared only some of
    them would answer from the old one while appearing to have been reset: ``expected_functions``
    holds the digests it read, so repointing the directory under it changes no answer it has
    already given. The accompanying test derives this list from the module rather than repeating
    it, so a cache added later and not cleared here fails rather than going quiet.
    """
    external_chain.cache_clear()
    module_scripts.cache_clear()
    expected_functions.cache_clear()


@dataclass(frozen=True)
class ExternalChain:
    """One external module's published chain: its revision graph and its definers' digests.

    Generated by ``scripts/gen_external_chain.py`` from that repository's own migrations and
    checked in here. It carries no SQL — a digest of each definer's body, and the
    properties ``parse_functions`` reads from the same text — so this release never holds another
    repository's code, and a change over there fails loudly against the digest.
    """

    module: str
    generated_from: str  # the commit of the repository the artefact was generated from
    normalisation: str
    revisions: dict[str, tuple[tuple[str, ...], dict[str, ExpectedFunction]]]


def _parents(rev: object, script: ScriptDirectory | None = None) -> tuple[str, ...]:
    """A revision's parents: ``down_revision`` **and** ``depends_on``, both being ancestry.

    ``script`` resolves a ``depends_on`` written as a **branch label** to the revision it denotes.
    Without it a label is published as a parent naming nothing in the graph, and ancestry then ends
    there silently -- every pin above goes undelivered with no finding saying why. The external
    path gets the same resolution in ``scripts/gen_external_chain.py`` and a load-time refusal for
    anything still unplaceable; this is the own-module half of that, which was missing while the
    comment here claimed the two paths agreed.
    """
    out: set[str] = set()
    for attr in ("down_revision", "dependencies"):
        edge = getattr(rev, attr, None)
        if edge is None:
            continue
        out.update((edge,) if isinstance(edge, str) else tuple(edge))
    if script is None:
        return tuple(sorted(out))
    return tuple(sorted({script.get_revision(name).revision for name in out}))


@cache
def external_chain(module: str) -> ExternalChain | None:
    """``module``'s published chain, or ``None`` when this release carries no artefact for it."""
    # Only a module this release calls external. Without this an ``external/oaf.json`` dropped in
    # beside the real artefact would replace a **shipped** module's chain -- its migration text
    # swapped for digests nobody reviewed -- and the only thing standing in the way would be the
    # generator's own ``--module`` choices, which is a guard on the writer, not on the reader.
    if module not in EXTERNAL_MODULES:
        return None
    path = EXTERNAL_DIR / f"{module}.json"
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise MigrationTextError(f"{path.name}: cannot parse ({exc.msg})") from None
    if not isinstance(raw, dict):
        raise MigrationTextError(f"{path.name}: not a JSON object; regenerate the artefact")
    if raw.get("module") != module:
        raise MigrationTextError(f"{path.name}: describes {raw.get('module')!r}, not {module!r}")
    if raw.get("normalisation") != NORMALISATION:
        # A digest taken under another normalisation cannot be compared with one taken under this
        # one, and silently comparing them would be worse than refusing.
        raise MigrationTextError(
            f"{path.name}: digests were taken under {raw.get('normalisation')!r}, "
            f"this release normalises as {NORMALISATION!r}; regenerate the artefact"
        )
    # **Every field this loader reads is required and type-checked, never defaulted or coerced.**
    # Scoped deliberately: the entry's own ``signature``, which an earlier generator wrote beside
    # the mapping key, is not read at all -- the key is authoritative -- and the generator no
    # longer emits it, so there is one place a signature is written rather than two that can
    # disagree. An older artefact still carrying it loads, and the copy is ignored.
    #
    # There were three separate
    # ways a malformed artefact produced a *plausible* answer rather than a refusal, and
    # they share one cause: ``.get(k, default)`` and ``str(...)``/``bool(...)`` turn a missing or
    # wrong-typed field into a value this release then enforces against a live database. The worst
    # was ``bool("false") is True``, which records a function that the artefact says is **not** a
    # definer as one that is. Absent ``revisions`` gave an empty chain, which reads as "that module
    # has no published chain" -- the quietest wrong answer available. So every field is required,
    # every type is asserted, and nothing is converted.
    revisions: dict[str, tuple[tuple[str, ...], dict[str, ExpectedFunction]]] = {}
    for key, want in (("revisions", dict), ("generated_from", str), ("module", str)):
        if not isinstance(raw.get(key), want):
            raise MigrationTextError(
                f"{path.name}: {key!r} is {type(raw.get(key)).__name__}, not "
                f"{want.__name__}; regenerate the artefact"
            )
    for revision, entry in raw["revisions"].items():
        where = f"{path.name}: {revision}"
        if not isinstance(entry, dict):
            raise MigrationTextError(f"{where}: not an object; regenerate the artefact")
        for field, shape in (("parents", list), ("definers", dict)):
            if field not in entry:
                raise MigrationTextError(f"{where}: no {field!r}; regenerate the artefact")
            if not isinstance(entry[field], shape):
                raise MigrationTextError(
                    f"{where}: {field} is {type(entry[field]).__name__}, not {shape.__name__}"
                )
        if not all(isinstance(parent, str) for parent in entry["parents"]):
            raise MigrationTextError(f"{where}: a parent is not a revision name")
        functions = {}
        for signature, fn in entry["definers"].items():
            if not isinstance(fn, dict):
                raise MigrationTextError(f"{where}: {signature} is not an object")
            for field, kind in (
                ("security_definer", bool),
                ("language", str),
                ("volatility", str),
                ("proconfig", str),
                ("body_digest", str),
            ):
                if field not in fn:
                    raise MigrationTextError(f"{where}: {signature} has no {field!r}")
                if not isinstance(fn[field], kind):
                    raise MigrationTextError(
                        f"{where}: {signature}'s {field} is {type(fn[field]).__name__}, "
                        f"not {kind.__name__}; regenerate the artefact"
                    )
            # Per entry, not only the top-level field. A digest carrying another reduction's prefix
            # inside an artefact that declares this one was accepted and then compared, so the
            # finding read "body does not match the digest" -- which sends a reader hunting for a
            # tampered definer when the artefact is simply the wrong shape.
            if not _DIGEST.fullmatch(fn["body_digest"]):
                raise MigrationTextError(
                    f"{where}: {signature} has digest {fn['body_digest']!r}, which is not "
                    f"{NORMALISATION!r} followed by a sha256; regenerate the artefact"
                )
            functions[signature] = ExpectedFunction(
                signature=signature,
                security_definer=fn["security_definer"],
                language=fn["language"],
                volatility=fn["volatility"],
                proconfig=fn["proconfig"],
                body_digest=fn["body_digest"],
            )
        revisions[revision] = (tuple(entry["parents"]), functions)
    unknown = {
        parent for parents, _ in revisions.values() for parent in parents if parent not in revisions
    }
    if unknown:
        # A parent naming nothing in the graph cannot be walked, so ancestry silently stops there
        # and every pin above it goes undelivered with no finding naming the cause. Alembic's
        # ``depends_on`` may be written as a **branch label** rather than a revision id, which is
        # the likeliest way this arrives; the generator resolves labels, and this is the check that
        # says so if it ever fails to.
        raise MigrationTextError(
            f"{path.name}: {sorted(unknown)} named as parents but not described; "
            "regenerate the artefact"
        )
    return ExternalChain(
        module=module,
        generated_from=raw["generated_from"],
        normalisation=raw["normalisation"],
        revisions=revisions,
    )


@dataclass(frozen=True)
class ModuleScripts:
    """A module's revisions: id -> (file, parent ids).

    The file is ``None`` for an external module, whose chain comes from its published artefact
    rather than from a package this release ships — the parents are still there, which is what
    ``ancestors`` needs, and the expected functions come from the artefact's digests.
    """

    revisions: dict[str, tuple[Path | None, tuple[str, ...]]]


@cache
def module_scripts(module: str) -> ModuleScripts | None:
    """The revisions shipped for ``module``, or ``None`` when its package is not shipped."""
    chain = external_chain(module)
    if chain is not None:
        # An external module's chain, with no file per revision: ancestry comes from the published
        # parents and the expected functions from the published digests, so every caller below
        # takes one code path rather than branching on who ships the module.
        return ModuleScripts({r: (None, parents) for r, (parents, _) in chain.revisions.items()})
    package = MIGRATION_PACKAGES.get(module)
    if package is None:
        return None
    try:
        imported = importlib.import_module(package)
    except ModuleNotFoundError as exc:
        if exc.name is not None and package.startswith(exc.name):
            return None
        raise
    locations = list(getattr(imported, "__path__", []))
    if not locations:
        raise MigrationTextError(f"{package} is not a package")
    script = ScriptDirectory(str(locations[0]))
    revisions: dict[str, tuple[Path | None, tuple[str, ...]]] = {}
    for rev in script.walk_revisions():
        # Both edge kinds, and both label-resolved, as ``scripts/gen_external_chain.py`` does for
        # an external module. ``down_revision`` alone was the rule here, which made the two graphs
        # disagree: this release would have read a ``depends_on`` edge of theirs and not one of
        # ours, and the defect that edge causes -- a revision publishing as a root, so a grant
        # pinned to its dependency silently stops being due -- is the same either way. SPEC's claim
        # that ancestry applies to their chain as to ours is only true once both read both.
        revisions[rev.revision] = (Path(rev.path), _parents(rev, script))
    return ModuleScripts(revisions)


@cache
def expected_functions(migration: str) -> dict[str, ExpectedFunction] | None:
    """The functions ``<module>/<revision>`` defines, or ``None`` when it is not shipped."""
    module, _, revision = migration.partition("/")
    chain = external_chain(module)
    if chain is not None:
        entry = chain.revisions.get(revision)
        return None if entry is None else dict(entry[1])
    scripts = module_scripts(module)
    if scripts is None or revision not in scripts.revisions:
        return None
    path = scripts.revisions[revision][0]
    if path is None:  # pragma: no cover - only an external chain has no file, handled above
        return None
    return parse_functions(path.read_text(encoding="utf-8"), migration)


def ancestors(scripts: ModuleScripts, heads: list[str]) -> set[str] | None:
    """Every revision at or below ``heads``; ``None`` when a head is not a shipped revision."""
    seen: set[str] = set()
    todo = list(heads)
    while todo:
        rev = todo.pop()
        if rev in seen:
            continue
        if rev not in scripts.revisions:
            return None
        seen.add(rev)
        todo.extend(scripts.revisions[rev][1])
    return seen
