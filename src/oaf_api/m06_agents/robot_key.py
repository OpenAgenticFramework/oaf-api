# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The agent's robot: its stored seed and the key of the robot the UI draws from it.

**The UI draws the robot; this module only names it.** oaf-ui's ``robotFeatures`` (``robot.ts``)
hashes the seed with FNV-1a over its UTF-16 code units (``charCodeAt``), seeds a splitmix32 stream
with the hash and reads one 32-bit word per feature, in a fixed order: hue % 8, head % 6, eyes % 8,
mouth % 4, antenna % 5, ears % 2, corners % 12, with corners 0 where none are drawn (below). This
is the same computation, word for word, so the API can tell two agents that would look the same.
``tests/m06/robot_keys.json`` holds the UI's own answers for 307 seeds and the unit test compares
every one.

**The key is what a 16 or 20 px robot shows**: hue, head, eyes, antenna and corners. Mouth and ears
are drawn only from 24 px, so two robots that differ only there are the same robot in a list. The
key is ``(((hue * 6 + head) * 8 + eyes) * 5 + antenna) * 12 + corners``, from 0 to 23,039.
**Corners count as none where they are not drawn**: with the two-antenna antenna on the square,
tv or tall head (``_NO_CORNERS``) the UI draws no corner pieces, so those robots differ in nothing a
person can see whatever their corners word says: ``robotFeatures`` answers ``corners = 0`` for
them (the word is still read, so the stream stays where it was), and so does ``features``. That
leaves ``ROBOT_KEYS`` = 20,928 distinct robots (23,040 less the 3 x 8 x 8 x 11 that fold). Two live
agents of one workspace never share a key (``choose_seed``), so they never look the same at any
size. The option counts are frozen in the UI; a feature drawn below 24 px in a later release would
widen the key and need a migration of ``robot_key``. The golden vectors pin the fold too.

**Seeds are ASCII** (``SEED_PATTERN``), so a UTF-16 code unit is a character and the Python and the
TypeScript hashes cannot disagree. The hash still reads UTF-16 code units, as the UI does, and the
golden vectors pin it on non-ASCII text too (marked ``"valid_seed": false``: never stored).

A seed of an agent made before seeds were stored is the agent's own id (``agt_`` and 32 hex), the
text the UI hashed until then, so no robot changes with the upgrade. New seeds are ``rbt_`` and 16
random hex digits (``new_seed``).
"""

import secrets
from collections.abc import Callable, Collection
from dataclasses import dataclass

__all__ = [
    "KEY_RANGE",
    "ROBOT_KEYS",
    "SEED_MAX",
    "SEED_PATTERN",
    "RobotFeatures",
    "choose_seed",
    "differs",
    "features",
    "key_of",
    "new_seed",
    "robot_key",
]

#: What a seed may be: 1 to ``SEED_MAX`` ASCII letters, digits, ``_`` or ``-``. The API's fields
#: (``types.py``) use these two constants; the column's ``CHECK`` (``0025``) says the same.
SEED_PATTERN = r"^[A-Za-z0-9_-]+$"
SEED_MAX = 64

# The option counts, as ``robot.ts`` freezes them.
_HUES = 8
_HEADS = 6
_EYES = 8
_MOUTHS = 4
_ANTENNAS = 5
_EARS = 2
_CORNERS = 12

#: The (head, antenna) pairs the UI draws without corner pieces: the square (0), tv (2) and tall
#: (4) heads with the two-antenna antenna (2). Their corners are 0 (``robot.ts`` ``NO_CORNERS``).
_NO_CORNERS = frozenset({(0, 2), (2, 2), (4, 2)})
#: The range of the key: what the column's ``CHECK`` admits (0 to ``KEY_RANGE - 1``).
KEY_RANGE = _HUES * _HEADS * _EYES * _ANTENNAS * _CORNERS
#: How many different robots a 16 or 20 px tile draws: the capacity of one workspace.
ROBOT_KEYS = KEY_RANGE - _HUES * _EYES * len(_NO_CORNERS) * (_CORNERS - 1)

#: How many random seeds ``choose_seed`` tries before it gives up on a free robot. At half the
#: workspace taken a try is free one time in two, so this is never reached short of a full one.
MAX_TRIES = 4096

_MASK = 0xFFFFFFFF


@dataclass(frozen=True)
class RobotFeatures:
    """The seven feature values ``robotFeatures`` answers for a seed."""

    hue: int
    head: int
    eyes: int
    mouth: int
    antenna: int
    ears: int
    corners: int


def _fnv1a(text: str) -> int:
    """FNV-1a, 32 bit, over the UTF-16 code units of ``text`` (``charCodeAt``)."""
    h = 0x811C9DC5
    units = text.encode("utf-16-le")
    for i in range(0, len(units), 2):
        h ^= units[i] | (units[i + 1] << 8)
        h = (h * 0x01000193) & _MASK
    return h


def _splitmix32(seed: int) -> Callable[[], int]:
    state = seed & _MASK

    def nxt() -> int:
        nonlocal state
        state = (state + 0x9E3779B9) & _MASK
        z = state
        z = ((z ^ (z >> 16)) * 0x85EBCA6B) & _MASK
        z = ((z ^ (z >> 13)) * 0xC2B2AE35) & _MASK
        return (z ^ (z >> 16)) & _MASK

    return nxt


def features(seed: str) -> RobotFeatures:
    """``robotFeatures(seed)`` of ``robot.ts``."""
    nxt = _splitmix32(_fnv1a(seed))
    hue, head, eyes, mouth = nxt() % _HUES, nxt() % _HEADS, nxt() % _EYES, nxt() % _MOUTHS
    antenna, ears = nxt() % _ANTENNAS, nxt() % _EARS
    word = nxt()  # always read, so a feature appended later keeps its word
    corners = 0 if (head, antenna) in _NO_CORNERS else word % _CORNERS
    return RobotFeatures(hue, head, eyes, mouth, antenna, ears, corners)


def robot_key(seed: str) -> int:
    """The robot a 16 or 20 px tile draws for ``seed``, as one number below ``KEY_RANGE``."""
    return key_of(features(seed))


def key_of(f: RobotFeatures) -> int:
    """The key of a robot with features ``f``. Corners are folded to none where they are not drawn
    here too, so a ``RobotFeatures`` built by hand (the enumeration in the tests) keys the same."""
    corners = 0 if (f.head, f.antenna) in _NO_CORNERS else f.corners
    return (((f.hue * _HEADS + f.head) * _EYES + f.eyes) * _ANTENNAS + f.antenna) * _CORNERS + (
        corners
    )


def new_seed() -> str:
    """A new random seed: ``rbt_`` and 16 hex digits."""
    return "rbt_" + secrets.token_hex(8)


def differs(a: str, b: str) -> bool:
    """Whether the robots of ``a`` and ``b`` differ at a glance: another hue **and** another head.
    What "Another robot" offers, so the next one never reads as the same robot recoloured."""
    fa, fb = features(a), features(b)
    return fa.hue != fb.hue and fa.head != fb.head


def choose_seed(
    proposed: str | None,
    used: Collection[int],
    *,
    make: Callable[[], str] = new_seed,
    tries: int = MAX_TRIES,
) -> tuple[str, int | None]:
    """The seed to store and its ``robot_key``, given the keys ``used`` by the workspace's other
    live agents.

    ``proposed`` is kept when its robot is free. Otherwise, or with none, random seeds are tried
    until one is free. **A taken robot is never a refusal**: the caller stores the free one and
    answers it, so the person sees the robot that was saved. With every robot taken, or no free
    one found in ``tries``, the answer is a random seed and ``None``: a full workspace may repeat
    a robot, and creating an agent never fails for want of one. ``None`` is also what the unique
    index leaves out."""
    if proposed is not None:
        key = robot_key(proposed)
        if key not in used:
            return proposed, key
    if len(used) < ROBOT_KEYS:
        for _ in range(tries):
            seed = make()
            key = robot_key(seed)
            if key not in used:
                return seed, key
    return make(), None
