"""Ecosystems, versions, ranges, names and fix-by days: the arithmetic of stage 2 and §3.

A version belongs to an ecosystem; two versions are the same when neither is older than
the other, however they are written. `order(ecosystem, text)` is the comparable key every
rule in the service uses.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                              # stage 2: characters of a version

# A number: at most 9 digits, no leading zero (§3).
NUMBER = r"(?:0|[1-9][0-9]{0,8})"

# plain, as §3.
PLAIN = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})")
# wren: core, optional pre-release, optional build metadata.
WREN = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
                  r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                  r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
# heron: optional epoch, one to five release numbers, at most one suffix.
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                   rf"(?:(a|b|rc)({NUMBER})|\.(post|dev)({NUMBER}))?")
# crane: optional epoch, upstream part, optional revision.
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")

# §3: package names and ids.
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

# §9: severity floor -> days from opening to the fix-by day.
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

# heron suffix order: dev < a < b < rc < none < post.
HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
CRANE_END = ((0,), 0)                      # the end of a crane part


def _plain(text: str) -> tuple:
    found = PLAIN.fullmatch(text)
    if not found:
        raise ValueError(f"not a plain version: {text!r}")
    return tuple(int(part) for part in found.groups())


def _wren(text: str) -> tuple:
    found = WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(part) for part in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    identifiers = []
    for one in found[4].split("."):
        if one.isdigit():
            if not re.fullmatch(NUMBER, one):
                raise ValueError(f"not a wren version: {text!r}")
            identifiers.append((1, int(one)))
        else:
            identifiers.append((0, one))
    return core, 0, tuple(identifiers)


def _heron(text: str) -> tuple:
    found = HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(one) for one in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), HERON_RANK[kind], int(number or 0)


def _char_rank(char: str) -> int:
    """crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    """A crane part as alternating (non-digit, digit) runs, ended by CRANE_END."""
    runs = [((*map(_char_rank, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, CRANE_END)


def _crane(text: str) -> tuple:
    found = CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=None)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of `ecosystem` sorts by (stage 2, Versions); raises ValueError."""
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def is_version(ecosystem: str, text) -> bool:
    """Whether `text` is a version of `ecosystem`."""
    try:
        order(ecosystem, text)
    except ValueError:
        return False
    return True


def same(ecosystem: str, a: str, b: str) -> bool:
    """Whether `a` and `b` are the same version, however they are written."""
    return order(ecosystem, a) == order(ecosystem, b)


def is_package(text) -> bool:
    """Whether `text` is a package name (§3)."""
    return isinstance(text, str) and PACKAGE.fullmatch(text) is not None


def is_ident(text) -> bool:
    """Whether `text` is an id (§3)."""
    return isinstance(text, str) and IDENT.fullmatch(text) is not None


def inside(ecosystem: str, candidate: str, ranges: list[dict]) -> bool:
    """Whether `candidate` lies inside any of `ranges`, in `ecosystem`'s order."""
    at = order(ecosystem, candidate)
    return any((one["introduced"] is None or at >= order(ecosystem, one["introduced"]))
               and (one["fixed"] is None or at < order(ecosystem, one["fixed"]))
               for one in ranges)


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (§9)."""
    return opened_day + next(days for floor, days in BANDS if severity >= floor)
