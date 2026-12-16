"""Versions, ranges, names and fix-by days: the arithmetic of spec §3 and §9."""
from __future__ import annotations

import functools
import re

# §3: three non-negative integers, at most 9 digits each, no leading zero.
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
# §3: package names and ids.
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

# §9: severity floor -> days from opening to the fix-by day.
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


@functools.lru_cache(maxsize=None)
def version(text: str) -> tuple[int, int, int]:
    """`text` as comparable numbers; raises ValueError for anything that is not a version."""
    found = VERSION.fullmatch(text) if isinstance(text, str) else None
    if not found:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(part) for part in found.groups())


def is_version(text) -> bool:
    """Whether `text` is a version (§3)."""
    try:
        version(text)
    except ValueError:
        return False
    return True


def is_package(text) -> bool:
    """Whether `text` is a package name (§3)."""
    return isinstance(text, str) and PACKAGE.fullmatch(text) is not None


def is_ident(text) -> bool:
    """Whether `text` is an id (§3)."""
    return isinstance(text, str) and IDENT.fullmatch(text) is not None


def inside(candidate: str, ranges: list[dict]) -> bool:
    """Whether version `candidate` lies inside any of `ranges` (§3)."""
    at = version(candidate)
    return any((one["introduced"] is None or at >= version(one["introduced"]))
               and (one["fixed"] is None or at < version(one["fixed"])) for one in ranges)


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (§9)."""
    return opened_day + next(days for floor, days in BANDS if severity >= floor)
