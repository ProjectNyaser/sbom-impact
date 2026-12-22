"""Load a local OSV snapshot and match components against it."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

try:
    import semver
except ImportError:  # pragma: no cover
    semver = None

REPO_ROOT = Path(__file__).resolve().parents[3]

OSV_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI"}
_DIR_NAMES = {"npm": "npm", "pypi": "PyPI"}


def snapshot_root() -> Path:
    raw = os.environ.get("OSV_SNAPSHOT_DIR", "")
    if raw:
        path = Path(raw)
        return path if path.is_absolute() else (REPO_ROOT / path).resolve()
    return (REPO_ROOT / "data" / "osv-snapshot").resolve()


def _ecosystem_dir(ecosystem: str) -> Path | None:
    root = snapshot_root()
    if not root.exists():
        return None
    wanted = _DIR_NAMES.get(ecosystem, ecosystem).lower()
    for child in root.iterdir():
        if child.is_dir() and child.name.lower() == wanted:
            return child
    return None


def _cmp(ecosystem: str, a: str, b: str) -> int | None:
    if ecosystem == "npm":
        if semver is None:
            return None
        try:
            va = semver.Version.parse(a)
            vb = semver.Version.parse(b)
        except ValueError:
            return None
        return (va > vb) - (va < vb)
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion:
        return None
    return (va > vb) - (va < vb)


def _in_range(version: str, ecosystem: str, introduced: str, fixed: str) -> bool:
    if introduced != "0":
        c = _cmp(ecosystem, version, introduced)
        if c is None or c < 0:
            return False
    c = _cmp(ecosystem, version, fixed)
    return c is not None and c < 0


def _in_range_last(version: str, ecosystem: str, introduced: str, last: str) -> bool:
    if introduced != "0":
        c = _cmp(ecosystem, version, introduced)
        if c is None or c < 0:
            return False
    c = _cmp(ecosystem, version, last)
    return c is not None and c <= 0


def _match_affected(version: str, ecosystem: str, affected: dict[str, Any]) -> tuple[bool, str | None]:
    """Return (affected, smallest fixed version above the current one)."""
    versions = affected.get("versions") or []
    if version in versions:
        return True, None

    candidates: list[str] = []
    for rng in affected.get("ranges") or []:
        events = rng.get("events") or []
        introduced: str | None = None
        for event in events:
            if "introduced" in event:
                introduced = event["introduced"]
            elif "fixed" in event and introduced is not None:
                if _in_range(version, ecosystem, introduced, event["fixed"]):
                    candidates.append(event["fixed"])
                introduced = None
            elif "last_affected" in event and introduced is not None:
                if _in_range_last(version, ecosystem, introduced, event["last_affected"]):
                    return True, None
                introduced = None
        if introduced is not None:
            if introduced == "0":
                return True, None
            c = _cmp(ecosystem, version, introduced)
            if c is not None and c >= 0:
                return True, None
    if candidates:
        candidates.sort(key=lambda v: Version(v) if ecosystem != "npm" else semver.Version.parse(v))
        return True, candidates[0]
    return False, None


def _severity(record: dict[str, Any]) -> str:
    db_specific = record.get("database_specific") or {}
    sev = db_specific.get("severity") if isinstance(db_specific, dict) else None
    if isinstance(sev, str) and sev:
        return sev.lower()
    return "unknown"


@lru_cache(maxsize=4)
def _load_index(ecosystem: str) -> dict[str, list[dict[str, Any]]]:
    directory = _ecosystem_dir(ecosystem)
    if directory is None:
        return {}
    osv_eco = OSV_ECOSYSTEM.get(ecosystem, ecosystem)
    index: dict[str, list[dict[str, Any]]] = {}
    for path in directory.glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        osv_id = record.get("id")
        if not osv_id:
            continue
        affected_list = []
        for affected in record.get("affected") or []:
            pkg = affected.get("package") or {}
            if pkg.get("ecosystem") != osv_eco:
                continue
            affected_list.append(affected)
            name = pkg.get("name")
            if not name:
                continue
            index.setdefault(name, []).append(
                {
                    "osv_id": osv_id,
                    "summary": record.get("summary") or "",
                    "severity": _severity(record),
                    "url": _first_reference(record),
                    "affected": affected,
                }
            )
    return index


def _first_reference(record: dict[str, Any]) -> str | None:
    for ref in record.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            return ref["url"]
    return None


def match_components(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match SBOM components against the local OSV snapshot."""
    hits: list[dict[str, Any]] = []
    for comp in components:
        name = comp.get("name")
        version = comp.get("version")
        ecosystem = comp.get("ecosystem")
        if not name or not version or ecosystem not in ("npm", "pypi"):
            continue
        entries = _load_index(ecosystem).get(name) or []
        for entry in entries:
            affected, fixed = _match_affected(version, ecosystem, entry["affected"])
            if not affected:
                continue
            hits.append(
                {
                    "component_name": name,
                    "component_version": version,
                    "ecosystem": ecosystem,
                    "osv_id": entry["osv_id"],
                    "summary": entry["summary"],
                    "severity": entry["severity"],
                    "fixed_version": fixed,
                    "osv_url": entry["url"],
                }
            )
    return hits
