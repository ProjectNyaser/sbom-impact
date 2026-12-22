"""Load a local OSV snapshot and match components against it.

The snapshot directory holds one JSON file per advisory. Scanning it on every
process start is slow, so ``scripts/build_osv_index.py`` compiles it into one
SQLite index per ecosystem. Matching reads the index when it exists and falls
back to the raw snapshot directory otherwise.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from functools import lru_cache
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

try:
    import semver
except ImportError:  # pragma: no cover
    semver = None

REPO_ROOT = Path(__file__).resolve().parents[3]
LOGGER = logging.getLogger(__name__)

OSV_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI"}
_DIR_NAMES = {"npm": "npm", "pypi": "PyPI"}
INDEX_FORMAT_VERSION = 1
_INDEX_FILES = {"npm": "npm.sqlite", "pypi": "pypi.sqlite"}


def snapshot_root() -> Path:
    raw = os.environ.get("OSV_SNAPSHOT_DIR", "")
    if raw:
        path = Path(raw)
        return path if path.is_absolute() else (REPO_ROOT / path).resolve()
    return (REPO_ROOT / "data" / "osv-snapshot").resolve()


def index_root() -> Path:
    raw = os.environ.get("OSV_INDEX_DIR", "")
    if raw:
        path = Path(raw)
        return path if path.is_absolute() else (REPO_ROOT / path).resolve()
    return snapshot_root().parent / "osv-index"


def index_path(ecosystem: str) -> Path:
    return index_root() / _INDEX_FILES[ecosystem]


def snapshot_available(ecosystem: str) -> bool:
    """True when a readable index or raw snapshot directory for the ecosystem exists."""
    conn = _open_index(ecosystem)
    if conn is not None:
        conn.close()
        return True
    directory = _ecosystem_dir(ecosystem)
    return bool(directory and any(directory.glob("*.json")))


def normalize_name(ecosystem: str, name: str) -> str:
    """Normalize a package name for lookup.

    PyPI names are case-insensitive with ``-_.`` runs treated as one ``-``
    (PEP 503). npm names are lowercase.
    """
    cleaned = name.strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    return cleaned.lower()


def _ecosystem_dir(ecosystem: str) -> Path | None:
    root = snapshot_root()
    if not root.exists():
        return None
    wanted = _DIR_NAMES.get(ecosystem, ecosystem).lower()
    for child in root.iterdir():
        if child.is_dir() and child.name.lower() == wanted:
            return child
    return None


# ---------- version comparison ----------


def _cmp_npm(a: str, b: str) -> int | None:
    if semver is not None:
        try:
            va, vb = semver.Version.parse(a), semver.Version.parse(b)
            return (va > vb) - (va < vb)
        except ValueError:
            pass
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion:
        return None
    return (va > vb) - (va < vb)


def _cmp(ecosystem: str, a: str, b: str) -> int | None:
    if ecosystem == "npm":
        return _cmp_npm(a, b)
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion:
        return None
    return (va > vb) - (va < vb)


# ---------- range matching ----------

# Events are stored as "<kind>:<value>": i=introduced, f=fixed,
# l=last_affected, m=limit.


def _match(version: str, ecosystem: str, ranges: list[Any], versions: list[str]) -> tuple[bool, str | None]:
    """Return (affected, smallest fixed version above ``version``)."""
    affected = bool(versions) and version in versions
    fixed_candidates: list[str] = []

    for rng in ranges:
        if not isinstance(rng, (list, tuple)) or len(rng) != 2:
            continue
        rng_type, events = rng
        if rng_type == "GIT":
            continue
        introduced: str | None = None
        for raw_event in events or []:
            if not isinstance(raw_event, str) or ":" not in raw_event:
                continue
            kind, value = raw_event.split(":", 1)
            if kind == "i":
                introduced = value
            elif kind in ("f", "l", "m"):
                if introduced is not None:
                    if introduced == "0":
                        low_ok = True
                    else:
                        c = _cmp(ecosystem, version, introduced)
                        low_ok = c is not None and c >= 0
                    if low_ok:
                        if kind == "f":
                            high = _cmp(ecosystem, version, value)
                            if high is not None and high < 0:
                                affected = True
                                fixed_candidates.append(value)
                        elif kind == "l":
                            high = _cmp(ecosystem, version, value)
                            if high is not None and high <= 0:
                                affected = True
                        else:  # limit is an exclusive upper bound
                            high = _cmp(ecosystem, version, value)
                            if high is not None and high < 0:
                                affected = True
                introduced = None
        if introduced is not None:
            if introduced == "0":
                affected = True
            else:
                c = _cmp(ecosystem, version, introduced)
                if c is not None and c >= 0:
                    affected = True

    fixed: str | None = None
    if affected and fixed_candidates:
        greater = [v for v in fixed_candidates if (_cmp(ecosystem, v, version) or 0) > 0]
        if greater:
            fixed = greater[0]
            for candidate in greater[1:]:
                if (_cmp(ecosystem, candidate, fixed) or 0) < 0:
                    fixed = candidate
    return affected, fixed


# ---------- index reading ----------


def _open_index(ecosystem: str) -> sqlite3.Connection | None:
    path = index_path(ecosystem)
    if not path.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        row = conn.execute("SELECT value FROM meta WHERE key = 'format_version'").fetchone()
    except sqlite3.Error as exc:
        LOGGER.warning("OSV index %s is unreadable: %s", path, exc)
        return None
    if not row or str(row[0]) != str(INDEX_FORMAT_VERSION):
        conn.close()
        LOGGER.warning("OSV index %s has an unsupported format, rebuild it", path)
        return None
    return conn


def _decode_entry(osv_id: str, payload: str) -> dict[str, Any]:
    data = json.loads(payload)
    return {
        "osv_id": osv_id,
        "summary": data.get("s") or "",
        "severity": data.get("sev") or "unknown",
        "url": data.get("u"),
        "ranges": data.get("r") or [],
        "versions": data.get("v") or [],
    }


def _lookup_index(conn: sqlite3.Connection, pkg: str) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT osv_id, entry FROM vulns WHERE pkg = ?", (pkg,)).fetchall()
    return [_decode_entry(osv_id, entry) for osv_id, entry in rows]


# ---------- fallback: raw snapshot directory ----------


def _first_reference(record: dict[str, Any]) -> str | None:
    for ref in record.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            return ref["url"]
    return None


@lru_cache(maxsize=4)
def _load_dir_index(ecosystem: str, directory: str) -> dict[str, list[dict[str, Any]]]:
    from .severity import severity_from_record

    osv_eco = OSV_ECOSYSTEM.get(ecosystem, ecosystem)
    index: dict[str, list[dict[str, Any]]] = {}
    for path in Path(directory).glob("*.json"):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        osv_id = record.get("id")
        if not osv_id:
            continue
        summary = record.get("summary") or ""
        severity = severity_from_record(record)
        url = _first_reference(record)
        for affected in record.get("affected") or []:
            pkg = affected.get("package") or {}
            if pkg.get("ecosystem") != osv_eco:
                continue
            name = normalize_name(ecosystem, pkg.get("name") or "")
            if not name:
                continue
            ranges = []
            for rng in affected.get("ranges") or []:
                events = []
                for event in rng.get("events") or []:
                    if "introduced" in event:
                        events.append(f"i:{event['introduced']}")
                    elif "fixed" in event:
                        events.append(f"f:{event['fixed']}")
                    elif "last_affected" in event:
                        events.append(f"l:{event['last_affected']}")
                    elif "limit" in event:
                        events.append(f"m:{event['limit']}")
                if events:
                    ranges.append([rng.get("type") or "ECOSYSTEM", events])
            index.setdefault(name, []).append(
                {
                    "osv_id": osv_id,
                    "summary": summary,
                    "severity": severity,
                    "url": url,
                    "ranges": ranges,
                    "versions": [str(v) for v in (affected.get("versions") or [])],
                }
            )
    return index


def _fallback_entries(ecosystem: str, pkg: str) -> list[dict[str, Any]]:
    directory = _ecosystem_dir(ecosystem)
    if directory is None:
        return []
    return _load_dir_index(ecosystem, str(directory)).get(pkg) or []


def match_components(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match SBOM components against the local OSV snapshot."""
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    connections: dict[str, sqlite3.Connection | None] = {}
    try:
        for comp in components:
            name = comp.get("name")
            version = comp.get("version")
            ecosystem = comp.get("ecosystem")
            if not name or not version or ecosystem not in ("npm", "pypi"):
                continue
            if ecosystem not in connections:
                connections[ecosystem] = _open_index(ecosystem)
            conn = connections[ecosystem]
            pkg = normalize_name(ecosystem, name)
            entries = _lookup_index(conn, pkg) if conn is not None else _fallback_entries(ecosystem, pkg)
            for entry in entries:
                affected, fixed = _match(version, ecosystem, entry["ranges"], entry["versions"])
                if not affected:
                    continue
                key = (name, version, ecosystem, entry["osv_id"])
                if key in seen:
                    continue
                seen.add(key)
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
    finally:
        for conn in connections.values():
            if conn is not None:
                conn.close()
    return hits
