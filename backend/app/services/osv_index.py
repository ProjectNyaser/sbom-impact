"""Build compact SQLite indexes from the raw OSV snapshot directory."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

from . import osv
from .severity import severity_from_record

BATCH_SIZE = 2000

SCHEMA = """
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE vulns (
    pkg TEXT NOT NULL,
    osv_id TEXT NOT NULL,
    entry TEXT NOT NULL,
    PRIMARY KEY (pkg, osv_id)
) WITHOUT ROWID;
"""


def _first_url(record: dict, osv_id: str) -> str:
    for ref in record.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            return str(ref["url"])
    return f"https://osv.dev/vulnerability/{osv_id}"


def _encode_events(rng: dict) -> list[str]:
    events: list[str] = []
    for event in rng.get("events") or []:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            events.append(f"i:{event['introduced']}")
        elif "fixed" in event:
            events.append(f"f:{event['fixed']}")
        elif "last_affected" in event:
            events.append(f"l:{event['last_affected']}")
        elif "limit" in event:
            events.append(f"m:{event['limit']}")
    return events


def record_rows(ecosystem: str, record: dict, osv_id: str) -> list[tuple[str, str, str]]:
    """Turn one OSV record into (package, osv_id, entry_json) index rows."""
    osv_eco = osv.OSV_ECOSYSTEM[ecosystem]
    summary = (record.get("summary") or "").strip()
    severity = severity_from_record(record)
    url = _first_url(record, osv_id)

    grouped: dict[str, dict[str, list]] = {}
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        if pkg.get("ecosystem") != osv_eco:
            continue
        name = osv.normalize_name(ecosystem, pkg.get("name") or "")
        if not name:
            continue
        slot = grouped.setdefault(name, {"r": [], "v": []})
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            events = _encode_events(rng)
            if events:
                slot["r"].append([rng.get("type") or "ECOSYSTEM", events])
        for version in affected.get("versions") or []:
            slot["v"].append(str(version))

    rows: list[tuple[str, str, str]] = []
    for name, slot in grouped.items():
        entry: dict = {"s": summary, "sev": severity, "u": url}
        if slot["r"]:
            entry["r"] = slot["r"]
        if slot["v"]:
            entry["v"] = list(dict.fromkeys(slot["v"]))
        payload = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        rows.append((name, osv_id, payload))
    return rows


def resolve_ecosystem_dir(snapshot_dir: Path, ecosystem: str) -> Path:
    wanted = osv.OSV_ECOSYSTEM[ecosystem]
    directory = snapshot_dir / wanted
    if directory.exists():
        return directory
    if snapshot_dir.exists():
        for child in snapshot_dir.iterdir():
            if child.is_dir() and child.name.lower() == wanted.lower():
                return child
    raise FileNotFoundError(f"OSV snapshot directory not found: {directory}")


def build_index(ecosystem: str, snapshot_dir: Path, out_path: Path, force: bool = False) -> dict[str, int]:
    """Compile one ecosystem's JSON files into a SQLite index at ``out_path``."""
    directory = resolve_ecosystem_dir(snapshot_dir, ecosystem)
    files = sorted(directory.glob("*.json"))
    if not files:
        raise FileNotFoundError(f"No OSV JSON files in {directory}")

    if out_path.exists() and not force:
        try:
            conn = sqlite3.connect(out_path)
            row = conn.execute("SELECT value FROM meta WHERE key = 'format_version'").fetchone()
            conn.close()
            if row and str(row[0]) == str(osv.INDEX_FORMAT_VERSION):
                return {}
        except sqlite3.Error:
            pass

    tmp_path = out_path.with_suffix(".sqlite.tmp")
    if tmp_path.exists():
        tmp_path.unlink()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(tmp_path)
    conn.executescript(SCHEMA)

    started = time.time()
    record_count = 0
    entry_count = 0
    packages: set[str] = set()
    batch: list[tuple[str, str, str]] = []

    for index, path in enumerate(files, start=1):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(record, dict):
            continue
        osv_id = str(record.get("id") or path.stem)
        rows = record_rows(ecosystem, record, osv_id)
        if rows:
            record_count += 1
            batch.extend(rows)
            packages.update(name for name, _, _ in rows)
        if len(batch) >= BATCH_SIZE:
            conn.executemany("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", batch)
            entry_count += len(batch)
            batch.clear()

    if batch:
        conn.executemany("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", batch)
        entry_count += len(batch)
        batch.clear()

    meta = {
        "format_version": str(osv.INDEX_FORMAT_VERSION),
        "ecosystem": ecosystem,
        "osv_ecosystem": osv.OSV_ECOSYSTEM[ecosystem],
        "source_dir": str(directory),
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "record_count": str(record_count),
        "entry_count": str(entry_count),
        "package_count": str(len(packages)),
    }
    conn.executemany("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", list(meta.items()))
    conn.commit()
    conn.execute("VACUUM")
    conn.close()

    os.replace(tmp_path, out_path)
    return {
        "records": record_count,
        "entries": entry_count,
        "packages": len(packages),
        "files": len(files),
        "seconds": round(time.time() - started, 1),
    }
