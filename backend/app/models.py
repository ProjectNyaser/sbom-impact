"""Data layer: SQLite queries for projects, snapshots and vulnerability hits."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .db import connect


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------- projects ----------

def create_project(name: str, path: str, ecosystem: str) -> dict[str, Any]:
    conn = connect()
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, path, ecosystem, created_at) VALUES (?, ?, ?, ?)",
            (name, path, ecosystem, utc_now()),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)
    finally:
        conn.close()


def get_project(project_id: int) -> dict[str, Any] | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_project_by_path(path: str) -> dict[str, Any] | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM projects WHERE path = ?", (path,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_projects() -> list[dict[str, Any]]:
    conn = connect()
    try:
        rows = conn.execute("SELECT * FROM projects ORDER BY id").fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            project = dict(row)
            latest = conn.execute(
                "SELECT id, scanned_at, status, component_count FROM snapshots "
                "WHERE project_id = ? ORDER BY id DESC LIMIT 1",
                (project["id"],),
            ).fetchone()
            if latest:
                project["last_scan_at"] = latest["scanned_at"]
                project["last_status"] = latest["status"]
                project["component_count"] = latest["component_count"]
                project["vuln_count"] = conn.execute(
                    "SELECT COUNT(*) FROM vulnerability_hits WHERE snapshot_id = ?",
                    (latest["id"],),
                ).fetchone()[0]
            else:
                project["last_scan_at"] = None
                project["last_status"] = None
                project["component_count"] = 0
                project["vuln_count"] = 0
            result.append(project)
        return result
    finally:
        conn.close()


def delete_project(project_id: int) -> bool:
    conn = connect()
    try:
        cur = conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------- snapshots ----------

def create_snapshot(
    project_id: int,
    status: str,
    components: list[dict[str, Any]],
    error: str | None = None,
) -> dict[str, Any]:
    conn = connect()
    try:
        cur = conn.execute(
            "INSERT INTO snapshots (project_id, scanned_at, status, component_count, components_json, error) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                project_id,
                utc_now(),
                status,
                len(components),
                json.dumps(components, ensure_ascii=False),
                error,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM snapshots WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)
    finally:
        conn.close()


def get_snapshot(snapshot_id: int) -> dict[str, Any] | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_snapshots(project_id: int) -> list[dict[str, Any]]:
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT id, project_id, scanned_at, status, component_count, error "
            "FROM snapshots WHERE project_id = ? ORDER BY id DESC",
            (project_id,),
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["vuln_count"] = conn.execute(
                "SELECT COUNT(*) FROM vulnerability_hits WHERE snapshot_id = ?",
                (item["id"],),
            ).fetchone()[0]
            result.append(item)
        return result
    finally:
        conn.close()


# ---------- vulnerability hits ----------

def add_hits(snapshot_id: int, hits: list[dict[str, Any]]) -> int:
    if not hits:
        return 0
    conn = connect()
    try:
        conn.executemany(
            "INSERT INTO vulnerability_hits "
            "(snapshot_id, component_name, component_version, ecosystem, osv_id, summary, severity, fixed_version, osv_url) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    snapshot_id,
                    hit["component_name"],
                    hit["component_version"],
                    hit["ecosystem"],
                    hit["osv_id"],
                    hit.get("summary"),
                    hit.get("severity"),
                    hit.get("fixed_version"),
                    hit.get("osv_url"),
                )
                for hit in hits
            ],
        )
        conn.commit()
        return len(hits)
    finally:
        conn.close()


def latest_snapshot_ids(project_id: int | None = None) -> dict[int, int]:
    """Return {project_id: latest_snapshot_id} for all projects or one project."""
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT s.project_id, MAX(s.id) AS sid FROM snapshots s "
            "JOIN projects p ON p.id = s.project_id "
            "GROUP BY s.project_id"
        ).fetchall()
        mapping = {row["project_id"]: row["sid"] for row in rows}
        if project_id is not None:
            return {project_id: mapping[project_id]} if project_id in mapping else {}
        return mapping
    finally:
        conn.close()


def get_hits_for_snapshots(snapshot_ids: list[int]) -> list[dict[str, Any]]:
    if not snapshot_ids:
        return []
    conn = connect()
    try:
        placeholders = ",".join("?" for _ in snapshot_ids)
        rows = conn.execute(
            f"SELECT * FROM vulnerability_hits WHERE snapshot_id IN ({placeholders}) ORDER BY id",
            snapshot_ids,
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_project_names() -> dict[int, str]:
    conn = connect()
    try:
        rows = conn.execute("SELECT id, name FROM projects").fetchall()
        return {row["id"]: row["name"] for row in rows}
    finally:
        conn.close()


def get_snapshot_project_map(snapshot_ids: list[int]) -> dict[int, int]:
    if not snapshot_ids:
        return {}
    conn = connect()
    try:
        placeholders = ",".join("?" for _ in snapshot_ids)
        rows = conn.execute(
            f"SELECT id, project_id FROM snapshots WHERE id IN ({placeholders})",
            snapshot_ids,
        ).fetchall()
        return {row["id"]: row["project_id"] for row in rows}
    finally:
        conn.close()
