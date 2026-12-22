"""Aggregate vulnerability hits into the impact report."""

from __future__ import annotations

from typing import Any

from .. import models

SEVERITY_ORDER = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3, "unknown": 4}


def _collect(project_id: int | None, severity: str | None, osv_id: str | None, component: str | None):
    snapshot_ids = models.latest_snapshot_ids(project_id)
    snap_ids = list(snapshot_ids.values())
    hits = models.get_hits_for_snapshots(snap_ids)
    snap_project = models.get_snapshot_project_map(snap_ids)
    project_names = models.get_project_names()

    grouped: dict[str, dict[str, Any]] = {}
    seen: set[tuple[int, str, str, str]] = set()
    severity_filter = severity.lower() if severity else None
    for hit in hits:
        if severity_filter and (hit["severity"] or "unknown").lower() != severity_filter:
            continue
        if osv_id and hit["osv_id"] != osv_id:
            continue
        if component and hit["component_name"] != component:
            continue
        pid = snap_project.get(hit["snapshot_id"])
        if pid is None:
            continue
        key = (pid, hit["component_name"], hit["component_version"], hit["osv_id"])
        if key in seen:
            continue
        seen.add(key)
        item = grouped.setdefault(
            hit["osv_id"],
            {
                "osv_id": hit["osv_id"],
                "summary": hit["summary"],
                "severity": hit["severity"],
                "fixed_version": hit["fixed_version"],
                "osv_url": hit["osv_url"],
                "affected": [],
            },
        )
        item["affected"].append(
            {
                "project_id": pid,
                "project_name": project_names.get(pid, ""),
                "component": hit["component_name"],
                "version": hit["component_version"],
            }
        )
    items = sorted(
        grouped.values(),
        key=lambda it: (SEVERITY_ORDER.get((it["severity"] or "unknown").lower(), 4), it["osv_id"]),
    )
    return items


def impact_report(
    project_id: int | None = None,
    severity: str | None = None,
    osv_id: str | None = None,
    component: str | None = None,
) -> dict[str, Any]:
    items = _collect(project_id, severity, osv_id, component)

    by_severity: dict[str, int] = {}
    projects: set[int] = set()
    components: set[tuple[int, str, str]] = set()
    for item in items:
        sev = (item["severity"] or "unknown").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        for aff in item["affected"]:
            projects.add(aff["project_id"])
            components.add((aff["project_id"], aff["component"], aff["version"]))

    return {
        "summary": {
            "projects": len(projects),
            "components": len(components),
            "vulnerabilities": len(items),
            "by_severity": by_severity,
        },
        "items": items,
    }


def vuln_detail(osv_id: str) -> dict[str, Any] | None:
    items = _collect(None, None, osv_id, None)
    if not items:
        return None
    return items[0]
