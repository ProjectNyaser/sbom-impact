"""Project endpoints: add, list, delete, scan, snapshot history."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel

from .. import models
from ..services import osv, sbom

router = APIRouter(tags=["projects"])


class ProjectCreate(BaseModel):
    name: str | None = None
    path: str
    ecosystem: Literal["npm", "pypi"]


@router.post("/projects", status_code=201)
def create_project(payload: ProjectCreate):
    path = payload.path.strip()
    target = Path(path) if path else None
    if not path or not target.exists():
        raise HTTPException(status_code=400, detail="路径不存在")
    if not target.is_dir():
        raise HTTPException(status_code=400, detail="路径不是目录")
    resolved = str(target.resolve())
    if models.get_project_by_path(resolved):
        raise HTTPException(status_code=409, detail="该项目路径已存在")
    name = (payload.name or "").strip() or target.name or resolved
    return models.create_project(name, resolved, payload.ecosystem)


@router.get("/projects")
def list_projects():
    return {"items": models.list_projects()}


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: int):
    if not models.delete_project(project_id):
        raise HTTPException(status_code=404, detail="项目不存在")
    return Response(status_code=204)


@router.post("/projects/{project_id}/scan")
def scan_project(project_id: int):
    project = models.get_project(project_id)
    if not project:
        raise HTTPException(status_code=404, detail="项目不存在")
    try:
        components = sbom.parse_components(project["path"], project["ecosystem"])
    except sbom.SbomError as exc:
        snapshot = models.create_snapshot(project_id, "failed", [], str(exc))
        return {
            "snapshot_id": snapshot["id"],
            "status": "failed",
            "component_count": 0,
            "vuln_count": 0,
            "error": str(exc),
            "warning": None,
        }
    warning: str | None = None
    if osv.snapshot_available(project["ecosystem"]):
        hits = osv.match_components(components)
    else:
        hits = []
        warning = "本地 OSV 快照缺失，请先准备 OSV 快照；本次未执行漏洞匹配"
    snapshot = models.create_snapshot(project_id, "success", components)
    models.add_hits(snapshot["id"], hits)
    return {
        "snapshot_id": snapshot["id"],
        "status": "success",
        "component_count": len(components),
        "vuln_count": len(hits),
        "error": None,
        "warning": warning,
    }


@router.get("/projects/{project_id}/snapshots")
def list_snapshots(project_id: int):
    if not models.get_project(project_id):
        raise HTTPException(status_code=404, detail="项目不存在")
    return {"items": models.list_snapshots(project_id)}
