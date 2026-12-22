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
    if not path or not Path(path).exists():
        raise HTTPException(status_code=400, detail="路径不存在")
    if models.get_project_by_path(path):
        raise HTTPException(status_code=409, detail="该项目路径已存在")
    name = (payload.name or "").strip() or Path(path).name
    return models.create_project(name, path, payload.ecosystem)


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
        }
    snapshot = models.create_snapshot(project_id, "success", components)
    hits = osv.match_components(components)
    models.add_hits(snapshot["id"], hits)
    return {
        "snapshot_id": snapshot["id"],
        "status": "success",
        "component_count": len(components),
        "vuln_count": len(hits),
        "error": None,
    }


@router.get("/projects/{project_id}/snapshots")
def list_snapshots(project_id: int):
    if not models.get_project(project_id):
        raise HTTPException(status_code=404, detail="项目不存在")
    return {"items": models.list_snapshots(project_id)}
