"""Report endpoints: impact report and single vulnerability detail."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..services import report

router = APIRouter(tags=["reports"])


@router.get("/reports/impact")
def impact_report(
    project_id: int | None = None,
    severity: str | None = None,
    osv_id: str | None = None,
    component: str | None = None,
):
    return report.impact_report(
        project_id=project_id,
        severity=severity,
        osv_id=osv_id,
        component=component,
    )


@router.get("/reports/vulns/{osv_id}")
def vuln_detail(osv_id: str):
    detail = report.vuln_detail(osv_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="漏洞不存在")
    return detail
