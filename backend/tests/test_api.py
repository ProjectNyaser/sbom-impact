from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client(tmp_path, osv_index, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    with TestClient(app) as test_client:
        yield test_client


def _add_project(client: TestClient, path, ecosystem="npm", name=None):
    payload = {"path": str(path), "ecosystem": ecosystem}
    if name:
        payload["name"] = name
    return client.post("/api/v1/projects", json=payload)


def test_create_list_and_duplicate_project(client: TestClient, npm_project):
    response = _add_project(client, npm_project)
    assert response.status_code == 201
    project = response.json()
    assert project["name"] == "demo-npm"
    assert project["ecosystem"] == "npm"
    assert project["created_at"].endswith("Z")
    assert project["path"] == str(npm_project)

    duplicate = _add_project(client, npm_project)
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"]

    trailing = _add_project(client, f"{npm_project}{os.sep}")
    assert trailing.status_code == 409

    listing = client.get("/api/v1/projects").json()
    assert len(listing["items"]) == 1
    item = listing["items"][0]
    assert item["last_scan_at"] is None
    assert item["last_status"] is None
    assert item["component_count"] == 0
    assert item["vuln_count"] == 0


def test_create_project_validation(client: TestClient, tmp_path):
    missing = _add_project(client, tmp_path / "does-not-exist")
    assert missing.status_code == 400
    assert "detail" in missing.json()

    not_a_dir = tmp_path / "package.json"
    not_a_dir.write_text("{}", encoding="utf-8")
    file_path = _add_project(client, not_a_dir)
    assert file_path.status_code == 400
    assert "目录" in file_path.json()["detail"]

    bad_eco = client.post("/api/v1/projects", json={"path": str(tmp_path), "ecosystem": "cargo"})
    assert bad_eco.status_code == 422


def test_scan_success_and_report_filters(client: TestClient, npm_project, pypi_project):
    npm = _add_project(client, npm_project).json()
    pypi = _add_project(client, pypi_project, ecosystem="pypi", name="Demo PyPI").json()

    scan = client.post(f"/api/v1/projects/{npm['id']}/scan")
    assert scan.status_code == 200
    result = scan.json()
    assert result["status"] == "success"
    assert result["component_count"] == 3
    assert result["vuln_count"] == 2
    assert result["error"] is None

    pypi_scan = client.post(f"/api/v1/projects/{pypi['id']}/scan").json()
    assert pypi_scan["status"] == "success"
    assert pypi_scan["component_count"] == 3
    assert pypi_scan["vuln_count"] == 1

    listing = client.get("/api/v1/projects").json()["items"]
    by_id = {item["id"]: item for item in listing}
    assert by_id[npm["id"]]["last_status"] == "success"
    assert by_id[npm["id"]]["component_count"] == 3
    assert by_id[npm["id"]]["vuln_count"] == 2
    assert by_id[npm["id"]]["last_scan_at"].endswith("Z")

    report = client.get("/api/v1/reports/impact").json()
    assert report["summary"]["projects"] == 2
    assert report["summary"]["components"] == 3
    assert report["summary"]["vulnerabilities"] == 3
    assert report["summary"]["by_severity"] == {"high": 1, "moderate": 1, "critical": 1}
    assert [item["severity"] for item in report["items"]] == ["critical", "high", "moderate"]

    high = client.get("/api/v1/reports/impact", params={"severity": "high"}).json()
    assert high["summary"]["vulnerabilities"] == 1
    assert high["items"][0]["osv_id"] == "GHSA-test-lodash"

    by_project = client.get("/api/v1/reports/impact", params={"project_id": pypi["id"]}).json()
    assert by_project["summary"]["vulnerabilities"] == 1
    assert by_project["items"][0]["osv_id"] == "PYSEC-test-flask"
    assert by_project["items"][0]["affected"][0]["project_name"] == "Demo PyPI"

    by_component = client.get("/api/v1/reports/impact", params={"component": "vue"}).json()
    assert [item["osv_id"] for item in by_component["items"]] == ["GHSA-test-vue"]

    by_osv = client.get("/api/v1/reports/impact", params={"osv_id": "GHSA-test-lodash"}).json()
    assert by_osv["summary"]["vulnerabilities"] == 1

    detail = client.get("/api/v1/reports/vulns/GHSA-test-lodash")
    assert detail.status_code == 200
    body = detail.json()
    assert body["fixed_version"] == "4.17.21"
    assert body["affected"] == [
        {"project_id": npm["id"], "project_name": "demo-npm", "component": "lodash", "version": "4.17.20"}
    ]

    missing_detail = client.get("/api/v1/reports/vulns/NOPE-0000")
    assert missing_detail.status_code == 404
    assert "detail" in missing_detail.json()


def test_scan_failed_records_snapshot_and_error(client: TestClient, tmp_path):
    project_dir = tmp_path / "unpinned"
    project_dir.mkdir()
    (project_dir / "requirements.txt").write_text("flask>=3.0\n", encoding="utf-8")
    project = _add_project(client, project_dir, ecosystem="pypi").json()

    scan = client.post(f"/api/v1/projects/{project['id']}/scan")
    assert scan.status_code == 200
    body = scan.json()
    assert body["status"] == "failed"
    assert body["component_count"] == 0
    assert body["vuln_count"] == 0
    assert "name==version" in body["error"]

    snapshots = client.get(f"/api/v1/projects/{project['id']}/snapshots").json()["items"]
    assert len(snapshots) == 1
    assert snapshots[0]["status"] == "failed"
    assert snapshots[0]["component_count"] == 0
    assert snapshots[0]["vuln_count"] == 0
    assert snapshots[0]["error"]

    report = client.get("/api/v1/reports/impact").json()
    assert report["summary"]["vulnerabilities"] == 0
    assert report["items"] == []


def test_repeated_scans_keep_history_and_report_uses_latest(client: TestClient, npm_project):
    project = _add_project(client, npm_project).json()
    first = client.post(f"/api/v1/projects/{project['id']}/scan").json()
    second = client.post(f"/api/v1/projects/{project['id']}/scan").json()
    assert first["snapshot_id"] != second["snapshot_id"]

    snapshots = client.get(f"/api/v1/projects/{project['id']}/snapshots").json()["items"]
    assert [s["id"] for s in snapshots] == [second["snapshot_id"], first["snapshot_id"]]
    assert all(s["vuln_count"] == 2 for s in snapshots)

    report = client.get("/api/v1/reports/impact").json()
    assert report["summary"]["vulnerabilities"] == 2
    assert report["summary"]["components"] == 2
    affected = {item["osv_id"]: item["affected"] for item in report["items"]}
    assert len(affected["GHSA-test-lodash"]) == 1


def test_scan_without_osv_snapshot_warns(client: TestClient, npm_project, tmp_path, monkeypatch):
    monkeypatch.setenv("OSV_SNAPSHOT_DIR", str(tmp_path / "no-snapshot"))
    monkeypatch.setenv("OSV_INDEX_DIR", str(tmp_path / "no-index"))
    project = _add_project(client, npm_project).json()

    scan = client.post(f"/api/v1/projects/{project['id']}/scan").json()
    assert scan["status"] == "success"
    assert scan["component_count"] == 3
    assert scan["vuln_count"] == 0
    assert scan["error"] is None
    assert "OSV 快照" in scan["warning"]

    report = client.get("/api/v1/reports/impact").json()
    assert report["summary"]["vulnerabilities"] == 0


def test_report_combined_filters_and_unknown_project(client: TestClient, npm_project, pypi_project):
    npm = _add_project(client, npm_project).json()
    pypi = _add_project(client, pypi_project, ecosystem="pypi").json()
    client.post(f"/api/v1/projects/{npm['id']}/scan")
    client.post(f"/api/v1/projects/{pypi['id']}/scan")

    combo = client.get(
        "/api/v1/reports/impact",
        params={"project_id": npm["id"], "severity": "HIGH"},
    ).json()
    assert [item["osv_id"] for item in combo["items"]] == ["GHSA-test-lodash"]
    assert combo["summary"] == {
        "projects": 1,
        "components": 1,
        "vulnerabilities": 1,
        "by_severity": {"high": 1},
    }

    unknown_project = client.get("/api/v1/reports/impact", params={"project_id": 9999})
    assert unknown_project.status_code == 200
    assert unknown_project.json() == {
        "summary": {"projects": 0, "components": 0, "vulnerabilities": 0, "by_severity": {}},
        "items": [],
    }


def test_list_projects_summary_uses_latest_snapshot_in_id_order(client: TestClient, npm_project, tmp_path):
    second_npm = tmp_path / "second-npm"
    second_npm.mkdir()
    (second_npm / "package-lock.json").write_bytes((npm_project / "package-lock.json").read_bytes())
    unpinned = tmp_path / "unpinned"
    unpinned.mkdir()
    (unpinned / "requirements.txt").write_text("flask>=3.0\n", encoding="utf-8")

    first = _add_project(client, npm_project).json()
    second = _add_project(client, unpinned, ecosystem="pypi").json()
    third = _add_project(client, second_npm, name="Second NPM").json()

    client.post(f"/api/v1/projects/{first['id']}/scan")
    client.post(f"/api/v1/projects/{first['id']}/scan")
    client.post(f"/api/v1/projects/{second['id']}/scan")
    client.post(f"/api/v1/projects/{third['id']}/scan")

    items = client.get("/api/v1/projects").json()["items"]
    assert [item["id"] for item in items] == [first["id"], second["id"], third["id"]]
    assert list(items[0].keys()) == [
        "id",
        "name",
        "path",
        "ecosystem",
        "created_at",
        "last_scan_at",
        "last_status",
        "component_count",
        "vuln_count",
    ]

    latest_first = client.get(f"/api/v1/projects/{first['id']}/snapshots").json()["items"][0]
    assert items[0]["last_scan_at"] == latest_first["scanned_at"]
    assert items[0]["last_status"] == "success"
    assert items[0]["component_count"] == 3
    assert items[0]["vuln_count"] == 2

    assert items[1]["last_status"] == "failed"
    assert items[1]["last_scan_at"] is not None
    assert items[1]["component_count"] == 0
    assert items[1]["vuln_count"] == 0

    assert items[2]["name"] == "Second NPM"
    assert items[2]["last_status"] == "success"
    assert items[2]["component_count"] == 3
    assert items[2]["vuln_count"] == 2


def test_scan_after_project_dir_removed_records_failure(client: TestClient, npm_project):
    project = _add_project(client, npm_project).json()
    for child in npm_project.iterdir():
        child.unlink()
    npm_project.rmdir()

    scan = client.post(f"/api/v1/projects/{project['id']}/scan").json()
    assert scan["status"] == "failed"
    assert scan["error"] == "路径不存在"
    assert scan["warning"] is None

    snapshots = client.get(f"/api/v1/projects/{project['id']}/snapshots").json()["items"]
    assert len(snapshots) == 1
    assert snapshots[0]["status"] == "failed"


def test_create_project_blank_name_falls_back_to_directory(client: TestClient, npm_project):
    response = _add_project(client, npm_project, name="   ")
    assert response.status_code == 201
    assert response.json()["name"] == npm_project.name


def test_scan_and_snapshots_404(client: TestClient):
    assert client.post("/api/v1/projects/999/scan").status_code == 404
    assert client.get("/api/v1/projects/999/snapshots").status_code == 404


def test_delete_project_cascades(client: TestClient, npm_project):
    project = _add_project(client, npm_project).json()
    client.post(f"/api/v1/projects/{project['id']}/scan")

    deleted = client.delete(f"/api/v1/projects/{project['id']}")
    assert deleted.status_code == 204
    assert client.get("/api/v1/projects").json()["items"] == []
    assert client.get("/api/v1/reports/impact").json()["summary"]["vulnerabilities"] == 0
    assert client.delete(f"/api/v1/projects/{project['id']}").status_code == 404


def test_health(client: TestClient):
    assert client.get("/api/v1/health").json() == {"status": "ok"}
