from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


LODASH_RECORD = {
    "schema_version": "1.6.0",
    "id": "GHSA-test-lodash",
    "summary": "Prototype pollution in lodash",
    "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"}
    ],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                }
            ],
        }
    ],
    "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-test-lodash"}],
    "database_specific": {"severity": "HIGH"},
}

VUE_RECORD = {
    "id": "GHSA-test-vue",
    "summary": "XSS in vue server renderer",
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "vue"},
            "versions": ["3.5.41"],
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "3.0.0"}, {"fixed": "3.5.42"}],
                }
            ],
        }
    ],
    "references": [{"type": "WEB", "url": "https://github.com/advisories/GHSA-test-vue"}],
    "database_specific": {"severity": "MODERATE"},
}

NPM_LAST_AFFECTED_RECORD = {
    "id": "GHSA-test-last-affected",
    "summary": "Open range with last_affected",
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "left-pad"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}],
                }
            ],
        }
    ],
    "references": [],
}

FLASK_RECORD = {
    "id": "PYSEC-test-flask",
    "summary": "Flask issue",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "flask"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "3.1.0"}],
                }
            ],
        }
    ],
    "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/PYSEC-test-flask"}],
}

REQUESTS_GIT_RECORD = {
    "id": "PYSEC-test-git-range",
    "summary": "Only a GIT range should never match versions",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [
                {
                    "type": "GIT",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "abcdef1234567890abcdef1234567890abcdef12"},
                    ],
                }
            ],
        }
    ],
}

OSV_FIXTURES = {
    "npm": [LODASH_RECORD, VUE_RECORD, NPM_LAST_AFFECTED_RECORD],
    "PyPI": [FLASK_RECORD, REQUESTS_GIT_RECORD],
}


@pytest.fixture
def osv_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Raw snapshot dir + built index dir wired into the environment."""
    snapshot = tmp_path / "osv-snapshot"
    for ecosystem, records in OSV_FIXTURES.items():
        directory = snapshot / ecosystem
        directory.mkdir(parents=True, exist_ok=True)
        for record in records:
            (directory / f"{record['id']}.json").write_text(
                json.dumps(record, ensure_ascii=False), encoding="utf-8"
            )
    index_dir = tmp_path / "osv-index"
    index_dir.mkdir()
    monkeypatch.setenv("OSV_SNAPSHOT_DIR", str(snapshot))
    monkeypatch.setenv("OSV_INDEX_DIR", str(index_dir))
    return snapshot


@pytest.fixture
def osv_index(osv_snapshot: Path, tmp_path: Path):
    from app.services import osv
    from app.services.osv_index import build_index

    for ecosystem in ("npm", "pypi"):
        build_index(ecosystem, osv_snapshot, osv.index_path(ecosystem), force=True)
    return tmp_path / "osv-index"


@pytest.fixture
def npm_project(tmp_path: Path) -> Path:
    project = tmp_path / "demo-npm"
    project.mkdir()
    lock = {
        "name": "demo-npm",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo-npm", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/vue": {"version": "3.5.41"},
            "node_modules/@vue/server-renderer": {"version": "3.5.41"},
            "node_modules/linked": {"link": True, "resolved": "../linked"},
        },
    }
    (project / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return project


@pytest.fixture
def pypi_project(tmp_path: Path) -> Path:
    project = tmp_path / "demo-pypi"
    project.mkdir()
    (project / "requirements.txt").write_text(
        "# pinned\ntyping_extensions==4.5.0\nFlask==3.0.3\nrequests==2.31.0\n-r extra.txt\n",
        encoding="utf-8",
    )
    return project
