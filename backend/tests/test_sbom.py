from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services import sbom


def _names(components):
    return {(c["name"], c["version"]) for c in components}


def test_package_lock_v3_reads_packages_and_skips_links(tmp_path: Path):
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "root", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.21"},
            "node_modules/@vue/server-renderer": {"version": "3.5.41"},
            "node_modules/a/node_modules/b": {"version": "2.0.0"},
            "node_modules/local": {"link": True},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")

    components = sbom.parse_components(str(tmp_path), "npm")

    assert _names(components) == {
        ("lodash", "4.17.21"),
        ("@vue/server-renderer", "3.5.41"),
        ("b", "2.0.0"),
    }
    lodash = next(c for c in components if c["name"] == "lodash")
    assert lodash["ecosystem"] == "npm"
    assert lodash["purl"] == "pkg:npm/lodash@4.17.21"
    assert lodash["type"] == "library"


def test_package_lock_v1_walks_nested_dependencies(tmp_path: Path):
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
            "c": {"version": "3.0.0"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")

    assert _names(sbom.parse_components(str(tmp_path), "npm")) == {
        ("a", "1.0.0"),
        ("b", "2.0.0"),
        ("c", "3.0.0"),
    }


def test_pnpm_lock_v9_snapshots_with_peer_suffix(tmp_path: Path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        """lockfileVersion: '9.0'
packages:
  '@babel/core@7.24.0':
    resolution: {integrity: sha512-x}
  lodash@4.17.21:
    resolution: {integrity: sha512-y}
snapshots:
  '@babel/core@7.24.0':
    dependencies:
      lodash: 4.17.21
  '@vue/server-renderer@3.5.41(vue@3.5.41)':
    dependencies:
      vue: 3.5.41
""",
        encoding="utf-8",
    )

    assert _names(sbom.parse_components(str(tmp_path), "npm")) == {
        ("@babel/core", "7.24.0"),
        ("lodash", "4.17.21"),
        ("@vue/server-renderer", "3.5.41"),
    }


def test_pnpm_lock_v6_slash_keys(tmp_path: Path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        """lockfileVersion: 6.0
packages:
  /@babel/core/7.24.0:
    resolution: {integrity: sha512-x}
  /lodash/4.17.21:
    resolution: {integrity: sha512-y}
""",
        encoding="utf-8",
    )

    assert _names(sbom.parse_components(str(tmp_path), "npm")) == {
        ("@babel/core", "7.24.0"),
        ("lodash", "4.17.21"),
    }


def test_pnpm_lock_without_entries_raises(tmp_path: Path):
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")

    with pytest.raises(sbom.SbomError, match="pnpm-lock.yaml"):
        sbom.parse_components(str(tmp_path), "npm")


def test_requirements_keeps_only_exact_pins(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text(
        "\n".join(
            [
                "# comment",
                "flask==3.0.3",
                "requests>=2.31",
                "uvicorn[standard]==0.30.1  # inline comment",
                "click==8.1.7; python_version >= '3.8'",
                "-r base.txt",
                "git+https://example.com/repo.git",
                "pkg @ https://example.com/pkg.whl",
            ]
        ),
        encoding="utf-8",
    )

    components = sbom.parse_components(str(tmp_path), "pypi")

    assert _names(components) == {("flask", "3.0.3"), ("uvicorn", "0.30.1"), ("click", "8.1.7")}
    assert all(c["ecosystem"] == "pypi" for c in components)
    assert all(c["purl"].startswith("pkg:pypi/") for c in components)


def test_unpinned_requirements_raise_clear_error(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("flask>=3.0\nflask-cors>=4.0\n", encoding="utf-8")

    with pytest.raises(sbom.SbomError, match="name==version"):
        sbom.parse_components(str(tmp_path), "pypi")


def test_uv_lock_skips_editable_and_virtual(tmp_path: Path):
    (tmp_path / "uv.lock").write_text(
        """version = 1
[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "fastapi"
version = "0.115.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "local-pkg"
version = "0.2.0"
source = { editable = "." }
""",
        encoding="utf-8",
    )

    assert _names(sbom.parse_components(str(tmp_path), "pypi")) == {("fastapi", "0.115.0")}


def test_pyproject_reads_exact_pins_only(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        """[project]
name = "demo"
version = "0.1.0"
dependencies = [
  "fastapi==0.115.0",
  "uvicorn>=0.30",
  "pydantic[email]==2.9.0",
]

[tool.poetry.dependencies]
python = "^3.11"
requests = "==2.31.0"
""",
        encoding="utf-8",
    )

    assert _names(sbom.parse_components(str(tmp_path), "pypi")) == {
        ("fastapi", "0.115.0"),
        ("pydantic", "2.9.0"),
        ("requests", "2.31.0"),
    }


def test_missing_files_and_missing_path(tmp_path: Path):
    with pytest.raises(sbom.SbomError, match="未找到"):
        sbom.parse_components(str(tmp_path), "npm")
    with pytest.raises(sbom.SbomError, match="未找到"):
        sbom.parse_components(str(tmp_path), "pypi")
    with pytest.raises(sbom.SbomError, match="路径不存在"):
        sbom.parse_components(str(tmp_path / "nope"), "npm")
    with pytest.raises(sbom.SbomError, match="不支持的生态"):
        sbom.parse_components(str(tmp_path), "cargo")


def test_broken_json_raises_parse_error(tmp_path: Path):
    (tmp_path / "package-lock.json").write_text("{not json", encoding="utf-8")

    with pytest.raises(sbom.SbomError, match="package-lock.json 解析失败"):
        sbom.parse_components(str(tmp_path), "npm")
