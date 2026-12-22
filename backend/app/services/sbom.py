"""Parse dependency manifests into a CycloneDX component list."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml


class SbomError(ValueError):
    """Raised when a project's dependency files cannot be parsed."""


def _component(name: str, version: str, ecosystem: str) -> dict[str, Any]:
    purl_type = "npm" if ecosystem == "npm" else "pypi"
    return {
        "type": "library",
        "name": name,
        "version": version,
        "ecosystem": ecosystem,
        "purl": f"pkg:{purl_type}/{name}@{version}",
    }


def parse_components(project_path: str, ecosystem: str) -> list[dict[str, Any]]:
    root = Path(project_path)
    if not root.exists() or not root.is_dir():
        raise SbomError("路径不存在")
    if ecosystem == "npm":
        return _parse_npm(root)
    if ecosystem == "pypi":
        return _parse_pypi(root)
    raise SbomError(f"不支持的生态：{ecosystem}")


# ---------- npm ----------

def _parse_npm(root: Path) -> list[dict[str, Any]]:
    lock = root / "package-lock.json"
    if lock.exists():
        return _parse_package_lock(lock)
    pnpm = root / "pnpm-lock.yaml"
    if pnpm.exists():
        return _parse_pnpm_lock(pnpm)
    raise SbomError("未找到 package-lock.json 或 pnpm-lock.yaml")


def _parse_package_lock(lock: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(lock.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SbomError(f"package-lock.json 解析失败：{exc}") from exc

    components: dict[tuple[str, str], dict[str, Any]] = {}

    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if not version or meta.get("link"):
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            if not name:
                continue
            components[(name, version)] = _component(name, version, "npm")
        return list(components.values())

    # lockfileVersion 1: nested "dependencies"
    def walk(deps: dict[str, Any]) -> None:
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if version:
                components[(name, version)] = _component(name, version, "npm")
            nested = meta.get("dependencies")
            if isinstance(nested, dict):
                walk(nested)

    deps = data.get("dependencies")
    if isinstance(deps, dict):
        walk(deps)
    return list(components.values())


def _split_pnpm_key(key: str) -> tuple[str, str] | None:
    """Split pnpm lock keys in both `name@version` and v6 `/name/version` forms."""
    key = key.lstrip("/").split("(", 1)[0]
    if not key:
        return None
    if key.startswith("@"):
        idx = key.find("@", 1)
        if idx > 0:
            return key[:idx], key[idx + 1 :]
        if "/" in key:
            name, _, version = key.rpartition("/")
            if name and version:
                return name, version
        return None
    idx = key.find("@")
    if idx > 0:
        return key[:idx], key[idx + 1 :]
    if "/" in key:
        name, _, version = key.rpartition("/")
        if name and version:
            return name, version
    return None


def _parse_pnpm_lock(path: Path) -> list[dict[str, Any]]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise SbomError(f"pnpm-lock.yaml 解析失败：{exc}") from exc
    if not isinstance(data, dict):
        raise SbomError("pnpm-lock.yaml 解析失败：内容为空")

    components: dict[tuple[str, str], dict[str, Any]] = {}
    for section in ("packages", "snapshots"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for key in entries:
            parsed = _split_pnpm_key(str(key))
            if not parsed:
                continue
            name, version = parsed
            components.setdefault((name, version), _component(name, version, "npm"))
    if not components:
        raise SbomError("pnpm-lock.yaml 中没有解析到依赖")
    return list(components.values())


# ---------- pypi ----------

_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)"
)


def _parse_pypi(root: Path) -> list[dict[str, Any]]:
    req = root / "requirements.txt"
    if req.exists():
        return _parse_requirements(req)
    uv_lock = root / "uv.lock"
    if uv_lock.exists():
        return _parse_uv_lock(uv_lock)
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        return _parse_pyproject(pyproject)
    raise SbomError("未找到 requirements.txt（需 name==version 精确固定版本）、uv.lock 或 pyproject.toml")


def _parse_requirements(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise SbomError(f"requirements.txt 读取失败：{exc}") from exc

    components: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or line.startswith("git+") or "://" in line:
            continue
        match = _REQ_PIN_RE.match(line)
        if not match:
            continue
        name, version = match.group(1), match.group(2)
        components[(name, version)] = _component(name, version, "pypi")
    if not components:
        raise SbomError("requirements.txt 中没有 name==version 精确固定的依赖")
    return list(components.values())


def _parse_uv_lock(path: Path) -> list[dict[str, Any]]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SbomError(f"uv.lock 解析失败：{exc}") from exc

    components: dict[tuple[str, str], dict[str, Any]] = {}
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict):
            continue
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version:
            continue
        source = pkg.get("source")
        if isinstance(source, dict) and (source.get("editable") or source.get("virtual")):
            continue
        components[(name, version)] = _component(name, version, "pypi")
    if not components:
        raise SbomError("uv.lock 中没有解析到依赖")
    return list(components.values())


def _parse_pyproject(path: Path) -> list[dict[str, Any]]:
    """Only exact `name==version` pins count; ranges are not resolved."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SbomError(f"pyproject.toml 解析失败：{exc}") from exc

    project = data.get("project") or {}
    raw_deps: list[str] = []
    if isinstance(project, dict):
        raw_deps.extend(str(dep) for dep in project.get("dependencies") or [])
    poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        for name, spec in (poetry.get("dependencies") or {}).items():
            if name.lower() == "python":
                continue
            if isinstance(spec, str) and spec.startswith("=="):
                raw_deps.append(f"{name}{spec}")
            elif isinstance(spec, dict) and isinstance(spec.get("version"), str) and spec["version"].startswith("=="):
                raw_deps.append(f"{name}{spec['version']}")

    components: dict[tuple[str, str], dict[str, Any]] = {}
    for dep in raw_deps:
        match = _REQ_PIN_RE.match(dep)
        if not match:
            continue
        name, version = match.group(1), match.group(2)
        components[(name, version)] = _component(name, version, "pypi")
    if not components:
        raise SbomError("pyproject.toml 中没有 name==version 精确固定的依赖")
    return list(components.values())
