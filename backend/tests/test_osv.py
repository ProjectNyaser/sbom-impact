from __future__ import annotations

import sqlite3

import pytest

from app.services import osv
from app.services.osv_index import build_index
from app.services.severity import severity_from_record


def test_match_uses_index(osv_index):
    hits = osv.match_components(
        [
            {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
            {"name": "vue", "version": "3.5.41", "ecosystem": "npm"},
            {"name": "vue", "version": "3.5.42", "ecosystem": "npm"},
            {"name": "flask", "version": "3.0.3", "ecosystem": "pypi"},
            {"name": "Flask", "version": "3.1.0", "ecosystem": "pypi"},
            {"name": "typing_extensions", "version": "4.5.0", "ecosystem": "pypi"},
            {"name": "requests", "version": "2.31.0", "ecosystem": "pypi"},
        ]
    )

    by_component = {(h["component_name"], h["component_version"], h["osv_id"]): h for h in hits}
    assert set(by_component) == {
        ("lodash", "4.17.20", "GHSA-test-lodash"),
        ("vue", "3.5.41", "GHSA-test-vue"),
        ("flask", "3.0.3", "PYSEC-test-flask"),
    }

    lodash = by_component[("lodash", "4.17.20", "GHSA-test-lodash")]
    assert lodash["severity"] == "high"
    assert lodash["fixed_version"] == "4.17.21"
    assert lodash["osv_url"] == "https://github.com/advisories/GHSA-test-lodash"

    vue = by_component[("vue", "3.5.41", "GHSA-test-vue")]
    assert vue["severity"] == "moderate"
    assert vue["fixed_version"] == "3.5.42"

    flask = by_component[("flask", "3.0.3", "PYSEC-test-flask")]
    assert flask["severity"] == "critical"
    assert flask["fixed_version"] == "3.1.0"


def test_match_falls_back_to_raw_snapshot(osv_snapshot):
    assert not osv.index_path("npm").exists()

    hits = osv.match_components(
        [
            {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
            {"name": "left-pad", "version": "1.2.0", "ecosystem": "npm"},
            {"name": "left-pad", "version": "1.2.1", "ecosystem": "npm"},
        ]
    )

    ids = {(h["component_name"], h["component_version"], h["osv_id"]) for h in hits}
    assert ids == {
        ("lodash", "4.17.20", "GHSA-test-lodash"),
        ("left-pad", "1.2.0", "GHSA-test-last-affected"),
    }


def test_index_meta_and_layout(osv_index):
    path = osv.index_path("npm")
    conn = sqlite3.connect(path)
    try:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        pkgs = {row[0] for row in conn.execute("SELECT DISTINCT pkg FROM vulns")}
    finally:
        conn.close()

    assert meta["format_version"] == str(osv.INDEX_FORMAT_VERSION)
    assert meta["ecosystem"] == "npm"
    assert int(meta["record_count"]) == 3
    assert pkgs == {"lodash", "vue", "left-pad"}


def test_stale_index_format_is_ignored(osv_index):
    path = osv.index_path("npm")
    conn = sqlite3.connect(path)
    conn.execute("UPDATE meta SET value = '0' WHERE key = 'format_version'")
    conn.commit()
    conn.close()

    # Falls back to the raw snapshot directory instead of trusting the old index.
    hits = osv.match_components([{"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}])
    assert [h["osv_id"] for h in hits] == ["GHSA-test-lodash"]


def test_snapshot_available_requires_readable_index_or_raw_dir(osv_index, tmp_path, monkeypatch):
    assert osv.snapshot_available("npm") is True

    # Drop the raw snapshot; only the index remains, so availability follows the index.
    monkeypatch.setenv("OSV_SNAPSHOT_DIR", str(tmp_path / "gone"))
    monkeypatch.setenv("OSV_INDEX_DIR", str(tmp_path / "osv-index"))
    assert osv.snapshot_available("npm") is True
    assert osv.snapshot_available("pypi") is True

    conn = sqlite3.connect(osv.index_path("npm"))
    conn.execute("UPDATE meta SET value = '0' WHERE key = 'format_version'")
    conn.commit()
    conn.close()
    assert osv.snapshot_available("npm") is False
    assert osv.snapshot_available("pypi") is True


def test_missing_snapshot_and_index_returns_no_hits(tmp_path, monkeypatch):
    monkeypatch.setenv("OSV_SNAPSHOT_DIR", str(tmp_path / "missing"))
    monkeypatch.setenv("OSV_INDEX_DIR", str(tmp_path / "missing-index"))

    assert osv.match_components([{"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}]) == []


def test_pypi_name_normalization():
    assert osv.normalize_name("pypi", "Typing_Extensions") == "typing-extensions"
    assert osv.normalize_name("pypi", "zope.interface") == "zope-interface"
    assert osv.normalize_name("pypi", "a__b..c") == "a-b-c"
    assert osv.normalize_name("npm", "@Vue/Core") == "@vue/core"


@pytest.mark.parametrize(
    ("version", "expected_affected", "expected_fixed"),
    [
        ("0.9.9", True, "1.0.0"),
        ("1.0.0-rc.1", True, "1.0.0"),
        ("1.0.0", False, None),
        ("1.0.1", False, None),
    ],
)
def test_semver_range_boundaries(version, expected_affected, expected_fixed):
    ranges = [["SEMVER", ["i:0", "f:1.0.0"]]]
    assert osv._match(version, "npm", ranges, []) == (expected_affected, expected_fixed)


def test_multiple_spans_pick_nearest_fix():
    ranges = [["SEMVER", ["i:1.0.0", "f:1.2.0", "i:2.0.0", "f:2.1.0"]]]

    assert osv._match("1.1.0", "npm", ranges, []) == (True, "1.2.0")
    assert osv._match("1.2.0", "npm", ranges, []) == (False, None)
    assert osv._match("2.0.5", "npm", ranges, []) == (True, "2.1.0")
    assert osv._match("2.2.0", "npm", ranges, []) == (False, None)
    assert osv._match("0.9.0", "npm", ranges, []) == (False, None)


def test_open_ended_range_has_no_fix():
    ranges = [["ECOSYSTEM", ["i:2.0.0"]]]
    assert osv._match("2.5.0", "pypi", ranges, []) == (True, None)
    assert osv._match("1.9.9", "pypi", ranges, []) == (False, None)


def test_last_affected_is_inclusive_and_git_ranges_are_skipped():
    last_ranges = [["SEMVER", ["i:1.0.0", "l:1.2.0"]]]
    assert osv._match("1.2.0", "npm", last_ranges, []) == (True, None)
    assert osv._match("1.2.1", "npm", last_ranges, []) == (False, None)

    git_ranges = [["GIT", ["i:0", "f:deadbeef"]]]
    assert osv._match("2.31.0", "pypi", git_ranges, []) == (False, None)


def test_limit_is_exclusive_upper_bound():
    ranges = [["ECOSYSTEM", ["i:1.0.0", "m:2.0.0"]]]
    assert osv._match("1.5.0", "pypi", ranges, []) == (True, None)
    assert osv._match("2.0.0", "pypi", ranges, []) == (False, None)


def test_versions_list_matches_and_still_reports_fix():
    ranges = [["SEMVER", ["i:1.0.0", "f:1.5.0"]]]
    assert osv._match("1.2.0", "npm", ranges, ["1.2.0"]) == (True, "1.5.0")
    assert osv._match("1.6.0", "npm", [], ["1.2.0"]) == (False, None)


def test_pypi_pep440_prerelease_ordering():
    ranges = [["ECOSYSTEM", ["i:1.0.0", "f:1.0.1"]]]
    assert osv._match("1.0.1rc1", "pypi", ranges, []) == (True, "1.0.1")


def test_severity_prefers_database_specific_then_cvss():
    assert severity_from_record({"database_specific": {"severity": "MODERATE"}}) == "moderate"
    assert (
        severity_from_record(
            {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
        )
        == "critical"
    )
    assert (
        severity_from_record(
            {
                "severity": [
                    {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"}
                ]
            }
        )
        == "high"
    )
    assert severity_from_record({"severity": [{"type": "CVSS_V3", "score": "not-a-vector"}]}) == "unknown"
    assert severity_from_record({}) == "unknown"
    assert (
        severity_from_record(
            {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}]}
        )
        == "unknown"
    )


def test_index_build_skips_foreign_ecosystem_records(tmp_path):
    snapshot = tmp_path / "snap"
    npm_dir = snapshot / "npm"
    npm_dir.mkdir(parents=True)
    record = {
        "id": "GHSA-foreign",
        "affected": [
            {"package": {"ecosystem": "PyPI", "name": "flask"}, "ranges": []},
            {"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]},
        ],
    }
    (npm_dir / "GHSA-foreign.json").write_text(__import__("json").dumps(record), encoding="utf-8")

    out = tmp_path / "index" / "npm.sqlite"
    stats = build_index("npm", snapshot, out, force=True)

    assert stats["records"] == 1
    assert stats["entries"] == 1
    conn = sqlite3.connect(out)
    try:
        pkgs = [row[0] for row in conn.execute("SELECT pkg FROM vulns")]
    finally:
        conn.close()
    assert pkgs == ["lodash"]


def test_build_index_is_idempotent_without_force(tmp_path):
    snapshot = tmp_path / "snap"
    npm_dir = snapshot / "npm"
    npm_dir.mkdir(parents=True)
    (npm_dir / "a.json").write_text(
        '{"id":"A","affected":[{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}',
        encoding="utf-8",
    )
    out = tmp_path / "index" / "npm.sqlite"

    first = build_index("npm", snapshot, out)
    second = build_index("npm", snapshot, out)
    assert first["records"] == 1
    assert second == {}
