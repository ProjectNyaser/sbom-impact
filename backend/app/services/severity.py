"""Extract a normalized severity label from an OSV record."""

from __future__ import annotations

from typing import Any

from cvss import CVSS2, CVSS3, CVSS4

_RATING_MAP = {
    # CVSS 0.0 ("none") is not one of the five report levels; fold it into unknown.
    "none": "unknown",
    "low": "low",
    "medium": "moderate",
    "moderate": "moderate",
    "high": "high",
    "critical": "critical",
}

# Prefer v3 vectors, then v4, then v2 when several are present.
_VECTOR_ORDER = (("CVSS_V3", CVSS3), ("CVSS_V4", CVSS4), ("CVSS_V2", CVSS2))


def _normalize(label: str) -> str:
    return _RATING_MAP.get(label.strip().lower(), label.strip().lower())


def _from_vectors(severity_list: Any) -> str | None:
    if not isinstance(severity_list, list):
        return None
    vectors: dict[str, str] = {}
    for item in severity_list:
        if isinstance(item, dict) and item.get("type") and item.get("score"):
            vectors.setdefault(str(item["type"]), str(item["score"]))
    for type_name, parser in _VECTOR_ORDER:
        vector = vectors.get(type_name)
        if not vector:
            continue
        try:
            rating = parser(vector).severities()[0]
        except Exception:
            continue
        if rating:
            return _normalize(rating)
    return None


def severity_from_record(record: dict[str, Any]) -> str:
    """Return critical/high/moderate/low/unknown for an OSV record."""
    db_specific = record.get("database_specific")
    if isinstance(db_specific, dict):
        label = db_specific.get("severity")
        if isinstance(label, str) and label.strip():
            return _normalize(label)

    derived = _from_vectors(record.get("severity"))
    if derived:
        return derived

    for affected in record.get("affected") or []:
        if isinstance(affected, dict):
            derived = _from_vectors(affected.get("severity"))
            if derived:
                return derived
    return "unknown"
