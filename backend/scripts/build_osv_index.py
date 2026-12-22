"""CLI: compile the local OSV snapshot directory into compact SQLite indexes.

Run from backend/:

    uv run python scripts/build_osv_index.py
    uv run python scripts/build_osv_index.py --ecosystem npm --force

The index lives next to the snapshot directory unless OSV_INDEX_DIR or
--index-dir is set. Matching code in app.services.osv reads the index when
present and falls back to the raw JSON files otherwise.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services import osv  # noqa: E402
from app.services.osv_index import build_index  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Build compact SQLite indexes from the local OSV snapshot")
    parser.add_argument("--ecosystem", choices=["npm", "pypi", "all"], default="all")
    parser.add_argument("--snapshot-dir", default=os.environ.get("OSV_SNAPSHOT_DIR") or str(osv.snapshot_root()))
    parser.add_argument("--index-dir", default=os.environ.get("OSV_INDEX_DIR") or "")
    parser.add_argument("--force", action="store_true", help="rebuild even if a current index exists")
    args = parser.parse_args()

    snapshot_dir = Path(args.snapshot_dir)
    if not snapshot_dir.is_absolute():
        snapshot_dir = snapshot_dir.resolve()

    index_dir = Path(args.index_dir) if args.index_dir else snapshot_dir.parent / "osv-index"
    index_dir.mkdir(parents=True, exist_ok=True)

    ecosystems = ["npm", "pypi"] if args.ecosystem == "all" else [args.ecosystem]
    for ecosystem in ecosystems:
        out_path = index_dir / osv._INDEX_FILES[ecosystem]
        stats = build_index(ecosystem, snapshot_dir, out_path, force=args.force)
        if stats:
            size_mb = out_path.stat().st_size / (1024 * 1024)
            print(
                f"[{ecosystem}] {stats['records']} records, {stats['entries']} entries, "
                f"{stats['packages']} packages in {stats['seconds']}s, {size_mb:.1f} MB -> {out_path}"
            )
        else:
            print(f"[{ecosystem}] index is already current: {out_path}")


if __name__ == "__main__":
    main()
