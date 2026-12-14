#!/usr/bin/env python3
"""Deterministic offline release packager for Nuclide Workbench v1.1.0.

Builds dist/nuclide-workbench-1.1.0-offline.tar.gz with normalized POSIX tar
headers (sorted file order, uid=0/gid=0, fixed mtime, gzip mtime=0) and seals
it with dist/SHA256SUMS.release. Never includes private keys, .lic files, or
git metadata.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
from pathlib import Path
from typing import Any, Final

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from nuclide_workbench import __version__  # noqa: E402

DEFAULT_SOURCE_DATE_EPOCH: Final[int] = 1765728000  # 2025-12-14T16:00:00Z deterministic build timestamp
EXCLUDED_DIRS: Final[frozenset[str]] = frozenset(
    {".git", "dist", "build", "__pycache__", ".pytest_cache", ".mypy_cache", ".venv", "venv", ".nuclide-case"}
)
EXCLUDED_SUFFIXES: Final[frozenset[str]] = frozenset(
    {".pyc", ".pyo", ".key", ".pem", ".p12", ".pfx", ".lic"}
)
EXCLUDED_NAMES: Final[frozenset[str]] = frozenset(
    {".env", "credentials.json", "secrets.yaml", "secrets.yml", ".DS_Store"}
)


def _iter_release_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(repo_root.rglob("*")):
        rel = path.relative_to(repo_root)
        if any(part in EXCLUDED_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        if not path.is_file():
            continue
        if path.name in EXCLUDED_NAMES or path.suffix.lower() in EXCLUDED_SUFFIXES:
            continue
        files.append(path)
    return sorted(files, key=lambda p: p.relative_to(repo_root).as_posix())


def build_offline_release(
    *,
    repo_root: Path = REPO_ROOT,
    output_dir: Path | None = None,
    source_date_epoch: int | None = None,
) -> dict[str, Any]:
    """Build a reproducible offline tar.gz archive and SHA256SUMS.release."""
    root = repo_root.expanduser().resolve()
    dist_dir = (output_dir or (root / "dist")).expanduser().resolve()
    dist_dir.mkdir(parents=True, exist_ok=True)

    epoch = (
        int(source_date_epoch)
        if source_date_epoch is not None
        else int(os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_SOURCE_DATE_EPOCH)))
    )

    archive_prefix = f"nuclide-workbench-{__version__}"
    archive_name = f"{archive_prefix}-offline.tar.gz"
    archive_path = dist_dir / archive_name
    sums_path = dist_dir / "SHA256SUMS.release"

    release_files = _iter_release_files(root)
    if not release_files:
        raise RuntimeError(f"No release files found in {root}")

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for file_path in release_files:
            rel_posix = file_path.relative_to(root).as_posix()
            data = file_path.read_bytes()
            info = tarfile.TarInfo(name=f"{archive_prefix}/{rel_posix}")
            info.size = len(data)
            info.mtime = epoch
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            is_exec = os.access(file_path, os.X_OK) or rel_posix.startswith("scripts/")
            info.mode = 0o755 if is_exec else 0o644
            tf.addfile(info, io.BytesIO(data))

    raw_tar = tar_buf.getvalue()
    with archive_path.open("wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, compresslevel=9, mtime=0) as gz:
            gz.write(raw_tar)

    archive_bytes = archive_path.read_bytes()
    sha256_hex = hashlib.sha256(archive_bytes).hexdigest()
    sums_path.write_text(f"{sha256_hex}  {archive_name}\n", encoding="utf-8")

    return {
        "version": __version__,
        "archive_path": str(archive_path),
        "archive_name": archive_name,
        "sums_path": str(sums_path),
        "sha256": sha256_hex,
        "size_bytes": len(archive_bytes),
        "file_count": len(release_files),
        "source_date_epoch": epoch,
        "deterministic": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build deterministic offline release archive for Nuclide Workbench."
    )
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--source-date-epoch", type=int, default=None)
    args = parser.parse_args(argv)
    result = build_offline_release(
        output_dir=args.output_dir,
        source_date_epoch=args.source_date_epoch,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
