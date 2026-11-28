"""Forensic evidence hashing, read-only preservation, and working-copy creation."""
import hashlib
import os
import shutil
import stat
from pathlib import Path
from typing import Tuple


CHUNK_SIZE = 1024 * 1024  # 1 MB streaming hash


def compute_sha256_file(file_path: Path) -> Tuple[str, int]:
    """Compute SHA-256 hash and exact byte size of a file without loading it all into RAM."""
    hasher = hashlib.sha256()
    total_bytes = 0
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total_bytes += len(chunk)
    return hasher.hexdigest(), total_bytes


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def set_read_only(file_path: Path) -> None:
    """Enforce read-only permissions on original evidence files in the vault."""
    if file_path.exists():
        os.chmod(file_path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


def create_working_copy(original_path: Path, working_dir: Path, evidence_id: str) -> Path:
    """Create an isolated working copy so original evidence is never touched during analysis."""
    working_dir.mkdir(parents=True, exist_ok=True)
    dest = working_dir / f"{evidence_id}_{original_path.name}"
    if dest.exists():
        try:
            os.chmod(dest, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
    shutil.copy2(original_path, dest)
    return dest
