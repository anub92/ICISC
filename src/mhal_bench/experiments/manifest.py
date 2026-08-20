"""Stage 5 source snapshot manifest helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from mhal_bench.domain import StableText

_DEFAULT_DIRS = ("src", "configs", "docs", "scripts", "paper", "tests")
_DEFAULT_FILES = ("AGENTS.md", "README.md", "pyproject.toml", "uv.lock", ".env.example")
_EXCLUDED_NAMES = {
    ".git",
    ".venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".hypothesis",
    "__pycache__",
}
_EXCLUDED_SUFFIXES = {".pyc", ".pyo"}


class FileManifestEntry(BaseModel):
    """One hashed file in a source snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: StableText
    sha256: StableText
    size_bytes: int = Field(ge=0)


class SourceManifest(BaseModel):
    """Deterministic source snapshot manifest."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: int = 1
    generated_at: datetime
    root_name: StableText
    file_count: int = Field(ge=0)
    files: tuple[FileManifestEntry, ...]
    source_snapshot_hash: StableText

    @field_validator("files")
    @classmethod
    def _canonicalize_files(
        cls, value: tuple[FileManifestEntry, ...]
    ) -> tuple[FileManifestEntry, ...]:
        return tuple(sorted(value, key=lambda entry: entry.path))



def create_source_manifest(
    project_root: str | Path,
    *,
    generated_at: datetime | None = None,
) -> SourceManifest:
    """Create a source manifest without reading secrets or result files."""
    root = Path(project_root).resolve()
    timestamp = _utc_timestamp(generated_at or datetime.now(UTC))
    entries = tuple(_iter_manifest_entries(root))
    snapshot_hash = _snapshot_hash(entries)
    return SourceManifest(
        generated_at=timestamp,
        root_name=root.name,
        file_count=len(entries),
        files=entries,
        source_snapshot_hash=snapshot_hash,
    )



def write_source_manifest(manifest: SourceManifest, output_path: str | Path) -> None:
    """Write a manifest JSON atomically enough for local Stage 5 metadata."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.tmp")
    payload = json.dumps(
        manifest.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    temp.write_text(payload + "\n", encoding="utf-8")
    temp.replace(path)



def _iter_manifest_entries(root: Path) -> tuple[FileManifestEntry, ...]:
    entries: list[FileManifestEntry] = []
    for file_name in _DEFAULT_FILES:
        path = root / file_name
        if path.is_file():
            entries.append(_entry(root, path))
    for dir_name in _DEFAULT_DIRS:
        directory = root / dir_name
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or _is_excluded(path):
                continue
            entries.append(_entry(root, path))
    return tuple(sorted(entries, key=lambda entry: entry.path))



def _entry(root: Path, path: Path) -> FileManifestEntry:
    relative = path.relative_to(root).as_posix()
    data = path.read_bytes()
    return FileManifestEntry(
        path=relative,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
    )



def _is_excluded(path: Path) -> bool:
    if path.suffix in _EXCLUDED_SUFFIXES:
        return True
    return any(part in _EXCLUDED_NAMES for part in path.parts)



def _snapshot_hash(entries: tuple[FileManifestEntry, ...]) -> str:
    digest = hashlib.sha256()
    for entry in entries:
        digest.update(entry.path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(entry.sha256.encode("ascii"))
        digest.update(b"\0")
        digest.update(str(entry.size_bytes).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()



def _utc_timestamp(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        msg = "manifest timestamp must be timezone-aware"
        raise ValueError(msg)
    return value.astimezone(UTC)
