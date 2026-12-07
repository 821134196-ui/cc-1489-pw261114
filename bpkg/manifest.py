"""External manifest model for a backup package.

The manifest is the trusted, out-of-band index.  It records:

* every block's stable id, trusted payload digest, length and the physical
  frame offset where the block was written at build time;
* every archive (a versioned backup set) and each file's ordered extents.
  An extent is a logical range ``[file_offset, file_offset+length)`` of a file
  backed by one block.  Blocks are content-shared across archives/versions.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

MANIFEST_NAME = "manifest.json"
MANIFEST_FORMAT = "bpkg-manifest/1"


@dataclass
class BlockEntry:
    id: str
    sha256: str
    length: int
    offset: int  # byte offset of the frame start in pack.bin at build time

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "BlockEntry":
        return cls(id=d["id"], sha256=d["sha256"], length=int(d["length"]),
                   offset=int(d["offset"]))


@dataclass
class Extent:
    block: str
    file_offset: int
    length: int

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Extent":
        return cls(block=d["block"], file_offset=int(d["file_offset"]),
                   length=int(d["length"]))


@dataclass
class FileEntry:
    path: str
    size: int
    sha256: str
    extents: list[Extent] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "extents": [e.to_dict() for e in self.extents],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "FileEntry":
        return cls(
            path=d["path"], size=int(d["size"]), sha256=d["sha256"],
            extents=[Extent.from_dict(e) for e in d.get("extents", [])],
        )


@dataclass
class ArchiveEntry:
    id: str
    name: str
    version: str
    created_at: str
    files: list[FileEntry] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "created_at": self.created_at,
            "files": [f.to_dict() for f in self.files],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ArchiveEntry":
        return cls(
            id=d["id"], name=d.get("name", d["id"]),
            version=d.get("version", d["id"]),
            created_at=d.get("created_at", ""),
            files=[FileEntry.from_dict(f) for f in d.get("files", [])],
        )

    def find_file(self, path: str) -> Optional[FileEntry]:
        for f in self.files:
            if f.path == path:
                return f
        return None


@dataclass
class Manifest:
    package: str
    block_size: int
    created_at: str
    blocks: dict[str, BlockEntry]
    archives: list[ArchiveEntry]
    format: str = MANIFEST_FORMAT
    path: Optional[Path] = None

    # ------------------------------------------------------------------ io
    @classmethod
    def load(cls, pkg_dir: str | Path) -> "Manifest":
        pkg = Path(pkg_dir)
        path = pkg / MANIFEST_NAME
        with path.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        blocks = {b["id"]: BlockEntry.from_dict(b)
                  for b in raw.get("blocks", [])}
        archives = [ArchiveEntry.from_dict(a) for a in raw.get("archives", [])]
        return cls(
            format=raw.get("format", MANIFEST_FORMAT),
            package=raw.get("package", pkg.name),
            block_size=int(raw.get("block_size", 0)),
            created_at=raw.get("created_at", ""),
            blocks=blocks,
            archives=archives,
            path=path,
        )

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "package": self.package,
            "block_size": self.block_size,
            "created_at": self.created_at,
            "blocks": [b.to_dict() for b in self.blocks.values()],
            "archives": [a.to_dict() for a in self.archives],
        }

    def save(self, path: str | Path | None = None) -> Path:
        target = Path(path) if path else (self.path or Path("manifest.json"))
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, ensure_ascii=False, indent=2, sort_keys=False)
            fh.write("\n")
        tmp.replace(target)
        self.path = target
        return target

    # ------------------------------------------------------------- lookups
    def find_archive(self, archive_id: str | None = None,
                     name: str | None = None,
                     version: str | None = None) -> ArchiveEntry:
        if archive_id is not None:
            for a in self.archives:
                if a.id == archive_id:
                    return a
            raise KeyError(f"archive id not found: {archive_id!r}")
        matches = [a for a in self.archives
                   if (name is None or a.name == name)
                   and (version is None or a.version == version)]
        if not matches:
            raise KeyError(f"no archive matches name={name!r} version={version!r}")
        if len(matches) > 1 and version is None:
            raise KeyError(
                f"name={name!r} matches multiple versions; pass --version")
        return matches[0]

    def used_by(self, block_id: str) -> list[tuple[str, str]]:
        """Return ``[(archive_id, file_path), ...]`` referencing a block."""
        out: list[tuple[str, str]] = []
        for a in self.archives:
            for f in a.files:
                if any(e.block == block_id for e in f.extents):
                    out.append((a.id, f.path))
        return out

    def validate(self) -> list[str]:
        """Structural consistency checks; returns a list of warnings."""
        warnings: list[str] = []
        for a in self.archives:
            for f in a.files:
                if not f.extents:
                    warnings.append(f"{a.id}/{f.path}: no extents")
                    continue
                cursor = 0
                total = 0
                for i, e in enumerate(f.extents):
                    if e.block not in self.blocks:
                        warnings.append(
                            f"{a.id}/{f.path}: extent {i} references missing "
                            f"block {e.block!r}")
                        continue
                    b = self.blocks[e.block]
                    if e.file_offset != cursor:
                        warnings.append(
                            f"{a.id}/{f.path}: extent {i} offset {e.file_offset} "
                            f" != expected cursor {cursor}")
                    if e.length > b.length:
                        warnings.append(
                            f"{a.id}/{f.path}: extent {i} length {e.length} "
                            f"exceeds block {e.block} length {b.length}")
                    cursor += e.length
                    total += e.length
                if total != f.size:
                    warnings.append(
                        f"{a.id}/{f.path}: extent sum {total} != size {f.size}")
        return warnings
