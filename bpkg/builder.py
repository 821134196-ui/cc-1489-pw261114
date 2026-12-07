"""Package construction.

:class:`PackageBuilder` writes ``pack.bin`` frames and the external
``manifest.json``.  Blocks are registered under stable ids; registering the
same payload under an existing id is a no-op (this is how archives share
blocks).  :func:`build_from_tree` builds a package from a directory whose
first-level subdirectories are archive versions; identical file chunks are
deduplicated by content hash.
"""

from __future__ import annotations

import datetime as _dt
from pathlib import Path
from typing import Optional

from .format import encode_block_frame, sha256_hex, frame_total_len
from .manifest import Manifest, BlockEntry, ArchiveEntry, FileEntry, Extent


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PackageBuilder:
    def __init__(self, pkg_dir: str | Path, package: str = "backup-package",
                 block_size: int = 512, created_at: Optional[str] = None):
        self.pkg_dir = Path(pkg_dir)
        self.pkg_dir.mkdir(parents=True, exist_ok=True)
        self.package = package
        self.block_size = block_size
        self.created_at = created_at or utc_now()
        self._pack = open(self.pkg_dir / "pack.bin", "wb")
        self.blocks: dict[str, BlockEntry] = {}
        self._payloads: dict[str, bytes] = {}
        self.archives: list[ArchiveEntry] = []
        self._offset = 0

    # ------------------------------------------------------------- blocks
    def add_block(self, block_id: str, payload: bytes) -> BlockEntry:
        """Write (or reuse) a block frame and return its manifest entry."""
        if block_id in self.blocks:
            if self._payloads[block_id] != payload:
                raise ValueError(
                    f"block id {block_id!r} already registered with different "
                    f"payload; stable ids must keep stable content")
            return self.blocks[block_id]
        digest = sha256_hex(payload)
        frame = encode_block_frame(block_id, payload)
        offset = self._offset
        self._pack.write(frame)
        self._offset += len(frame)
        entry = BlockEntry(id=block_id, sha256=digest, length=len(payload),
                           offset=offset)
        self.blocks[block_id] = entry
        self._payloads[block_id] = payload
        return entry

    def add_archive(self, archive_id: str, name: str, version: str,
                    files: list[FileEntry], created_at: Optional[str] = None) -> ArchiveEntry:
        arch = ArchiveEntry(
            id=archive_id, name=name, version=version,
            created_at=created_at or self.created_at, files=files)
        self.archives.append(arch)
        return arch

    # ------------------------------------------------------------- finish
    def build_manifest(self) -> Manifest:
        return Manifest(
            package=self.package, block_size=self.block_size,
            created_at=self.created_at, blocks=dict(self.blocks),
            archives=list(self.archives))

    def finalize(self) -> Manifest:
        self._pack.close()
        self._pack = None  # type: ignore[assignment]
        manifest = self.build_manifest()
        manifest.save(self.pkg_dir / "manifest.json")
        warnings = manifest.validate()
        if warnings:
            raise ValueError("manifest validation failed:\n  " + "\n  ".join(warnings))
        return manifest

    def close(self) -> None:
        if getattr(self, "_pack", None) is not None and not self._pack.closed:
            self._pack.close()

    def __enter__(self) -> "PackageBuilder":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def chunk_bytes(data: bytes, block_size: int) -> list[bytes]:
    return [data[i:i + block_size] for i in range(0, len(data), block_size)] or [b""]


def build_from_tree(src_dir: str | Path, pkg_dir: str | Path,
                    block_size: int = 4096, package: str = "tree-backup",
                    ) -> Manifest:
    """Build a package from ``src_dir``.

    Convention: each first-level subdirectory is one archive version; files
    beneath it keep their relative paths.  Chunks are content-addressed
    (``blk-<sha256前16位>``), so identical chunks across archives share one
    block and one frame.
    """
    src = Path(src_dir)
    if not src.is_dir():
        raise FileNotFoundError(f"source directory not found: {src}")

    with PackageBuilder(pkg_dir, package=package, block_size=block_size) as b:
        for arch_dir in sorted(p for p in src.iterdir() if p.is_dir()):
            archive_id = arch_dir.name
            files: list[FileEntry] = []
            for fpath in sorted(p for p in arch_dir.rglob("*") if p.is_file()):
                rel = fpath.relative_to(arch_dir).as_posix()
                data = fpath.read_bytes()
                chunks = chunk_bytes(data, block_size)
                block_ids: list[str] = []
                for chunk in chunks:
                    bid = "blk-" + sha256_hex(chunk)[:16]
                    b.add_block(bid, chunk)
                    block_ids.append(bid)
                files.append(_file_entry_from_chunks(rel, data, chunks, block_ids))
            b.add_archive(archive_id, name=archive_id, version=archive_id,
                          files=files)
        return b.finalize()


def _file_entry_from_chunks(path: str, data: bytes, chunks: list[bytes],
                            block_ids: list[str]) -> FileEntry:
    extents: list[Extent] = []
    cursor = 0
    for chunk, bid in zip(chunks, block_ids):
        extents.append(Extent(block=bid, file_offset=cursor, length=len(chunk)))
        cursor += len(chunk)
    return FileEntry(path=path, size=len(data), sha256=sha256_hex(data),
                     extents=extents)


def expected_pack_size(manifest: Manifest) -> int:
    """Original pack size implied by manifest offsets + frame lengths."""
    end = 0
    for bid, entry in manifest.blocks.items():
        end = max(end, entry.offset + frame_total_len(bid, entry.length))
    return end
