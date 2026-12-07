"""Versioned reader: resolve archive files through the base media or the
repair-overlay effective layer and compute contiguous readable ranges.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .manifest import Manifest, ArchiveEntry, FileEntry
from .locate import (
    BlockLocator, PackMedia, LocatedBlock,
    GOOD_BASE_STATES, GOOD_EFFECTIVE_STATES,
    REPAIRED, OVERLAY_BAD,
)
from .overlay import RepairOverlay
from .format import sha256_hex

LAYER_BASE = "base"
LAYER_EFFECTIVE = "effective"


@dataclass
class Range:
    """A maximal readable logical byte interval of a file."""
    start: int
    end: int
    block_id: str          # primary block id (or "+"-joined ids when merged)
    state: str
    source: str = ""
    blocks: list[str] = field(default_factory=list)
    states: list[str] = field(default_factory=list)

    @property
    def length(self) -> int:
        return self.end - self.start

    def to_dict(self) -> dict:
        return {"start": self.start, "end": self.end, "length": self.length,
                "block": self.block_id, "state": self.state, "source": self.source,
                "blocks": self.blocks or [self.block_id],
                "states": self.states or [self.state]}


@dataclass
class Gap:
    """One unreadable extent (per block; adjacent gaps are *not* merged so
    each block's failure mode stays visible)."""
    start: int
    end: int
    block_id: str
    state: str

    @property
    def length(self) -> int:
        return self.end - self.start

    def to_dict(self) -> dict:
        return {"start": self.start, "end": self.end, "length": self.length,
                "block": self.block_id, "state": self.state}


@dataclass
class FileRead:
    archive_id: str
    path: str
    size: int
    expected_sha: str
    layer: str
    ranges: list[Range] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    complete: bool = False
    digest: Optional[str] = None          # sha256 of fully reconstructed file
    digest_matches: Optional[bool] = None
    readable_length: int = 0
    readable_sha: Optional[str] = None    # sha256 of readable bytes concatenated
    layout: Optional[bytearray] = None    # size-sized buffer, gaps left zeroed

    def to_dict(self) -> dict:
        return {
            "archive": self.archive_id,
            "path": self.path,
            "size": self.size,
            "expected_sha256": self.expected_sha,
            "layer": self.layer,
            "complete": self.complete,
            "digest_sha256": self.digest,
            "digest_matches_manifest": self.digest_matches,
            "readable_length": self.readable_length,
            "readable_sha256": self.readable_sha,
            "ranges": [r.to_dict() for r in self.ranges],
            "gaps": [g.to_dict() for g in self.gaps],
        }


class PackageReader:
    def __init__(self, pkg_dir: str | Path, manifest: Optional[Manifest] = None,
                 use_overlay: bool = True):
        self.pkg_dir = Path(pkg_dir)
        self.manifest = manifest or Manifest.load(self.pkg_dir)
        self.media = PackMedia(self.pkg_dir / "pack.bin")
        self.locator = BlockLocator(self.manifest, self.media)
        self.overlay = RepairOverlay(self.pkg_dir)
        self._overlay_latest: Optional[dict] = None
        self.use_overlay = use_overlay

    def close(self) -> None:
        self.media.close()

    def __enter__(self) -> "PackageReader":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------- resolution
    def _overlay_map(self) -> dict:
        if self._overlay_latest is None:
            self._overlay_latest = (self.overlay.latest_by_block()
                                    if self.overlay.exists() else {})
        return self._overlay_latest

    def resolve(self, block_id: str, layer: str = LAYER_EFFECTIVE) -> LocatedBlock:
        """Resolve one block under the requested layer."""
        base = self.locator.locate_base(block_id)
        if layer == LAYER_BASE or not self.use_overlay:
            return base
        rec = self._overlay_map().get(block_id)
        if rec is None:
            return base
        expected = self.manifest.blocks[block_id].sha256
        if sha256_hex(rec.payload) == expected:
            return LocatedBlock(
                block_id=block_id, state=REPAIRED, expected_sha=expected,
                payload=rec.payload, actual_sha=rec.payload_sha256,
                offset=rec.offset, located_by=f"repair-log#{rec.seq}",
                detail=(f"served by append-only repair record seq={rec.seq} "
                        f"(log offset {rec.offset}, {len(rec.payload)} bytes)"),
                frame_crc_ok=rec.crc_ok,
            )
        return LocatedBlock(
            block_id=block_id, state=OVERLAY_BAD, expected_sha=expected,
            payload=rec.payload, actual_sha=rec.payload_sha256,
            offset=rec.offset, located_by=f"repair-log#{rec.seq}",
            detail="repair payload fails trusted manifest digest; falling back to base",
        )

    # ------------------------------------------------------------- file read
    def read_file(self, archive: ArchiveEntry | str, file_path: str,
                  layer: str = LAYER_EFFECTIVE) -> FileRead:
        if isinstance(archive, str):
            archive = self.manifest.find_archive(archive_id=archive)
        fentry = archive.find_file(file_path)
        if fentry is None:
            raise KeyError(f"file {file_path!r} not in archive {archive.id!r}")

        result = FileRead(
            archive_id=archive.id, path=fentry.path, size=fentry.size,
            expected_sha=fentry.sha256, layer=layer,
        )
        layout = bytearray(fentry.size)
        readable_chunks: list[bytes] = []
        extent_reads: list[Range] = []
        good_states = (GOOD_EFFECTIVE_STATES if layer == LAYER_EFFECTIVE
                       else GOOD_BASE_STATES)

        for ext in fentry.extents:
            located = self.resolve(ext.block, layer)
            end = ext.file_offset + ext.length
            if located.state in good_states and located.payload is not None:
                chunk = located.payload[:ext.length]
                layout[ext.file_offset:ext.file_offset + len(chunk)] = chunk
                readable_chunks.append(chunk)
                extent_reads.append(Range(
                    start=ext.file_offset, end=end, block_id=ext.block,
                    state=located.state, source=located.located_by or "",
                    blocks=[ext.block], states=[located.state]))
            else:
                result.gaps.append(Gap(
                    start=ext.file_offset, end=end, block_id=ext.block,
                    state=located.state))

        result.ranges = merge_ranges(extent_reads)
        result.layout = layout
        result.readable_length = sum(r.length for r in result.ranges)
        if readable_chunks:
            result.readable_sha = sha256_hex(b"".join(readable_chunks))

        # Complete only when every logical byte was supplied by a verified block.
        covered = sum(e.length for e in fentry.extents
                      if self.resolve(e.block, layer).state in good_states)
        result.complete = covered == fentry.size and not result.gaps
        if result.complete:
            digest = sha256_hex(bytes(layout))
            result.digest = digest
            result.digest_matches = (digest == fentry.sha256)
        return result

    def read_bytes(self, archive_id: str, file_path: str,
                   layer: str = LAYER_EFFECTIVE) -> bytes:
        """Return fully reconstructed file bytes; raise if any gap remains."""
        fr = self.read_file(archive_id, file_path, layer)
        if not fr.complete:
            raise IncompleteFileError(fr)
        return bytes(fr.layout)  # type: ignore[arg-type]

    def extract_file(self, archive_id: str, file_path: str, out_path: str | Path,
                     layer: str = LAYER_EFFECTIVE) -> FileRead:
        """Write the size-sized layout (gaps stay zero) and return the report."""
        fr = self.read_file(archive_id, file_path, layer)
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(bytes(fr.layout))  # type: ignore[arg-type]
        return fr


class IncompleteFileError(Exception):
    def __init__(self, read: FileRead):
        self.read = read
        gap_desc = ", ".join(f"[{g.start},{g.end}) {g.block_id}={g.state}"
                             for g in read.gaps)
        super().__init__(
            f"{read.archive_id}/{read.path}: {read.readable_length}/"
            f"{read.size} bytes readable; gaps: {gap_desc}")


def merge_ranges(extent_ranges: list[Range]) -> list[Range]:
    """Merge adjacent readable extents into maximal contiguous ranges while
    retaining the ordered block ids and per-block states for provenance."""
    if not extent_ranges:
        return []
    ordered = sorted(extent_ranges, key=lambda r: (r.start, r.end))
    merged: list[Range] = []
    for r in ordered:
        if merged and r.start <= merged[-1].end:
            prev = merged[-1]
            prev.end = max(prev.end, r.end)
            prev.blocks.extend(r.blocks)
            prev.states.extend(r.states)
            prev.block_id = "+".join(prev.blocks)
            prev.state = prev.states[0] if len(set(prev.states)) == 1 else "mixed"
            # Source is only meaningful for a single-block range.
            prev.source = prev.source if len(prev.blocks) == 1 else ""
        else:
            merged.append(Range(
                start=r.start, end=r.end, block_id=r.block_id,
                state=r.state, source=r.source,
                blocks=list(r.blocks), states=list(r.states)))
    return merged

