"""Block location and integrity classification.

Resolution order for a block id:

1. **Manifest offset fast path** — parse the frame at the recorded physical
   offset.  If magic + id match and the payload verifies against the trusted
   manifest digest, the block is ``ok-index``.
2. **Resync scan** — otherwise scan the whole media for frame magic
   occurrences and parse candidates.  A complete frame with matching id and a
   payload that verifies against the manifest is ``ok-scan`` (the media was
   shifted/misaligned but the block itself is intact).
3. Classify the bad case: a parseable frame with matching id but a digest
   mismatch is ``corrupt`` (bit rot / tampering); a frame whose declared body
   runs past EOF is ``truncated``; no frame at all is ``missing``.

The repair overlay is layered on top by :class:`bpkg.reader.PackageReader`
(the locator itself only describes the base media).
"""

from __future__ import annotations

import mmap
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .format import (
    BLOCK_MAGIC,
    FrameParse,
    read_frame,
    iter_magic_occurrences,
    sha256_hex,
)
from .manifest import Manifest, BlockEntry

# Base-media states
OK_INDEX = "ok-index"        # verified at manifest-recorded offset
OK_SCAN = "ok-scan"          # verified after resync scan (offset drifted)
CORRUPT = "corrupt"         # frame present, payload digest mismatch
TRUNCATED = "truncated"      # partial frame at EOF / cut
MISSING = "missing"          # no trace of the block in the media

# Effective-layer states (base + overlay)
REPAIRED = "repaired"        # served from append-only repair log
OVERLAY_BAD = "overlay-bad"  # repair record present but fails trusted digest

GOOD_BASE_STATES = {OK_INDEX, OK_SCAN}
GOOD_EFFECTIVE_STATES = {OK_INDEX, OK_SCAN, REPAIRED}


@dataclass
class LocatedBlock:
    block_id: str
    state: str
    expected_sha: str
    payload: Optional[bytes] = None
    actual_sha: Optional[str] = None
    offset: Optional[int] = None          # physical frame offset in pack.bin
    located_by: Optional[str] = None       # 'manifest-offset' | 'scan-resync' | None
    detail: str = ""
    frame_crc_ok: Optional[bool] = None


class PackMedia:
    """Read-only view of ``pack.bin``, mmap'd when non-empty."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._fh = None
        self._mm = None
        self._data = b""
        if self.path.exists():
            if self.path.stat().st_size > 0:
                self._fh = self.path.open("rb")
                self._mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
            else:
                self._data = b""

    @property
    def buffer(self):
        """The underlying bytes-like object accepted by the frame codec."""
        return self._mm if self._mm is not None else self._data

    def __enter__(self) -> "PackMedia":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __len__(self) -> int:
        return len(self.buffer)

    def find(self, needle: bytes, start: int = 0) -> int:
        return self.buffer.find(needle, start)

    def slice(self, start: int, end: int) -> bytes:
        return bytes(self.buffer[start:end])

    def read_at(self, offset: int, size: int) -> bytes:
        return self.slice(offset, offset + size)


class BlockLocator:
    def __init__(self, manifest: Manifest, media: PackMedia):
        self.manifest = manifest
        self.media = media
        self._scan_index: Optional[dict[str, list[FrameParse]]] = None

    # ------------------------------------------------------------ scan index
    def scan_index(self, force: bool = False) -> dict[str, list[FrameParse]]:
        """Map block id -> every frame-like candidate found in the media."""
        if self._scan_index is not None and not force:
            return self._scan_index
        index: dict[str, list[FrameParse]] = {}
        buf = self.media.buffer
        for off in iter_magic_occurrences(buf, BLOCK_MAGIC):
            try:
                fr = read_frame(buf, off)
            except (IndexError, struct.error):  # defensive: bad magic candidates
                continue
            if fr is None or fr.block_id is None:
                continue
            index.setdefault(fr.block_id, []).append(fr)
        self._scan_index = index
        return index

    # ------------------------------------------------------------- locate
    def locate_base(self, block_id: str) -> LocatedBlock:
        entry: BlockEntry = self.manifest.blocks[block_id]
        expected = entry.sha256

        # 1) Fast path: the manifest-recorded offset.
        direct = self._probe_offset(entry.offset, block_id, expected)
        if direct is not None:
            return direct

        # 2) Resync scan.
        candidates = self.scan_index().get(block_id, [])
        complete = [c for c in candidates if c.complete]
        partial = [c for c in candidates if not c.complete]

        verified = [c for c in complete
                    if c.payload is not None and sha256_hex(c.payload) == expected]
        if verified:
            fr = verified[0]
            return LocatedBlock(
                block_id=block_id, state=OK_SCAN, expected_sha=expected,
                payload=fr.payload, actual_sha=sha256_hex(fr.payload or b""),
                offset=fr.offset, located_by="scan-resync",
                frame_crc_ok=fr.crc_ok,
                detail=(f"manifest offset {entry.offset} stale/invalid; "
                        f"relocated frame at {fr.offset} by magic+id scan"),
            )

        if complete:
            fr = complete[0]
            actual = sha256_hex(fr.payload or b"")
            return LocatedBlock(
                block_id=block_id, state=CORRUPT, expected_sha=expected,
                payload=fr.payload, actual_sha=actual, offset=fr.offset,
                located_by="scan-resync" if entry.offset != fr.offset else "manifest-offset",
                frame_crc_ok=fr.crc_ok,
                detail=(f"frame at {fr.offset} has id {block_id} but payload "
                        f"digest {actual[:16]} != manifest {expected[:16]} "
                        f"(frame crc_ok={fr.crc_ok})"),
            )

        if partial:
            fr = partial[0]
            return LocatedBlock(
                block_id=block_id, state=TRUNCATED, expected_sha=expected,
                offset=fr.offset, located_by="scan-resync",
                detail=f"partial frame at {fr.offset}: {fr.reason}",
            )

        return LocatedBlock(
            block_id=block_id, state=MISSING, expected_sha=expected,
            detail=f"no frame with id {block_id} found in {len(self.media)} bytes",
        )

    def _probe_offset(self, offset: int, block_id: str,
                      expected: str) -> Optional[LocatedBlock]:
        """Probe the manifest offset. Returns a result only if the probe is
        conclusive for this block (matching id); otherwise ``None`` so the
        caller falls back to scanning."""
        try:
            fr = read_frame(self.media.buffer, offset)
        except Exception:
            return None
        if fr is None:
            return None  # no magic at recorded offset -> drift/corruption
        if fr.block_id != block_id:
            return None  # different frame sits at the recorded offset -> drift

        if not fr.complete:
            return LocatedBlock(
                block_id=block_id, state=TRUNCATED, expected_sha=expected,
                offset=offset, located_by="manifest-offset",
                detail=f"partial frame at manifest offset {offset}: {fr.reason}",
            )

        actual = sha256_hex(fr.payload or b"")
        if actual == expected:
            return LocatedBlock(
                block_id=block_id, state=OK_INDEX, expected_sha=expected,
                payload=fr.payload, actual_sha=actual, offset=offset,
                located_by="manifest-offset", frame_crc_ok=fr.crc_ok,
                detail="verified at manifest offset",
            )
        return LocatedBlock(
            block_id=block_id, state=CORRUPT, expected_sha=expected,
            payload=fr.payload, actual_sha=actual, offset=offset,
            located_by="manifest-offset", frame_crc_ok=fr.crc_ok,
            detail=(f"payload digest {actual[:16]} != manifest {expected[:16]} "
                    f"(frame crc_ok={fr.crc_ok})"),
        )
