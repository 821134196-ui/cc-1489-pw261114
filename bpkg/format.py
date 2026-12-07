"""Binary frame / record codecs for the block pool and the append-only repair
medium.

Block frame layout (little-endian)::

    offset  size  field
    0       8     magic = b"BPKBLK01"
    8       2     block_id length (uint16)
    10      4     payload length (uint32)
    14      N     block_id (UTF-8)
    14+N    P     payload bytes
    14+N+P  32    sha256(payload)
    4       4     crc32 over everything before this field
                 (magic..sha256(payload))

The frame is self-identifying: a locator can resync on ``magic`` after the
physical layout has drifted (inserted junk / shifted offsets).  The manifest
digest is the *trusted* reference; the in-frame digest/crc mainly let a
scanner reject random magic-like byte sequences.

Repair record layout (append-only journal ``repair.log``)::

    0       8     magic = b"BPRPRP01"
    8       4     record total length (uint32, including this header)
    12      2     block_id length (uint16)
    14      N     block_id
    14+N    32    expected original sha256 (must equal manifest block digest)
    4       4     payload length (uint32)
    14+N+36 P     replacement payload
    ...     32    sha256(payload)
    ...     4     crc32 over all preceding bytes
"""

from __future__ import annotations

import struct
import zlib
import hashlib
from dataclasses import dataclass
from typing import Iterator, Optional, Union

BLOCK_MAGIC = b"BPKBLK01"
REPAIR_MAGIC = b"BPRPRP01"

# magic(8) + id_len(2) + payload_len(4)
FRAME_PREFIX_LEN = 14
# payload_sha256(32) + crc32(4)
FRAME_TRAILER_LEN = 36

# magic(8) + total_len(4) + id_len(2)
RECORD_PREFIX_LEN = 14
# expected_sha(32) + payload_len(4) after id
RECORD_MID_LEN = 36
# payload_sha(32) + crc(4)
RECORD_TRAILER_LEN = 36

Media = Union[bytes, bytearray, memoryview, "mmap.mmap"]  # noqa: F821


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def frame_total_len(block_id: str, payload_len: int) -> int:
    """Total on-disk frame size for a block id and payload length."""
    return FRAME_PREFIX_LEN + len(block_id.encode("utf-8")) + payload_len + FRAME_TRAILER_LEN


def encode_block_frame(block_id: str, payload: bytes) -> bytes:
    """Encode one block frame (the form written into ``pack.bin``)."""
    idb = block_id.encode("utf-8")
    if len(idb) > 0xFFFF:
        raise ValueError("block id too long")
    if len(payload) > 0xFFFFFFFF:
        raise ValueError("payload too large")
    head = BLOCK_MAGIC + struct.pack("<HI", len(idb), len(payload)) + idb
    digest = hashlib.sha256(payload).digest()
    body = head + payload + digest
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack("<I", crc)


@dataclass
class FrameParse:
    """Result of probing a position in the block media."""

    offset: int
    is_frame_start: bool          # magic matched at offset
    complete: bool                # whole declared frame fits in media
    block_id: Optional[str] = None
    payload: Optional[bytes] = None
    payload_sha256: Optional[bytes] = None
    stored_crc: Optional[int] = None
    crc_ok: bool = False
    payload_digest_ok: bool = False
    total_len: Optional[int] = None
    reason: Optional[str] = None  # set when unusable


def _slice(media: Media, start: int, end: int) -> bytes:
    return bytes(media[start:end])


def read_frame(media: Media, offset: int) -> Optional[FrameParse]:
    """Parse a frame at ``offset``.

    Returns ``None`` when the bytes at ``offset`` do not start with the block
    magic.  Otherwise returns a :class:`FrameParse`, which may be incomplete
    (truncated media) or fail its crc/digest checks (corrupt payload).
    """
    n = len(media)
    if offset < 0 or offset >= n:
        return FrameParse(offset=offset, is_frame_start=False, complete=False,
                          reason="offset-out-of-range")
    if _slice(media, offset, offset + len(BLOCK_MAGIC)) != BLOCK_MAGIC:
        return None

    if n - offset < FRAME_PREFIX_LEN:
        return FrameParse(offset=offset, is_frame_start=True, complete=False,
                          reason="frame-header-truncated")

    id_len, payload_len = struct.unpack_from("<HI", media, offset + 8)
    id_start = offset + FRAME_PREFIX_LEN
    id_end = id_start + id_len
    payload_start = id_end
    digest_start = payload_start + payload_len
    crc_start = digest_start + 32
    total_len = crc_start + 4 - offset

    # Best-effort id decode even for a partial frame (used to name the victim).
    block_id = None
    if id_end <= n:
        try:
            block_id = _slice(media, id_start, id_end).decode("utf-8")
        except UnicodeDecodeError:
            block_id = None

    if total_len > n - offset:
        return FrameParse(
            offset=offset, is_frame_start=True, complete=False,
            block_id=block_id, total_len=total_len,
            reason="frame-body-truncated",
        )

    block_id = _slice(media, id_start, id_end).decode("utf-8")
    payload = _slice(media, payload_start, digest_start)
    payload_digest = _slice(media, digest_start, crc_start)
    stored_crc = struct.unpack_from("<I", media, crc_start)[0]
    covered = _slice(media, offset, crc_start)
    crc_ok = (zlib.crc32(covered) & 0xFFFFFFFF) == stored_crc
    payload_digest_ok = hashlib.sha256(payload).digest() == payload_digest

    return FrameParse(
        offset=offset, is_frame_start=True, complete=True,
        block_id=block_id, payload=payload,
        payload_sha256=payload_digest, stored_crc=stored_crc,
        crc_ok=crc_ok, payload_digest_ok=payload_digest_ok,
        total_len=total_len,
    )


def iter_magic_occurrences(media: Media, magic: bytes, start: int = 0) -> Iterator[int]:
    """Yield every offset where ``magic`` occurs (overlapping-safe via find loop)."""
    pos = start
    while True:
        idx = media.find(magic, pos)
        if idx < 0:
            return
        yield idx
        pos = idx + 1


@dataclass
class RepairRecord:
    seq: int                 # 0-based record index in the journal
    offset: int              # byte offset of record start in repair.log
    block_id: str
    expected_sha256: str    # hex
    payload: bytes
    payload_sha256: str     # hex of payload
    crc_ok: bool
    note: str = ""


def encode_repair_record(block_id: str, payload: bytes,
                         expected_sha256: Optional[bytes] = None,
                         note: str = "") -> bytes:
    """Encode one append-only repair record."""
    idb = block_id.encode("utf-8")
    noteb = note.encode("utf-8")
    digest = hashlib.sha256(payload).digest()
    if expected_sha256 is None:
        expected_sha256 = digest
    if len(expected_sha256) != 32:
        raise ValueError("expected_sha256 must be 32 raw bytes")

    # Layout up to payload: magic(8) total(4) idlen(2) id(N)
    #                      expected(32) plen(4) payload(P) digest(32) crc(4)
    fixed_after_id = 32 + 4 + len(payload) + 32 + 4
    total = 8 + 4 + 2 + len(idb) + fixed_after_id
    head = (REPAIR_MAGIC + struct.pack("<I", total)
            + struct.pack("<H", len(idb)) + idb
            + expected_sha256 + struct.pack("<I", len(payload)) + payload
            + digest)
    crc = zlib.crc32(head) & 0xFFFFFFFF
    return head + struct.pack("<I", crc)


def parse_repair_record_at(data: bytes, offset: int, seq: int) -> Optional[RepairRecord]:
    """Parse a repair record at ``offset``.

    Returns ``None`` if there is no repair magic; raises
    :class:`RepairJournalError` on a structurally invalid / truncated record.
    """
    if data[offset:offset + len(REPAIR_MAGIC)] != REPAIR_MAGIC:
        return None
    n = len(data)
    if n - offset < RECORD_PREFIX_LEN:
        raise RepairJournalError(f"repair record at {offset}: header truncated")
    total = struct.unpack_from("<I", data, offset + 8)[0]
    id_len = struct.unpack_from("<H", data, offset + 12)[0]
    id_start = offset + RECORD_PREFIX_LEN
    expected_start = id_start + id_len
    plen_field = expected_start + 32
    payload_start = plen_field + 4
    if total < payload_start - offset + 36:
        raise RepairJournalError(f"repair record at {offset}: impossible total length {total}")
    if offset + total > n:
        raise RepairJournalError(
            f"repair record at {offset}: truncated (declared {total} bytes, "
            f"{n - offset} available)"
        )
    block_id = data[id_start:expected_start].decode("utf-8")
    expected = data[expected_start:plen_field]
    (payload_len,) = struct.unpack_from("<I", data, plen_field)
    digest_start = payload_start + payload_len
    crc_start = digest_start + 32
    payload = data[payload_start:digest_start]
    digest = data[digest_start:crc_start]
    (stored_crc,) = struct.unpack_from("<I", data, crc_start)
    covered = data[offset:crc_start]
    crc_ok = (zlib.crc32(covered) & 0xFFFFFFFF) == stored_crc
    return RepairRecord(
        seq=seq, offset=offset, block_id=block_id,
        expected_sha256=expected.hex(), payload=payload,
        payload_sha256=digest.hex(), crc_ok=crc_ok,
    )


class RepairJournalError(Exception):
    pass


def iter_repair_records(data: bytes) -> tuple[list[RepairRecord], list[str]]:
    """Parse every complete record in a repair journal.

    Returns ``(records, warnings)``.  A trailing partial record (a crash while
    appending) produces a warning instead of killing the whole overlay; the
    append-only nature means earlier records remain valid.
    """
    records: list[RepairRecord] = []
    warnings: list[str] = []
    offset = 0
    seq = 0
    n = len(data)
    while offset < n:
        if data[offset:offset + len(REPAIR_MAGIC)] != REPAIR_MAGIC:
            # Unknown/garbage byte — journal is append-only and our writers
            # never emit this; stop with a warning rather than skip blindly.
            warnings.append(f"repair journal: unexpected byte at offset {offset}; "
                             f"stopped parsing")
            break
        try:
            rec = parse_repair_record_at(data, offset, seq)
        except RepairJournalError as exc:
            warnings.append(str(exc))
            break
        assert rec is not None
        if not rec.crc_ok:
            warnings.append(f"repair record seq={seq} block={rec.block_id}: crc mismatch")
        records.append(rec)
        # Advance by declared total length.
        total = struct.unpack_from("<I", data, offset + 8)[0]
        offset += total
        seq += 1
    return records, warnings
