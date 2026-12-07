"""bpkg — pointwise backup-package tooling.

A backup package stores fixed-ish size *blocks* in an append-only frame pool
(``pack.bin``).  Multiple archive versions share blocks by stable block id.
An external manifest (``manifest.json``) records, for every archive/version and
every file, the logical ranges (extents) that recovery needs and the original
physical location + trusted digest of every block.

Damage handling is layered:

* :mod:`bpkg.locate` resolves a block id to its bytes — first at the manifest
  offset, then by frame-magic resync scan (the media may be misaligned), and
  classifies the result.
* :mod:`bpkg.overlay` is an append-only repair journal.  Repair records for a
  block overlay the (possibly bad) base frame; the newest valid record wins.
* :mod:`bpkg.reader` reads archive versions through base or effective
  (base + overlay) layer and reports contiguous readable ranges.
"""

__version__ = "1.0.0"

from .format import (
    BLOCK_MAGIC,
    REPAIR_MAGIC,
    FRAME_PREFIX_LEN,
    FRAME_TRAILER_LEN,
    RECORD_PREFIX_LEN,
    encode_block_frame,
    read_frame,
    frame_total_len,
    encode_repair_record,
    parse_repair_record_at,
    iter_repair_records,
    sha256_hex,
)

__all__ = [
    "__version__",
    "BLOCK_MAGIC",
    "REPAIR_MAGIC",
    "FRAME_PREFIX_LEN",
    "FRAME_TRAILER_LEN",
    "RECORD_PREFIX_LEN",
    "encode_block_frame",
    "read_frame",
    "frame_total_len",
    "encode_repair_record",
    "parse_repair_record_at",
    "iter_repair_records",
    "sha256_hex",
]
