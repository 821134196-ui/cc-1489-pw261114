"""Append-only repair overlay (``repair.log``).

The repair medium is *append only*: recovery tooling never rewrites the base
package and never mutates old repair records.  A repair is a framed record
containing the block id, the trusted expected digest and the replacement
payload.  If a block is repaired more than once, the newest valid record for
that block wins (repair versioning).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .format import (
    REPAIR_MAGIC,
    RepairRecord,
    encode_repair_record,
    iter_repair_records,
    sha256_hex,
)

REPAIR_NAME = "repair.log"


class RepairHashError(ValueError):
    """Replacement payload does not match the manifest's trusted block digest."""


@dataclass
class OverlayState:
    records: list[RepairRecord]
    warnings: list[str]
    path: Path

    def latest_by_block(self) -> dict[str, RepairRecord]:
        """Newest record per block id (append order => later overwrites)."""
        latest: dict[str, RepairRecord] = {}
        for rec in self.records:
            latest[rec.block_id] = rec
        return latest


class RepairOverlay:
    def __init__(self, pkg_dir: str | Path, filename: str = REPAIR_NAME):
        self.pkg_dir = Path(pkg_dir)
        self.path = self.pkg_dir / filename

    # ------------------------------------------------------------- writing
    def append(self, block_id: str, payload: bytes,
               expected_sha256: Optional[str] = None,
               note: str = "", fsync: bool = True) -> RepairRecord:
        """Append one repair record.

        ``expected_sha256`` (hex, from the external manifest) is enforced: a
        repair whose payload hashes to something else is refused, so the
        append-only medium cannot silently install wrong data.
        """
        actual = sha256_hex(payload)
        if expected_sha256 is not None and actual.lower() != expected_sha256.lower():
            raise RepairHashError(
                f"refusing repair for {block_id}: payload sha256 {actual} != "
                f"manifest expected {expected_sha256}")
        record_bytes = encode_repair_record(
            block_id, payload,
            expected_sha256=bytes.fromhex(expected_sha256) if expected_sha256
            else bytes.fromhex(actual),
            note=note,
        )
        self.pkg_dir.mkdir(parents=True, exist_ok=True)
        seq = len(self.read_state().records)
        with self.path.open("ab") as fh:
            fh.write(record_bytes)
            fh.flush()
            if fsync:
                os.fsync(fh.fileno())
        # Parse the tail back to return the canonical record.
        state = self.read_state()
        return state.records[-1] if state.records else RepairRecord(
            seq=seq, offset=0, block_id=block_id,
            expected_sha256=expected_sha256 or actual, payload=payload,
            payload_sha256=actual, crc_ok=True, note=note)

    # -------------------------------------------------------------- reading
    def exists(self) -> bool:
        return self.path.exists() and self.path.stat().st_size > 0

    def read_state(self) -> OverlayState:
        if not self.path.exists():
            return OverlayState(records=[], warnings=[], path=self.path)
        data = self.path.read_bytes()
        records, warnings = iter_repair_records(data)
        return OverlayState(records=records, warnings=warnings, path=self.path)

    def latest_by_block(self) -> dict[str, RepairRecord]:
        return self.read_state().latest_by_block()

    def size_bytes(self) -> int:
        return self.path.stat().st_size if self.path.exists() else 0
