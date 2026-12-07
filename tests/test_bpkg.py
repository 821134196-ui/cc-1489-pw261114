"""Unit / scenario tests for bpkg (stdlib unittest, no third-party deps)."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bpkg.format import (  # noqa: E402
    BLOCK_MAGIC, REPAIR_MAGIC, encode_block_frame, read_frame,
    encode_repair_record, iter_repair_records, frame_total_len, sha256_hex,
)
from bpkg.builder import PackageBuilder, build_from_tree  # noqa: E402
from bpkg.manifest import FileEntry, Extent, Manifest  # noqa: E402
from bpkg.overlay import RepairOverlay, RepairHashError  # noqa: E402
from bpkg.reader import PackageReader, LAYER_BASE, LAYER_EFFECTIVE  # noqa: E402
from bpkg.analyze import build_report  # noqa: E402
from bpkg.cli import main as cli_main  # noqa: E402


def fe(path: str, ids: list[str], payloads: dict[str, bytes]) -> FileEntry:
    extents, cursor = [], 0
    for bid in ids:
        n = len(payloads[bid])
        extents.append(Extent(block=bid, file_offset=cursor, length=n))
        cursor += n
    data = b"".join(payloads[b] for b in ids)
    return FileEntry(path=path, size=len(data), sha256=sha256_hex(data),
                     extents=extents)


class FrameCodecTests(unittest.TestCase):
    def test_roundtrip(self):
        payload = b"hello-block-" * 40
        frame = encode_block_frame("blk-x", payload)
        self.assertTrue(frame.startswith(BLOCK_MAGIC))
        fr = read_frame(frame, 0)
        self.assertTrue(fr.complete and fr.crc_ok and fr.payload_digest_ok)
        self.assertEqual(fr.block_id, "blk-x")
        self.assertEqual(fr.payload, payload)
        self.assertEqual(fr.total_len, frame_total_len("blk-x", len(payload)))

    def test_garbage_and_partial(self):
        self.assertIsNone(read_frame(b"not-a-frame-at-all" * 3, 0))
        frame = encode_block_frame("abc", b"x" * 100)
        # cut inside the payload -> incomplete, id still decodes
        fr = read_frame(frame[:40], 0)
        self.assertTrue(fr.is_frame_start and not fr.complete)
        self.assertEqual(fr.block_id, "abc")
        self.assertIn("truncated", fr.reason)

    def test_flip_detected_by_digest(self):
        frame = bytearray(encode_block_frame("blk-y", b"z" * 64))
        # payload starts at 14 + len("blk-y")=5 -> 19
        frame[19 + 3] ^= 0xFF
        fr = read_frame(bytes(frame), 0)
        self.assertTrue(fr.complete)
        self.assertFalse(fr.payload_digest_ok)
        self.assertFalse(fr.crc_ok)


class OverlayTests(unittest.TestCase):
    def test_append_latest_wins_and_hash_guard(self):
        with tempfile.TemporaryDirectory() as td:
            ov = RepairOverlay(td)
            good = b"repair-payload" * 10
            rec1 = ov.append("blk-1", good, expected_sha256=sha256_hex(good))
            self.assertEqual(rec1.seq, 0)
            bad = b"different"
            with self.assertRaises(RepairHashError):
                ov.append("blk-1", bad, expected_sha256=sha256_hex(good))
            # second valid repair (new version of the repair) wins
            good2 = good + b"v2"
            rec2 = ov.append("blk-1", good2, expected_sha256=sha256_hex(good2))
            self.assertEqual(rec2.seq, 1)
            latest = ov.latest_by_block()
            self.assertEqual(latest["blk-1"].payload, good2)
            records, warnings = iter_repair_records(ov.path.read_bytes())
            self.assertEqual(len(records), 2)
            self.assertEqual(warnings, [])

    def test_trailing_partial_record_warns(self):
        with tempfile.TemporaryDirectory() as td:
            ov = RepairOverlay(td)
            ov.append("blk-1", b"abc", expected_sha256=sha256_hex(b"abc"))
            with ov.path.open("ab") as fh:
                fh.write(REPAIR_MAGIC + b"\x00\x00")  # torn append
            state = ov.read_state()
            self.assertEqual(len(state.records), 1)
            self.assertTrue(any("truncated" in w for w in state.warnings))


class ScenarioTests(unittest.TestCase):
    """Small end-to-end version of the sample: shared bad block + shift +
    truncation, then overlay repair."""

    def _build_damaged_pkg(self, root: Path) -> Path:
        pkg = root / "pkg"
        P = {
            "shared-0": b"SHARED-ZERO-" * 30,
            "shared-1": b"SHARED-ONE-" * 30,
            "shared-2": b"SHARED-TWO-" * 30,
            "v1-only": b"V1-ONLY-CONTENT" * 20,
            "v2-only": b"V2-ONLY-CONTENT" * 20,
            "tail-1": b"TAIL-ONE-" * 20,
            "tail-2": b"TAIL-TWO-" * 20,
        }
        order = ["shared-0", "shared-1", "shared-2", "v1-only",
                 "v2-only", "tail-1", "tail-2"]
        with PackageBuilder(pkg, package="scenario", block_size=256) as b:
            for bid in order:
                b.add_block(bid, P[bid])
            b.add_archive("a1", "set", "v1", [
                fe("shared.dat", ["shared-0", "shared-1", "shared-2"], P),
                fe("only.txt", ["v1-only"], P),
            ])
            b.add_archive("a2", "set", "v2", [
                fe("shared.dat", ["shared-0", "shared-1", "shared-2"], P),
                fe("only.txt", ["v2-only"], P),
                fe("tail.txt", ["tail-1", "tail-2"], P),
            ])
            m = b.finalize()

        pack = bytearray((pkg / "pack.bin").read_bytes())
        # corrupt shared-1 payload (affects both archives)
        e = m.blocks["shared-1"]
        pstart = e.offset + 14 + len("shared-1")
        pack[pstart + 5] ^= 0x0F
        # insert junk after shared-0 frame -> offsets drift
        e0 = m.blocks["shared-0"]
        at = e0.offset + frame_total_len("shared-0", e0.length)
        pack[at:at] = b"JUNK-MISALIGN-" * 4  # 56 bytes, no magic
        # truncate 30 bytes into tail-1 frame (full header+id survive, body
        # cut); tail-2 frame is removed entirely
        e_t1 = m.blocks["tail-1"]
        cut = e_t1.offset + 56 + 30
        del pack[cut:]
        (pkg / "pack.bin").write_bytes(bytes(pack))
        return pkg

    def test_damage_classification_and_partial_ranges(self):
        with tempfile.TemporaryDirectory() as td:
            pkg = self._build_damaged_pkg(Path(td))
            report = build_report(pkg)  # no overlay yet
            states = {b.id: b.base_state for b in report.blocks}
            self.assertEqual(states["shared-0"], "ok-index")
            self.assertEqual(states["shared-1"], "corrupt")
            self.assertEqual(states["shared-2"], "ok-scan")  # drifted, rescanned
            self.assertEqual(states["tail-1"], "truncated")
            self.assertEqual(states["tail-2"], "missing")

            status = {a.id: a.status_base for a in report.archives}
            # a1: shared.dat has a bad middle block -> partial; only.txt ok
            self.assertEqual(status["a1"], "partial")
            # a2 additionally loses tail -> still partial (shared + tail gaps)
            self.assertEqual(status["a2"], "partial")

            with PackageReader(pkg) as r:
                shared = r.read_file("a1", "shared.dat", LAYER_BASE)
                # payload lengths: shared-0 "SHARED-ZERO-" 12B*30=360;
                # shared-1/2 "SHARED-ONE-/TWO-" 11B*30=330 each
                self.assertEqual([(x.start, x.end) for x in shared.ranges],
                                 [(0, 360), (690, 1020)])
                self.assertEqual([(g.start, g.end) for g in shared.gaps],
                                 [(360, 690)])
                tail = r.read_file("a2", "tail.txt", LAYER_BASE)
                self.assertEqual(tail.readable_length, 0)
                self.assertEqual(len(tail.gaps), 2)

    def test_overlay_repairs_shared_block_for_all_archives(self):
        with tempfile.TemporaryDirectory() as td:
            pkg = self._build_damaged_pkg(Path(td))
            P = {
                "shared-1": b"SHARED-ONE-" * 30,
            }
            ov = RepairOverlay(pkg)
            manifest = Manifest.load(pkg)
            ov.append("shared-1", P["shared-1"],
                      expected_sha256=manifest.blocks["shared-1"].sha256)
            report = build_report(pkg)
            status = {a.id: a.status_effective for a in report.archives}
            # shared block fixed for both; a1 fully recovered (v1-only ok)
            self.assertEqual(status["a1"], "recovered")
            # a2 still has truncated/missing tail -> partial
            self.assertEqual(status["a2"], "partial")
            with PackageReader(pkg) as r:
                f1 = r.read_file("a1", "shared.dat", LAYER_EFFECTIVE)
                self.assertTrue(f1.complete and f1.digest_matches)
                f2 = r.read_file("a2", "shared.dat", LAYER_EFFECTIVE)
                self.assertTrue(f2.complete and f2.digest_matches)
                tail = r.read_file("a2", "tail.txt", LAYER_EFFECTIVE)
                self.assertFalse(tail.complete)
                self.assertEqual(tail.readable_length, 0)


class BuildTreeAndCliTests(unittest.TestCase):
    def test_build_from_tree_dedup_and_cli_report(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            (src / "v1").mkdir(parents=True)
            (src / "v2").mkdir(parents=True)
            common = b"common-shared-chunk-" * 100
            (src / "v1" / "common.bin").write_bytes(common)
            (src / "v2" / "common.bin").write_bytes(common)  # identical -> dedup
            (src / "v1" / "only.txt").write_text("version one\n" * 50)
            pkg = root / "pkg"
            m = build_from_tree(src, pkg, block_size=256, package="cli-test")
            # identical chunks across two archives share one content block id
            common_ids = {e.block for a in m.archives for f in a.files
                          if f.path == "common.bin" for e in f.extents}
            # Each common.bin is 2200 bytes -> 9 chunks; same ids in both.
            self.assertEqual(len(m.blocks),
                             len({e.block for a in m.archives for f in a.files
                                   for e in f.extents}))
            self.assertTrue((pkg / "manifest.json").exists())
            self.assertTrue((pkg / "pack.bin").exists())

            rc = cli_main(["list", "--pkg", str(pkg)])
            self.assertEqual(rc, 0)
            rc = cli_main(["report", "--pkg", str(pkg),
                           "--md", str(root / "r.md"),
                           "--json", str(root / "r.json")])
            self.assertEqual(rc, 0)
            report = json.loads((root / "r.json").read_text())
            self.assertEqual({a["id"] for a in report["archives"]}, {"v1", "v2"})
            self.assertTrue((root / "r.md").read_text(encoding="utf-8").startswith("# "))

            # read back via CLI to stdout file
            out = root / "common.out"
            rc = cli_main(["read", "--pkg", str(pkg), "--archive", "v1",
                           "--path", "common.bin", "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(out.read_bytes(), common)


if __name__ == "__main__":
    unittest.main(verbosity=2)
