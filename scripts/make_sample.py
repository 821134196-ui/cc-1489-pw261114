#!/usr/bin/env python3
"""Generate the canonical bpkg demonstration sample.

Scenario
--------
A package ``sample-pkg/`` is built from four versioned archives that share
blocks (``shared/base.txt`` is identical across three archives;
``config/settings.json`` is shared by two).  Then the media is damaged in
three realistic ways:

1. **bit rot** — one payload byte of the *shared* block ``shared-base-3`` is
   flipped (this one block is referenced by all three older archives), and
   one payload byte of the archive-private block ``v2-log-2`` is flipped
   (affects only ``arch-2026-12-01``);
2. **misalignment** — a 64-byte junk shim is inserted after
   ``shared-base-1``'s frame, so every manifest offset after that point is
   stale and blocks must be relocated by magic/id resync;
3. **truncation** — ``pack.bin`` is cut 32 bytes into the ``v3-log-4`` frame
   (the stub keeps its header and block id), removing the rest of that frame,
   ``v3-log-5`` and all three ``v4-only-*`` frames (the whole newest archive
   ``arch-2026-12-08``).

The script then appends *pointwise* repair records for the two corrupt blocks
whose good payloads exist on a separate repair source
(``repair-src/*.bin``), runs the full analysis and writes
``sample-pkg/REPORT.md`` + ``sample-pkg/report.json``.

Everything is deterministic and idempotent: the generated directories are
removed and rebuilt.  Run from anywhere::

    python3 /workspace/scripts/make_sample.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bpkg.builder import PackageBuilder  # noqa: E402
from bpkg.format import (  # noqa: E402
    BLOCK_MAGIC, FRAME_PREFIX_LEN, frame_total_len, sha256_hex,
)
from bpkg.manifest import FileEntry, Extent  # noqa: E402
from bpkg.analyze import build_report  # noqa: E402
from bpkg.reader import PackageReader, LAYER_EFFECTIVE  # noqa: E402

PKG = ROOT / "sample-pkg"
SRC = ROOT / "repair-src"
BLOCK = 512
CREATED = "2026-12-07T09:00:00Z"

# ----------------------------------------------------------------- content
PAYLOADS: dict[str, bytes] = {}


def make_payload(bid: str, tag: str, length: int = BLOCK) -> bytes:
    """Deterministic ASCII block payload of exactly ``length`` bytes."""
    parts = [f"BPKG-SAMPLE block={bid} tag={tag} target_len={length}\n".encode("ascii")]
    i = 0
    while sum(len(p) for p in parts) < length:
        line = (f"  {bid} row={i:05d} code={(i * 2654435761) & 0xFFFFFFFF:08x} "
                f"pattern={'Ab09' * 8}\n").encode("ascii")
        parts.append(line)
        i += 1
    return b"".join(parts)[:length]


def reg(bid: str, tag: str, length: int = BLOCK) -> None:
    PAYLOADS[bid] = make_payload(bid, tag, length)


def build_plan() -> None:
    for i in range(6):
        reg(f"shared-base-{i}", "shared/base.txt")
    for i in range(4):
        reg(f"v1-log-{i}", "logs/week-47.log")
    reg("cfg-settings-0", "config/settings.json", 384)          # shared v2+v3
    for i in range(5):
        reg(f"v2-log-{i}", "logs/week-48.log")
    for i in range(5):
        reg(f"v3-log-{i}", "logs/week-49.log")
    reg("v3-log-5", "logs/week-49.log", 256)
    for i in range(3):
        reg(f"v4-only-{i}", "data/only-here.bin")


# Physical frame order = append order in pack.bin.
ORDER: list[str] = (
    [f"shared-base-{i}" for i in range(6)]
    + [f"v1-log-{i}" for i in range(4)]
    + ["cfg-settings-0"]
    + [f"v2-log-{i}" for i in range(5)]
    + [f"v3-log-{i}" for i in range(6)]
    + [f"v4-only-{i}" for i in range(3)]
)


def file_entry(path: str, block_ids: list[str]) -> FileEntry:
    extents: list[Extent] = []
    cursor = 0
    for bid in block_ids:
        length = len(PAYLOADS[bid])
        extents.append(Extent(block=bid, file_offset=cursor, length=length))
        cursor += length
    data = b"".join(PAYLOADS[b] for b in block_ids)
    return FileEntry(path=path, size=len(data), sha256=sha256_hex(data),
                     extents=extents)


def archive_plan() -> list[tuple[str, str, str, list[FileEntry]]]:
    shared = [f"shared-base-{i}" for i in range(6)]
    return [
        ("arch-2026-11-20", "sample-backup", "2026-11-20", [
            file_entry("shared/base.txt", shared),
            file_entry("logs/week-47.log", [f"v1-log-{i}" for i in range(4)]),
        ]),
        ("arch-2026-12-01", "sample-backup", "2026-12-01", [
            file_entry("shared/base.txt", shared),
            file_entry("config/settings.json", ["cfg-settings-0"]),
            file_entry("logs/week-48.log", [f"v2-log-{i}" for i in range(5)]),
        ]),
        ("arch-2026-12-07", "sample-backup", "2026-12-07", [
            file_entry("shared/base.txt", shared),
            file_entry("config/settings.json", ["cfg-settings-0"]),
            file_entry("logs/week-49.log", [f"v3-log-{i}" for i in range(6)]),
        ]),
        ("arch-2026-12-08", "sample-backup", "2026-12-08", [
            file_entry("data/only-here.bin", [f"v4-only-{i}" for i in range(3)]),
        ]),
    ]


# ----------------------------------------------------------------- steps
def clean() -> None:
    for d in (PKG, SRC):
        if d.exists():
            shutil.rmtree(d)
    PKG.mkdir(parents=True)


def build_package():
    with PackageBuilder(PKG, package="pointwise-delivery-sample",
                        block_size=BLOCK, created_at=CREATED) as b:
        for bid in ORDER:
            b.add_block(bid, PAYLOADS[bid])
        for aid, name, ver, files in archive_plan():
            b.add_archive(aid, name, ver, files, created_at=CREATED)
        manifest = b.finalize()
    return manifest


def healthy_self_check() -> None:
    with PackageReader(PKG) as r:
        for arch in r.manifest.archives:
            for f in arch.files:
                fr = r.read_file(arch.id, f.path, LAYER_EFFECTIVE)
                assert fr.complete and fr.digest_matches, (
                    f"healthy package not readable: {arch.id}/{f.path}")
    print("[1/6] healthy package built and all 10 files verify against manifest")


def corrupt(manifest) -> dict:
    pack_path = PKG / "pack.bin"
    raw = bytearray(pack_path.read_bytes())

    def span(bid: str) -> tuple[int, int]:
        e = manifest.blocks[bid]
        return e.offset, frame_total_len(bid, e.length)

    # (1) bit flips, done at original coordinates before the insertion shifts
    #     later offsets.  shared-base-3 is shared by archives 1..3; v2-log-2
    #     is private to arch-2026-12-01.
    flip_specs = [
        ("shared-base-3", 77, 0x5A,
         ["arch-2026-11-20", "arch-2026-12-01", "arch-2026-12-07"]),
        ("v2-log-2", 123, 0x3C,
         ["arch-2026-12-01"]),
    ]
    bit_flips = []
    for bid, payload_off, mask, affects in flip_specs:
        off, _ = span(bid)
        payload_start = off + FRAME_PREFIX_LEN + len(bid.encode("ascii"))
        old_flip_offset = payload_start + payload_off
        raw[old_flip_offset] ^= mask
        bit_flips.append({
            "block": bid, "payload_byte_offset": payload_off,
            "xor_mask": f"0x{mask:02X}",
            "final_file_offset": old_flip_offset,  # corrected after insertion
            "affects_archives": affects,
        })

    # (2) insert misalignment shim right after shared-base-1 frame
    junk_len = 64
    junk = (b"<<<MISALIGN-SHIM inserted-by-corruptor>>>" * 3)[:junk_len]
    assert BLOCK_MAGIC not in junk
    ins_off, ins_len = span("shared-base-1")
    insert_at = ins_off + ins_len
    raw[insert_at:insert_at] = junk
    # The shim is before every flipped frame, so their final offsets shift.
    for rec, (bid, payload_off, _mask, _affects) in zip(bit_flips, flip_specs):
        off, _ = span(bid)
        payload_start = off + FRAME_PREFIX_LEN + len(bid.encode("ascii"))
        rec["final_file_offset"] = payload_start + payload_off + junk_len

    # (3) truncate 32 bytes into the v3-log-4 frame (full header + id survive
    #     in the stub, so the locator names it as truncated; later frames vanish)
    cut_into = 32
    o3, l3 = span("v3-log-3")
    cut = o3 + l3 + junk_len + cut_into
    assert 0 < cut < len(raw)
    removed = len(raw) - cut
    del raw[cut:]
    pack_path.write_bytes(bytes(raw))

    corruption = {
        "summary": "truncation + misalignment + two bit flips (one shared block)",
        "bit_flips": bit_flips,
        "misalignment": {
            "insert_after_block": "shared-base-1",
            "insert_offset_final": insert_at,
            "junk_length": junk_len,
            "junk_hex": junk.hex(),
            "effect": "manifest offsets for every later frame are stale by "
                      f"{junk_len} bytes; locator resyncs via magic+id scan",
        },
        "truncation": {
            "cut_offset_final": cut,
            "bytes_removed": removed,
            "cut_enters_block": "v3-log-4",
            "cut_into_frame_bytes": cut_into,
            "blocks_lost_or_partial": [f"v3-log-4 ({cut_into}-byte frame stub)",
                                       "v3-log-5", "v4-only-0",
                                       "v4-only-1", "v4-only-2"],
        },
        "manifest_untouched": True,
    }
    (PKG / "corruption.json").write_text(
        json.dumps(corruption, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    flip_desc = ", ".join(f"{r['block']}@payload+{r['payload_byte_offset']}"
                          for r in bit_flips)
    print(f"[2/6] corruption injected: flips {flip_desc}; "
          f"+{junk_len}B shim @{insert_at}; truncate @{cut} "
          f"(-{removed}B)")
    return corruption


def snapshot_before_repair(corruption: dict) -> None:
    report = build_report(PKG, generated_at="2026-12-07T10:00:00Z",
                          corruption=corruption)
    report.write_json(PKG / "report-before-repair.json")
    print("[3/6] pre-repair assessment written -> report-before-repair.json")
    for a in report.archives:
        print(f"      before repair {a.id:<20} {a.status_base}")


def append_repairs() -> None:
    SRC.mkdir(parents=True, exist_ok=True)
    repairs = [("shared-base-3", "restored from separate good media (shared base)"),
               ("v2-log-2", "restored from separate good media (week-48 log)")]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"]
                                     if env.get("PYTHONPATH") else "")
    for bid, note in repairs:
        payload = PAYLOADS[bid]
        src_file = SRC / f"{bid}.bin"
        src_file.write_bytes(payload)
        p = subprocess.run(
            [sys.executable, "-m", "bpkg.cli", "repair",
             "--pkg", str(PKG), "--block", bid,
             "--payload", str(src_file), "--note", note],
            cwd=str(ROOT), env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"repair CLI failed for {bid}:\n{p.stderr}\n{p.stdout}")
        print(f"[4/6] repair appended via CLI: {bid} ({len(payload)}B) -> "
              f"repair.log")
        for line in p.stdout.strip().splitlines():
            print(f"        {line}")


def write_final_report(corruption: dict):
    report = build_report(PKG, generated_at="2026-12-07T11:00:00Z",
                          corruption=corruption)
    (PKG / "REPORT.md").write_text(report.render_markdown(), encoding="utf-8")
    report.write_json(PKG / "report.json")
    print("[5/6] final report written -> sample-pkg/REPORT.md, report.json")
    return report


def self_validate(report) -> None:
    status = {a.id: a.status_effective for a in report.archives}
    expected_status = {
        "arch-2026-11-20": "recovered",
        "arch-2026-12-01": "recovered",
        "arch-2026-12-07": "partial",
        "arch-2026-12-08": "unrecoverable",
    }
    assert status == expected_status, f"status mismatch: {status}"

    with PackageReader(PKG) as r:
        v3 = r.read_file("arch-2026-12-07", "logs/week-49.log", LAYER_EFFECTIVE)
        assert [(x.start, x.end) for x in v3.ranges] == [(0, 2048)], \
            [(x.start, x.end) for x in v3.ranges]
        assert v3.readable_length == 2048
        # Recovered files must reproduce the manifest digests exactly.
        for aid, paths in [
            ("arch-2026-11-20", ["shared/base.txt", "logs/week-47.log"]),
            ("arch-2026-12-01", ["shared/base.txt", "config/settings.json",
                                 "logs/week-48.log"]),
            ("arch-2026-12-07", ["shared/base.txt", "config/settings.json"]),
        ]:
            for path in paths:
                fr = r.read_file(aid, path, LAYER_EFFECTIVE)
                assert fr.complete and fr.digest_matches, f"{aid}/{path}"
    print("[6/6] self-validation passed: statuses, partial range [0,2048), "
          "and all repaired digests match manifest")


def print_summary(report) -> None:
    print("\n" + "=" * 72)
    print("样本结果摘要")
    print("=" * 72)
    for a in report.archives:
        print(f"\n归档 {a.id}（{a.name} 版本 {a.version}）: "
              f"修复后状态 = {a.status_effective}")
        for f in a.files:
            eff = f.effective
            if eff.get("complete"):
                print(f"  [完整] {f.path} {f.size}B")
                print(f"         sha256={eff['digest_sha256']}")
            else:
                rng = ", ".join(f"[{r['start']},{r['end']})" for r in eff["ranges"]) or "无"
                print(f"  [部分] {f.path} {f.size}B 可读 {eff['readable_length']}B "
                      f"范围={rng}")
                print(f"         readable-sha256={eff.get('readable_sha256')}")
                for g in eff["gaps"]:
                    print(f"         缺口 [{g['start']},{g['end']}) "
                          f"块={g['block']} 状态={g['state']}")
    print("\n无法恢复归档:",
          [a.id for a in report.archives if a.status_effective == "unrecoverable"])
    print(f"修复日志: {report.repair_log_bytes}B / {report.repair_records} 条记录; "
          f"追加修复载荷 {report.repair_block_bytes}B; "
          f"原始整包隐含 {report.pack_bytes_original_implied}B")
    print(f"报告: {PKG / 'REPORT.md'}")


def main() -> int:
    clean()
    build_plan()
    manifest = build_package()
    healthy_self_check()
    corruption = corrupt(manifest)
    snapshot_before_repair(corruption)
    append_repairs()
    report = write_final_report(corruption)
    self_validate(report)
    print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
