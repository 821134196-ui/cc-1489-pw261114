"""Command line interface for bpkg.

Examples
--------
Create a package from a tree (first-level dirs = archive versions)::

    python -m bpkg.cli build --src ./backups --pkg ./pkg --block-size 4096

Inspect / locate blocks::

    python -m bpkg.cli list   --pkg ./sample-pkg
    python -m bpkg.cli blocks --pkg ./sample-pkg [--bad]

Append a pointwise repair (only the bad block payload)::

    python -m bpkg.cli repair --pkg ./sample-pkg --block shared-base-3 \\
        --payload ./repair-src/shared-base-3.bin

Read a versioned file through the repair overlay::

    python -m bpkg.cli read --pkg ./sample-pkg --archive arch-2026-12-07 \\
        --path logs/week-49.log --allow-partial --out /tmp/week-49.log

Generate the assessment report::

    python -m bpkg.cli report --pkg ./sample-pkg \\
        --md ./sample-pkg/REPORT.md --json ./sample-pkg/report.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .manifest import Manifest
from .overlay import RepairOverlay, RepairHashError
from .reader import PackageReader, IncompleteFileError, LAYER_BASE, LAYER_EFFECTIVE
from .analyze import build_report, _status_cn, STATE_LABELS
from .builder import build_from_tree


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass


def _load(pkg: str) -> Manifest:
    return Manifest.load(pkg)


# ------------------------------------------------------------------ build
def cmd_build(args: argparse.Namespace) -> int:
    manifest = build_from_tree(args.src, args.pkg, block_size=args.block_size,
                               package=args.name or Path(args.pkg).name)
    print(f"built package at {args.pkg}")
    print(f"  blocks: {len(manifest.blocks)}")
    print(f"  archives: {len(manifest.archives)}")
    for a in manifest.archives:
        nfiles = len(a.files)
        nblocks = sum(len(f.extents) for f in a.files)
        print(f"  - {a.id} ({a.version}): {nfiles} files, {nblocks} extents")
    return 0


# ------------------------------------------------------------------ list
def cmd_list(args: argparse.Namespace) -> int:
    m = _load(args.pkg)
    print(f"package: {m.package}  (format {m.format}, block_size={m.block_size})")
    print(f"manifest: {Path(args.pkg) / 'manifest.json'}")
    print(f"blocks: {len(m.blocks)}; archives/versions: {len(m.archives)}")
    for a in m.archives:
        print(f"\n[{a.id}] name={a.name} version={a.version} "
              f"created={a.created_at}")
        for f in a.files:
            print(f"  {f.path}  size={f.size}  extents={len(f.extents)}  "
                  f"sha256={f.sha256[:24]}…")
    return 0


# ----------------------------------------------------------------- blocks
def cmd_blocks(args: argparse.Namespace) -> int:
    m = _load(args.pkg)
    with PackageReader(args.pkg, manifest=m) as reader:
        rows = []
        for bid, entry in m.blocks.items():
            base = reader.locator.locate_base(bid)
            eff = reader.resolve(bid, LAYER_EFFECTIVE)
            if args.bad and base.state in ("ok-index", "ok-scan") and \
                    eff.state not in ("repaired",):
                continue
            users = m.used_by(bid)
            rows.append((bid, entry, base, eff, users))
    print(f"{'block':<18} {'len':>5} {'manifestOff':>11} {'actualOff':>10}  "
          f"{'base':<12} {'effective':<12} used-by")
    for bid, entry, base, eff, users in rows:
        off = str(base.offset) if base.offset is not None else "-"
        used = ",".join(a for a, _ in users) or "-"
        print(f"{bid:<18} {entry.length:>5} {entry.offset:>11} {off:>10}  "
              f"{base.state:<12} {eff.state:<12} {used}")
    if args.json:
        payload = []
        for bid, entry, base, eff, users in rows:
            payload.append({
                "block": bid, "length": entry.length,
                "manifest_offset": entry.offset,
                "actual_offset": base.offset,
                "base_state": base.state, "base_detail": base.detail,
                "effective_state": eff.state, "effective_detail": eff.detail,
                "used_by": [{"archive": a, "path": p} for a, p in users],
            })
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


# ----------------------------------------------------------------- verify
def cmd_verify(args: argparse.Namespace) -> int:
    report = build_report(args.pkg)
    print(f"verify package: {report.package_dir}")
    print("base layer counts:      "
          + ", ".join(f"{k}={v}" for k, v in sorted(report.block_counts_base.items())))
    print("effective layer counts: "
          + ", ".join(f"{k}={v}" for k, v in sorted(report.block_counts_effective.items())))
    rc = 0
    for a in report.archives:
        print(f"  {a.id:<20} base={_status_cn(a.status_base):<6} "
              f"effective={_status_cn(a.status_effective)}")
        if a.status_effective != "recovered":
            rc = 2
    if report.overlay_warnings or report.manifest_warnings:
        rc = 2
        for w in report.overlay_warnings + report.manifest_warnings:
            print(f"  warning: {w}")
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print("OK: all archives fully recovered through effective layer"
              if rc == 0 else "ATTENTION: some archives are partial/unrecoverable")
    return rc


# ------------------------------------------------------------------- read
def cmd_read(args: argparse.Namespace) -> int:
    m = _load(args.pkg)
    arch = m.find_archive(archive_id=args.archive, name=args.name,
                          version=args.version)
    layer = LAYER_BASE if args.layer == "base" else LAYER_EFFECTIVE
    with PackageReader(args.pkg, manifest=m) as reader:
        fr = reader.read_file(arch, args.path, layer)
        if fr.complete:
            data = bytes(fr.layout)  # type: ignore[arg-type]
            if args.out:
                Path(args.out).write_bytes(data)
                print(f"wrote {len(data)} bytes to {args.out} "
                      f"sha256={fr.digest}")
            else:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
                if not args.out:
                    print(f"\n# sha256={fr.digest} "
                          f"matches={fr.digest_matches}", file=sys.stderr)
            return 0
        # incomplete
        print(f"file {arch.id}/{args.path} is incomplete on {layer} layer: "
              f"{fr.readable_length}/{fr.size} readable", file=sys.stderr)
        for r in fr.ranges:
            print(f"  readable [{r.start}, {r.end}) len={r.length} "
                  f"block={r.block_id} state={r.state}", file=sys.stderr)
        for g in fr.gaps:
            print(f"  gap      [{g.start}, {g.end}) len={g.length} "
                  f"block={g.block_id} state={g.state}", file=sys.stderr)
        if args.allow_partial:
            out = Path(args.out or f"{args.path}.partial")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(bytes(fr.layout))  # type: ignore[arg-type]
            print(f"wrote layout-filled partial ({fr.size} bytes, gaps zeroed) "
                  f"to {out}; readable-sha256={fr.readable_sha}", file=sys.stderr)
            return 3
        return 3


# ---------------------------------------------------------------- extract
def cmd_extract(args: argparse.Namespace) -> int:
    m = _load(args.pkg)
    arch = m.find_archive(archive_id=args.archive, name=args.name,
                          version=args.version)
    out_root = Path(args.out)
    out_root.mkdir(parents=True, exist_ok=True)
    rc = 0
    with PackageReader(args.pkg, manifest=m) as reader:
        for f in arch.files:
            target = out_root / f.path
            fr = reader.extract_file(arch.id, f.path, target)
            if fr.complete and fr.digest_matches:
                print(f"OK   {f.path} ({f.size}B) sha256={fr.digest}")
            elif fr.complete:
                print(f"BAD  {f.path}: reconstructed digest mismatch", file=sys.stderr)
                rc = 3
            else:
                print(f"PART {f.path}: {fr.readable_length}/{f.size} readable "
                      f"-> {target} (gaps zeroed; ranges in report)", file=sys.stderr)
                rc = 3
    return rc


# ----------------------------------------------------------------- repair
def cmd_repair(args: argparse.Namespace) -> int:
    m = _load(args.pkg)
    if args.block not in m.blocks:
        print(f"unknown block id: {args.block}", file=sys.stderr)
        return 2
    payload = Path(args.payload).read_bytes()
    expected = m.blocks[args.block].sha256
    overlay = RepairOverlay(args.pkg)
    try:
        rec = overlay.append(args.block, payload, expected_sha256=expected,
                             note=args.note or "")
    except RepairHashError as exc:
        print(f"repair refused: {exc}", file=sys.stderr)
        return 2
    print(f"appended repair record seq={rec.seq} at offset={rec.offset} "
          f"block={rec.block_id} payload={len(rec.payload)}B "
          f"sha256={rec.payload_sha256}")
    print(f"journal: {overlay.path} ({overlay.size_bytes()} bytes, append-only)")
    return 0


def cmd_repair_log(args: argparse.Namespace) -> int:
    overlay = RepairOverlay(args.pkg)
    state = overlay.read_state()
    if not state.records:
        print("repair.log empty or absent")
    for rec in state.records:
        print(f"seq={rec.seq:<3} off={rec.offset:<7} block={rec.block_id:<18} "
              f"len={len(rec.payload):<5} sha256={rec.payload_sha256[:24]}… "
              f"crc_ok={rec.crc_ok}")
    for w in state.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 0


# ----------------------------------------------------------------- report
def cmd_report(args: argparse.Namespace) -> int:
    corruption = None
    cpath = Path(args.pkg) / "corruption.json"
    if cpath.exists():
        corruption = json.loads(cpath.read_text(encoding="utf-8"))
    report = build_report(args.pkg, corruption=corruption)
    md = report.render_markdown()
    if args.md:
        Path(args.md).write_text(md, encoding="utf-8")
        print(f"markdown report: {args.md}")
    if args.json:
        report.write_json(args.json)
        print(f"json report:     {args.json}")
    if not args.md and not args.json:
        print(md)
    # Compact stdout summary.
    print("\n== summary ==")
    for a in report.archives:
        print(f"{a.id:<20} base={_status_cn(a.status_base):<6} "
              f"effective={_status_cn(a.status_effective)}")
    return 0


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bpkg", description="Pointwise backup-package manager: block "
        "location, append-only repair overlay, versioned reads.")
    p.add_argument("--version", action="version", version=f"bpkg {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("build", help="build a package from a directory tree")
    sp.add_argument("--src", required=True)
    sp.add_argument("--pkg", required=True)
    sp.add_argument("--block-size", type=int, default=4096)
    sp.add_argument("--name", default=None)
    sp.set_defaults(func=cmd_build)

    sp = sub.add_parser("list", help="list archives/versions and files")
    sp.add_argument("--pkg", required=True)
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("blocks", help="locate blocks and show their states")
    sp.add_argument("--pkg", required=True)
    sp.add_argument("--bad", action="store_true", help="only non-ok base blocks")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_blocks)

    sp = sub.add_parser("verify", help="assess block/archive health")
    sp.add_argument("--pkg", required=True)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("read", help="read one file from an archive version")
    sp.add_argument("--pkg", required=True)
    sel = sp.add_argument_group("archive selection")
    sel.add_argument("--archive", default=None, help="archive id")
    sel.add_argument("--name", default=None)
    sel.add_argument("--version", default=None)
    sp.add_argument("--path", required=True)
    sp.add_argument("--layer", choices=[LAYER_BASE, LAYER_EFFECTIVE],
                    default=LAYER_EFFECTIVE)
    sp.add_argument("--out", default=None)
    sp.add_argument("--allow-partial", action="store_true")
    sp.set_defaults(func=cmd_read)

    sp = sub.add_parser("extract", help="extract all files of one archive")
    sp.add_argument("--pkg", required=True)
    sp.add_argument("--archive", default=None)
    sp.add_argument("--name", default=None)
    sp.add_argument("--version", default=None)
    sp.add_argument("--out", required=True)
    sp.set_defaults(func=cmd_extract)

    sp = sub.add_parser("repair", help="append a pointwise block repair record")
    sp.add_argument("--pkg", required=True)
    sp.add_argument("--block", required=True)
    sp.add_argument("--payload", required=True, help="good block payload file")
    sp.add_argument("--note", default="")
    sp.set_defaults(func=cmd_repair)

    sp = sub.add_parser("repair-log", help="dump append-only repair records")
    sp.add_argument("--pkg", required=True)
    sp.set_defaults(func=cmd_repair_log)

    sp = sub.add_parser("report", help="generate markdown/json assessment report")
    sp.add_argument("--pkg", required=True)
    sp.add_argument("--md", default=None)
    sp.add_argument("--json", default=None)
    sp.set_defaults(func=cmd_report)
    return p


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (KeyError, FileNotFoundError, RepairHashError, IncompleteFileError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
