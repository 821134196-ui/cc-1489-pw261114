"""Damage / recovery analysis and human-readable report generation.

The report evaluates every block under both layers (base media only and
base + append-only overlay) and every archive file's readable ranges, then
classifies each archive as:

* ``recovered``     — every file fully reconstructed and digest matches;
* ``partial``      — at least one file has readable bytes but gaps remain;
* ``unrecoverable``— no file has any verified readable byte.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from .manifest import Manifest
from .reader import PackageReader, FileRead, LAYER_BASE, LAYER_EFFECTIVE
from .locate import (
    BlockLocator, PackMedia, LocatedBlock,
    OK_INDEX, OK_SCAN, CORRUPT, TRUNCATED, MISSING, REPAIRED, OVERLAY_BAD,
)
from .overlay import RepairOverlay
from .builder import expected_pack_size

STATUS_RECOVERED = "recovered"
STATUS_PARTIAL = "partial"
STATUS_UNRECOVERABLE = "unrecoverable"

STATE_LABELS = {
    OK_INDEX: "完好(清单偏移直读)",
    OK_SCAN: "完好(扫描重定位)",
    CORRUPT: "坏块(摘要不符)",
    TRUNCATED: "截断(帧不完整)",
    MISSING: "缺失(介质中无帧)",
    REPAIRED: "已修复(覆盖层)",
    OVERLAY_BAD: "修复记录无效",
}


@dataclass
class BlockReport:
    id: str
    expected_sha256: str
    length: int
    manifest_offset: int
    base_state: str
    base_detail: str
    resolved_offset: Optional[int]
    located_by: Optional[str]
    effective_state: str
    effective_detail: str
    actual_sha256: Optional[str]
    used_by: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FileReport:
    path: str
    size: int
    expected_sha256: str
    base: dict
    effective: dict

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ArchiveReport:
    id: str
    name: str
    version: str
    created_at: str
    status_base: str
    status_effective: str
    files: list[FileReport] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    package_dir: str
    package: str
    generated_at: str
    block_size: int
    pack_bytes_current: int
    pack_bytes_original_implied: int
    repair_log_bytes: int
    repair_records: int
    repair_block_bytes: int
    overlay_warnings: list[str]
    manifest_warnings: list[str]
    corruption: Optional[dict]
    block_counts_base: dict[str, int]
    block_counts_effective: dict[str, int]
    blocks: list[BlockReport]
    archives: list[ArchiveReport]

    # ------------------------------------------------------------- output
    def to_dict(self) -> dict:
        return asdict(self)

    def write_json(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2)
                          + "\n", encoding="utf-8")
        return target

    def render_markdown(self) -> str:
        lines: list[str] = []
        w = lines.append
        w(f"# 备份包恢复评估报告 — {self.package}")
        w("")
        w(f"- 包目录：`{self.package_dir}`")
        w(f"- 生成时间（UTC）：{self.generated_at}")
        w(f"- 块大小（清单声明）：{self.block_size} 字节")
        w(f"- 块总数：{len(self.blocks)}；归档/版本数：{len(self.archives)}")
        w(f"- `pack.bin` 当前大小：{self.pack_bytes_current} 字节；"
          f"清单布局隐含的原始大小：{self.pack_bytes_original_implied} 字节")
        if self.repair_log_bytes:
            ratio = (self.repair_block_bytes / self.pack_bytes_original_implied
                     if self.pack_bytes_original_implied else 0)
            w(f"- 修复介质 `repair.log`：{self.repair_log_bytes} 字节、"
              f"{self.repair_records} 条记录；覆盖的坏块载荷合计 "
              f"{self.repair_block_bytes} 字节 "
              f"（仅为整包的 {ratio:.1%}，未重写 pack.bin）")
        else:
            w("- 修复介质 `repair.log`：不存在（尚未追加修复记录）")
        if self.corruption:
            w("")
            w("## 0. 样本损坏注入")
            w("")
            w("```json")
            w(json.dumps(self.corruption, ensure_ascii=False, indent=2))
            w("```")
        if self.manifest_warnings:
            w("")
            w("> 清单一致性警告：")
            for warn in self.manifest_warnings:
                w(f"> - {warn}")
        if self.overlay_warnings:
            w("")
            w("> 修复日志警告：")
            for warn in self.overlay_warnings:
                w(f"> - {warn}")

        # ---- block table
        w("")
        w("## 1. 块定位与完整性（基准层 / 覆盖层生效层）")
        w("")
        w("| 块 ID | 长度 | 清单偏移 | 实际帧偏移 | 定位方式 | 基准层状态 | 生效层状态 | 被哪些归档文件引用 |")
        w("|---|---:|---:|---:|---|---|---|---|")
        for b in self.blocks:
            users = "<br>".join(f"`{u['archive']}`:{u['path']}" for u in b.used_by) or "—"
            w("| " + " | ".join([
                f"`{b.id}`", str(b.length), str(b.manifest_offset),
                str(b.resolved_offset if b.resolved_offset is not None else "—"),
                b.located_by or "—",
                STATE_LABELS.get(b.base_state, b.base_state),
                STATE_LABELS.get(b.effective_state, b.effective_state),
                users,
            ]) + " |")

        # ---- archive summary
        w("")
        w("## 2. 归档恢复状态总览")
        w("")
        w("| 归档 ID | 名称 | 版本 | 仅基包评估 | 追加修复后 | 文件数 |")
        w("|---|---|---|---|---|---:|")
        for a in self.archives:
            w(f"| `{a.id}` | {a.name} | {a.version} | "
              f"{_status_cn(a.status_base)} | **{_status_cn(a.status_effective)}** | "
              f"{len(a.files)} |")

        # ---- per archive detail
        w("")
        w("## 3. 文件级范围与摘要")
        for a in self.archives:
            w("")
            w(f"### 归档 `{a.id}`（{a.name} / 版本 {a.version}）— "
              f"修复后状态：**{_status_cn(a.status_effective)}**")
            w("")
            for fr in a.files:
                eff = fr.effective
                base = fr.base
                w(f"#### `{fr.path}`（{fr.size} 字节）")
                w("")
                w(f"- 清单期望 SHA-256：`{fr.expected_sha256}`")
                if eff.get("complete"):
                    match = "✅ 与清单一致" if eff.get("digest_matches_manifest") else "❌ 不一致"
                    w(f"- 修复后重组 SHA-256：`{eff['digest_sha256']}` {match}")
                else:
                    w(f"- 修复后仍不完整：可读 {eff['readable_length']}/{fr.size} 字节；"
                      + (f"可读字节拼接 SHA-256：`{eff.get('readable_sha256')}`"
                         if eff.get("readable_sha256") else "无任何可读字节"))
                w("")
                w("**仅基包（损坏现状）可读区间：**")
                w(_format_ranges(base.get("ranges", []), base.get("gaps", [])))
                w("")
                if eff.get("complete"):
                    w(f"**叠加修复覆盖层后：** 全部 {fr.size} 字节均由已验证块提供，"
                      f"重组摘要与清单一致（见上）。")
                else:
                    w("**叠加修复覆盖层后可读区间：**")
                    w(_format_ranges(eff.get("ranges", []), eff.get("gaps", [])))
                w("")

        # ---- conclusion lists
        w("## 4. 结论清单")
        w("")
        unrecoverable = [a for a in self.archives
                         if a.status_effective == STATUS_UNRECOVERABLE]
        partial = [a for a in self.archives
                   if a.status_effective == STATUS_PARTIAL]
        recovered = [a for a in self.archives
                     if a.status_effective == STATUS_RECOVERED]
        w(f"- **无法恢复的归档（{len(unrecoverable)}）**："
          + ("；".join(f"`{a.id}`（{a.version}）" for a in unrecoverable) or "无"))
        for a in unrecoverable:
            missing_blocks = sorted({g["block"] for f in a.files
                                     for g in f.effective.get("gaps", [])})
            w(f"  - `{a.id}`：全部 {sum(len(f.effective.get('gaps', [])) for f in a.files)} "
              f"个范围无任何已验证块；丢失块：{', '.join('`'+m+'`' for m in missing_blocks)}")
        w(f"- **可部分读取的归档（{len(partial)}）**：")
        for a in partial:
            for f in a.files:
                eff = f.effective
                if not eff.get("complete") and eff.get("ranges"):
                    rng = ", ".join(f"[{r['start']}, {r['end']}) "
                                    f"({r['length']}B)" for r in eff["ranges"])
                    gap = ", ".join(f"[{g['start']}, {g['end']}) ← "
                                    f"`{g['block']}`({STATE_LABELS.get(g['state'], g['state'])})"
                                    for g in eff.get("gaps", []))
                    w(f"  - `{a.id}` / `{f.path}`：可读范围 {rng}；残留缺口 {gap}")
        w(f"- **修复后完整恢复的归档（{len(recovered)}）**："
          + ("；".join(f"`{a.id}`（{a.version}）" for a in recovered) or "无"))
        w("")
        w("### 修复后文件摘要（SHA-256）")
        w("")
        w("| 归档 | 文件 | 大小 | 修复后 SHA-256 | 校验 |")
        w("|---|---|---:|---|---|")
        for a in self.archives:
            for f in a.files:
                eff = f.effective
                if eff.get("complete"):
                    ok = "✅" if eff.get("digest_matches_manifest") else "❌"
                    w(f"| `{a.id}` | `{f.path}` | {f.size} | "
                      f"`{eff['digest_sha256']}` | {ok} |")
        w("")
        return "\n".join(lines)


def _status_cn(status: str) -> str:
    return {STATUS_RECOVERED: "完整恢复", STATUS_PARTIAL: "部分可读",
            STATUS_UNRECOVERABLE: "无法恢复"}.get(status, status)


def _state_cn(state: str) -> str:
    return STATE_LABELS.get(state, state)


def _format_ranges(ranges: list[dict], gaps: list[dict]) -> str:
    if not ranges and not gaps:
        return "  - （无任何范围）"
    parts: list[str] = []
    for r in ranges:
        blocks = r.get("blocks") or [r.get("block", "?")]
        states = r.get("states") or [r.get("state", "")]
        relocated = sum(1 for s in states if s == OK_SCAN)
        repaired = sum(1 for s in states if s == REPAIRED)
        note_parts = ["全部通过清单 SHA-256 校验"]
        if relocated:
            note_parts.append(f"{relocated} 块经魔数扫描重定位")
        if repaired:
            note_parts.append(f"{repaired} 块来自修复覆盖层")
        block_txt = "+".join(blocks) if len(blocks) > 1 else blocks[0]
        parts.append(f"  - 可读 `[{r['start']}, {r['end']})` "
                     f"长度 {r['length']}（块 `{block_txt}`；{'，'.join(note_parts)}）")
    for g in gaps:
        parts.append(f"  - 缺口 `[{g['start']}, {g['end']})` "
                     f"长度 {g['length']}（块 `{g['block']}`；"
                     f"{_state_cn(g['state'])}）")
    return "\n".join(parts)


# --------------------------------------------------------------------- build
def build_report(pkg_dir: str | Path, generated_at: Optional[str] = None,
                 corruption: Optional[dict] = None) -> Report:
    pkg_dir = Path(pkg_dir)
    manifest = Manifest.load(pkg_dir)
    overlay = RepairOverlay(pkg_dir)
    overlay_state = overlay.read_state() if overlay.exists() else None

    import datetime as _dt
    ts = generated_at or _dt.datetime.now(_dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")

    block_reports: list[BlockReport] = []
    with PackageReader(pkg_dir, manifest=manifest, use_overlay=True) as reader:
        locator: BlockLocator = reader.locator
        latest = overlay_state.latest_by_block() if overlay_state else {}

        base_counts: dict[str, int] = {}
        eff_counts: dict[str, int] = {}
        for bid, entry in manifest.blocks.items():
            base = locator.locate_base(bid)
            eff = reader.resolve(bid, LAYER_EFFECTIVE)
            base_counts[base.state] = base_counts.get(base.state, 0) + 1
            eff_counts[eff.state] = eff_counts.get(eff.state, 0) + 1
            block_reports.append(BlockReport(
                id=bid, expected_sha256=entry.sha256, length=entry.length,
                manifest_offset=entry.offset,
                base_state=base.state, base_detail=base.detail,
                resolved_offset=base.offset if base.state in
                (OK_INDEX, OK_SCAN, CORRUPT, TRUNCATED) else None,
                located_by=base.located_by,
                effective_state=eff.state,
                effective_detail=eff.detail,
                actual_sha256=base.actual_sha,
                used_by=[ {"archive": a, "path": p}
                          for a, p in manifest.used_by(bid) ],
            ))

        archive_reports: list[ArchiveReport] = []
        for arch in manifest.archives:
            file_reports: list[FileReport] = []
            for fentry in arch.files:
                rb = reader.read_file(arch, fentry.path, LAYER_BASE)
                re_ = reader.read_file(arch, fentry.path, LAYER_EFFECTIVE)
                file_reports.append(FileReport(
                    path=fentry.path, size=fentry.size,
                    expected_sha256=fentry.sha256, base=rb.to_dict(),
                    effective=re_.to_dict()))
            status_base = _archive_status(file_reports, "base")
            status_eff = _archive_status(file_reports, "effective")
            archive_reports.append(ArchiveReport(
                id=arch.id, name=arch.name, version=arch.version,
                created_at=arch.created_at,
                status_base=status_base, status_effective=status_eff,
                files=file_reports))

    repair_block_bytes = sum(len(r.payload) for r in latest.values())
    pack_current = (pkg_dir / "pack.bin").stat().st_size if (pkg_dir / "pack.bin").exists() else 0

    return Report(
        package_dir=str(pkg_dir.resolve()), package=manifest.package,
        generated_at=ts, block_size=manifest.block_size,
        pack_bytes_current=pack_current,
        pack_bytes_original_implied=expected_pack_size(manifest),
        repair_log_bytes=overlay.size_bytes(),
        repair_records=len(overlay_state.records) if overlay_state else 0,
        repair_block_bytes=repair_block_bytes,
        overlay_warnings=overlay_state.warnings if overlay_state else [],
        manifest_warnings=manifest.validate(),
        corruption=corruption,
        block_counts_base=base_counts,
        block_counts_effective=eff_counts,
        blocks=block_reports,
        archives=archive_reports,
    )


def _archive_status(files: list[FileReport], layer_key: str) -> str:
    if not files:
        return STATUS_UNRECOVERABLE
    all_complete = True
    total_readable = 0
    for f in files:
        view = getattr(f, layer_key) if isinstance(f, FileReport) else f[layer_key]
        total_readable += int(view.get("readable_length", 0))
        if view.get("complete") and view.get("digest_matches_manifest"):
            continue
        all_complete = False
    if all_complete:
        return STATUS_RECOVERED
    return STATUS_PARTIAL if total_readable > 0 else STATUS_UNRECOVERABLE
