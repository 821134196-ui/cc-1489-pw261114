# bpkg — 点式（pointwise）备份包管理工具

一个纯 Python 标准库实现的备份包管理工具：**多个版本归档共享块**，外部清单记录每份恢复所需的逻辑范围；介质损坏（截断、错位、位腐）后，通过**块定位 + 只追加修复覆盖层 + 按版本读取**做定点恢复，只为少量坏块追加修复数据，而不必重新复制整包。

## 目录结构

```
bpkg/                     # 工具包（无第三方依赖，Python 3.9+）
  format.py               # pack 块帧 / repair 记录的二进制编解码、魔数扫描
  manifest.py             # 外部清单 manifest.json 模型与校验
  builder.py              # 包构建器（显式块注册 + 目录树内容去重构建）
  locate.py               # 块定位：清单偏移直读 → 魔数/ID 重同步扫描 → 状态分类
  overlay.py              # 只追加修复介质 repair.log（新记录覆盖旧记录、哈希强校验）
  reader.py               # 按版本读取：base / effective 双图层、可读区间、重组摘要
  analyze.py              # 恢复评估 + 中文 Markdown/JSON 报告
  cli.py                  # 命令行：build/list/blocks/verify/read/extract/repair/report
scripts/make_sample.py    # 生成带截断+错位+位腐的标准样本并完成修复与评估
scripts/run_demo.sh       # 一键：跑测试 → 重建样本 → 输出报告位置
tests/test_bpkg.py        # 8 个单元/场景/CLI 测试（unittest）
sample-pkg/               # 生成的样本包（运行 make_sample 后出现）
  manifest.json           # 外部清单：25 个块、4 个版本归档、10 个文件的范围与摘要
  pack.bin                # 块池（损坏后 11404B；清单隐含原始大小 13905B）
  repair.log              # 只追加修复介质：2 条记录 / 1217B
  corruption.json         # 损坏注入参数（偏移、掩码、切口）
  REPORT.md               # 完整评估报告（人读）
  report.json             # 同一份评估的机器可读结果
  report-before-repair.json  # 追加修复前的评估快照
repair-src/               # 模拟的独立修复来源（仅含 2 个坏块的完好载荷）
```

## 数据模型

- **块帧（`pack.bin`）**：`BPKBLK01` 魔数 + 块 ID 长度 + 载荷长度 + 块 ID + 载荷 +
  SHA-256(载荷) + CRC32。帧自描述，介质偏移漂移后可用魔数重新同步。
- **外部清单（`manifest.json`，可信基准）**：每个块记录稳定 ID、可信 SHA-256、
  长度、构建时帧偏移；每个归档版本的每个文件记录 `size / sha256` 与有序
  `extents: [{block, file_offset, length}]`——即“每份恢复所需的范围”。
  同一 `block` ID 可被任意多个归档/文件引用（样本中 `shared-base-*` 被 3 个版本共用，
  `cfg-settings-0` 被 2 个版本共用）。
- **修复覆盖层（`repair.log`，只追加）**：`BPRPRP01` 记录 = 块 ID + 清单期望哈希 +
  替换载荷 + 载荷哈希 + CRC。写入时强制载荷摘要等于清单摘要，错误载荷被拒绝且
  不产生记录；同一块可多次修复，读取时**最新有效记录胜出**。崩溃导致的尾部半条记录
  只会产生警告，不影响此前记录。

## 块定位与状态

`BlockLocator.locate_base(block_id)` 依次：

1. 在清单记录的偏移处解析帧，魔数+ID+摘要全部吻合 → `ok-index`；
2. 否则全介质扫描帧魔数，按块 ID 找候选，并用**清单可信摘要**确认 → `ok-scan`
   （错位/插入垃圾导致偏移失效时自动重定位；样本中 16 个完好帧经此找回，
   另有 2 个坏帧与 1 个截断残帧同样靠扫描定位）；
3. 帧存在但摘要不符 → `corrupt`（位腐）；声明长度超出 EOF 的残帧 → `truncated`；
   完全找不到 → `missing`。

读取层在 `base`（仅 pack）与 `effective`（pack + repair.log）两个图层上计算每个
文件的最大连续可读区间与缺口，重组完整文件后核对 SHA-256。归档状态：
`recovered`（全部文件重组且摘要一致）/ `partial`（仍有可读字节但存在缺口）/
`unrecoverable`（所有文件零已验证字节）。

## 快速使用

```bash
# 1) 跑测试
python3 -m unittest discover -s tests -v

# 2) 一键重建标准样本（损坏注入 → 修复 → 报告 → 自检）
bash scripts/run_demo.sh
# 或直接：python3 scripts/make_sample.py

# 3) 常用 CLI（在 /workspace 下）
python3 -m bpkg.cli list    --pkg sample-pkg
python3 -m bpkg.cli blocks  --pkg sample-pkg [--bad]
python3 -m bpkg.cli verify  --pkg sample-pkg
python3 -m bpkg.cli report  --pkg sample-pkg --md sample-pkg/REPORT.md --json sample-pkg/report.json
python3 -m bpkg.cli repair  --pkg sample-pkg --block shared-base-3 \
    --payload repair-src/shared-base-3.bin
python3 -m bpkg.cli read    --pkg sample-pkg --archive arch-2026-12-01 \
    --path logs/week-48.log --out /tmp/week-48.log
python3 -m bpkg.cli read    --pkg sample-pkg --archive arch-2026-12-07 \
    --path logs/week-49.log --allow-partial --out /tmp/week-49.part
python3 -m bpkg.cli extract --pkg sample-pkg --archive arch-2026-12-01 --out /tmp/restored

# 从目录树构建新包（一级子目录 = 归档版本；相同分块按内容哈希去重共享）
python3 -m bpkg.cli build --src ./backup-tree --pkg ./my-pkg --block-size 4096
```

退出码：`0` 成功（`verify`/`extract` 下表示全部完整恢复）；`2` 用法/校验/修复被拒；
`3` 文件存在缺口（`read`/`extract` 部分可读）。

## 标准样本结果（本次运行的真实输出）

样本含 4 个版本归档、10 个文件、25 个块；注入：

| 损坏 | 位置 | 后果 |
|---|---|---|
| 位腐（共享块） | `shared-base-3` 载荷 +77，xor `0x5A` | 影响 `arch-2026-11-20/12-01/12-07` 的 `shared/base.txt` |
| 位腐（私有块） | `v2-log-2` 载荷 +123，xor `0x3C` | 仅影响 `arch-2026-12-01/logs/week-48.log` |
| 错位 | `shared-base-1` 帧后插入 64B 垃圾 | 插入点之后存活帧的清单偏移全部失效（+64B）；扫描重定位找回 16 个完好帧、2 个坏帧，并识别 1 个截断残帧 |
| 截断 | 在 `v3-log-4` 帧内 32B 处切口（共移除 2565B） | `v3-log-4` 残帧 truncated；`v3-log-5`、`v4-only-0/1/2` missing |

修复策略只追加 2 条记录（`repair.log` 1217B，其中坏块载荷 1024B），约为原始整包
（13905B）的 **7.4%**，全程未重写 `pack.bin`。

**无法恢复的归档（1 个，修复后仍不可恢复）：**

- `arch-2026-12-08`（版本 2026-12-08）：唯一文件 `data/only-here.bin`（1536B）的
  3 个块 `v4-only-0/1/2` 全部随截断丢失，且无修复来源 → 零可读范围。

**可部分读取的范围（修复后残留）：**

- `arch-2026-12-07` / `logs/week-49.log`（2816B）：可读区间 `[0, 2048)`（前 4 块，
  均经扫描重定位并通过摘要校验）；缺口 `[2048,2560)` = `v3-log-4`（截断残帧）、
  `[2560,2816)` = `v3-log-5`（缺失）。可读前缀 SHA-256
  `2853cd4284fc26aa5e751b71b6e4fbb6d2d823f0be0e0ba36db45dbd3ccafec3`。
- 修复前还有两处被坏块打断的范围，修复后已闭合：
  `shared/base.txt` 曾为 `[0,1536)` + `[2048,3072)`（缺口 `[1536,2048)`）；
  `week-48.log` 曾为 `[0,1024)` + `[1536,2560)`（缺口 `[1024,1536)`）。

**修复后完整恢复的归档（2 个）与文件摘要（SHA-256，均与清单一致 ✅）：**

| 归档 | 文件 | 大小 | 修复后 SHA-256 |
|---|---|---:|---|
| arch-2026-11-20 | `shared/base.txt` | 3072 | `ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` |
| arch-2026-11-20 | `logs/week-47.log` | 2048 | `4fea13dc8eefe2e207092cc4b66e1017f406b96f790bbd1b2cbf50ed66a9169d` |
| arch-2026-12-01 | `shared/base.txt` | 3072 | `ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` |
| arch-2026-12-01 | `config/settings.json` | 384 | `0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c` |
| arch-2026-12-01 | `logs/week-48.log` | 2560 | `2708f94aa8b5034a6877e2b33743c027b26211f265d32dd08070f94d8c4b31a5` |
| arch-2026-12-07 | `shared/base.txt` | 3072 | `ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` |
| arch-2026-12-07 | `config/settings.json` | 384 | `0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c` |

> 同一 `shared/base.txt` 的摘要在三个版本中完全相同，直观体现“多归档共用块、
> 修一个共享块即同时修复多份备份”。完整逐块定位表与全部区间见
> [`sample-pkg/REPORT.md`](sample-pkg/REPORT.md) 与 `sample-pkg/report.json`。

## 设计要点：为什么不需要重拷整包

1. 修复以**块为单位**追加到独立的只追加日志，基包 `pack.bin` 保持原样（损坏现场可追溯）；
2. 清单偏移失效时运行时重定位，错位本身不需要“修复”，扫描即可找回；
3. 只有摘要核验失败且存在可信来源的块才需要追加修复记录；
4. 读取时覆盖层优先、旧记录被新记录遮蔽，修复过程可审计、可叠加、可重放。
