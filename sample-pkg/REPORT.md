# 备份包恢复评估报告 — pointwise-delivery-sample

- 包目录：`/workspace/sample-pkg`
- 生成时间（UTC）：2026-12-07T11:00:00Z
- 块大小（清单声明）：512 字节
- 块总数：25；归档/版本数：4
- `pack.bin` 当前大小：11404 字节；清单布局隐含的原始大小：13905 字节
- 修复介质 `repair.log`：1217 字节、2 条记录；覆盖的坏块载荷合计 1024 字节 （仅为整包的 7.4%，未重写 pack.bin）

## 0. 样本损坏注入

```json
{
  "summary": "truncation + misalignment + two bit flips (one shared block)",
  "bit_flips": [
    {
      "block": "shared-base-3",
      "payload_byte_offset": 77,
      "xor_mask": "0x5A",
      "final_file_offset": 1893,
      "affects_archives": [
        "arch-2026-11-20",
        "arch-2026-12-01",
        "arch-2026-12-07"
      ]
    },
    {
      "block": "v2-log-2",
      "payload_byte_offset": 123,
      "xor_mask": "0x3C",
      "final_file_offset": 7527,
      "affects_archives": [
        "arch-2026-12-01"
      ]
    }
  ],
  "misalignment": {
    "insert_after_block": "shared-base-1",
    "insert_offset_final": 1150,
    "junk_length": 64,
    "junk_hex": "3c3c3c4d4953414c49474e2d5348494d20696e7365727465642d62792d636f72727570746f723e3e3e3c3c3c4d4953414c49474e2d5348494d20696e73657274",
    "effect": "manifest offsets for every later frame are stale by 64 bytes; locator resyncs via magic+id scan"
  },
  "truncation": {
    "cut_offset_final": 11404,
    "bytes_removed": 2565,
    "cut_enters_block": "v3-log-4",
    "cut_into_frame_bytes": 32,
    "blocks_lost_or_partial": [
      "v3-log-4 (32-byte frame stub)",
      "v3-log-5",
      "v4-only-0",
      "v4-only-1",
      "v4-only-2"
    ]
  },
  "manifest_untouched": true
}
```

## 1. 块定位与完整性（基准层 / 覆盖层生效层）

| 块 ID | 长度 | 清单偏移 | 实际帧偏移 | 定位方式 | 基准层状态 | 生效层状态 | 被哪些归档文件引用 |
|---|---:|---:|---:|---|---|---|---|
| `shared-base-0` | 512 | 0 | 0 | manifest-offset | 完好(清单偏移直读) | 完好(清单偏移直读) | `arch-2026-11-20`:shared/base.txt<br>`arch-2026-12-01`:shared/base.txt<br>`arch-2026-12-07`:shared/base.txt |
| `shared-base-1` | 512 | 575 | 575 | manifest-offset | 完好(清单偏移直读) | 完好(清单偏移直读) | `arch-2026-11-20`:shared/base.txt<br>`arch-2026-12-01`:shared/base.txt<br>`arch-2026-12-07`:shared/base.txt |
| `shared-base-2` | 512 | 1150 | 1214 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-11-20`:shared/base.txt<br>`arch-2026-12-01`:shared/base.txt<br>`arch-2026-12-07`:shared/base.txt |
| `shared-base-3` | 512 | 1725 | 1789 | scan-resync | 坏块(摘要不符) | 已修复(覆盖层) | `arch-2026-11-20`:shared/base.txt<br>`arch-2026-12-01`:shared/base.txt<br>`arch-2026-12-07`:shared/base.txt |
| `shared-base-4` | 512 | 2300 | 2364 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-11-20`:shared/base.txt<br>`arch-2026-12-01`:shared/base.txt<br>`arch-2026-12-07`:shared/base.txt |
| `shared-base-5` | 512 | 2875 | 2939 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-11-20`:shared/base.txt<br>`arch-2026-12-01`:shared/base.txt<br>`arch-2026-12-07`:shared/base.txt |
| `v1-log-0` | 512 | 3450 | 3514 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-11-20`:logs/week-47.log |
| `v1-log-1` | 512 | 4020 | 4084 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-11-20`:logs/week-47.log |
| `v1-log-2` | 512 | 4590 | 4654 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-11-20`:logs/week-47.log |
| `v1-log-3` | 512 | 5160 | 5224 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-11-20`:logs/week-47.log |
| `cfg-settings-0` | 384 | 5730 | 5794 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-01`:config/settings.json<br>`arch-2026-12-07`:config/settings.json |
| `v2-log-0` | 512 | 6178 | 6242 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-01`:logs/week-48.log |
| `v2-log-1` | 512 | 6748 | 6812 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-01`:logs/week-48.log |
| `v2-log-2` | 512 | 7318 | 7382 | scan-resync | 坏块(摘要不符) | 已修复(覆盖层) | `arch-2026-12-01`:logs/week-48.log |
| `v2-log-3` | 512 | 7888 | 7952 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-01`:logs/week-48.log |
| `v2-log-4` | 512 | 8458 | 8522 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-01`:logs/week-48.log |
| `v3-log-0` | 512 | 9028 | 9092 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-07`:logs/week-49.log |
| `v3-log-1` | 512 | 9598 | 9662 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-07`:logs/week-49.log |
| `v3-log-2` | 512 | 10168 | 10232 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-07`:logs/week-49.log |
| `v3-log-3` | 512 | 10738 | 10802 | scan-resync | 完好(扫描重定位) | 完好(扫描重定位) | `arch-2026-12-07`:logs/week-49.log |
| `v3-log-4` | 512 | 11308 | 11372 | scan-resync | 截断(帧不完整) | 截断(帧不完整) | `arch-2026-12-07`:logs/week-49.log |
| `v3-log-5` | 256 | 11878 | — | — | 缺失(介质中无帧) | 缺失(介质中无帧) | `arch-2026-12-07`:logs/week-49.log |
| `v4-only-0` | 512 | 12192 | — | — | 缺失(介质中无帧) | 缺失(介质中无帧) | `arch-2026-12-08`:data/only-here.bin |
| `v4-only-1` | 512 | 12763 | — | — | 缺失(介质中无帧) | 缺失(介质中无帧) | `arch-2026-12-08`:data/only-here.bin |
| `v4-only-2` | 512 | 13334 | — | — | 缺失(介质中无帧) | 缺失(介质中无帧) | `arch-2026-12-08`:data/only-here.bin |

## 2. 归档恢复状态总览

| 归档 ID | 名称 | 版本 | 仅基包评估 | 追加修复后 | 文件数 |
|---|---|---|---|---|---:|
| `arch-2026-11-20` | sample-backup | 2026-11-20 | 部分可读 | **完整恢复** | 2 |
| `arch-2026-12-01` | sample-backup | 2026-12-01 | 部分可读 | **完整恢复** | 3 |
| `arch-2026-12-07` | sample-backup | 2026-12-07 | 部分可读 | **部分可读** | 3 |
| `arch-2026-12-08` | sample-backup | 2026-12-08 | 无法恢复 | **无法恢复** | 1 |

## 3. 文件级范围与摘要

### 归档 `arch-2026-11-20`（sample-backup / 版本 2026-11-20）— 修复后状态：**完整恢复**

#### `shared/base.txt`（3072 字节）

- 清单期望 SHA-256：`ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7`
- 修复后重组 SHA-256：`ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` ✅ 与清单一致

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 1536)` 长度 1536（块 `shared-base-0+shared-base-1+shared-base-2`；全部通过清单 SHA-256 校验，1 块经魔数扫描重定位）
  - 可读 `[2048, 3072)` 长度 1024（块 `shared-base-4+shared-base-5`；全部通过清单 SHA-256 校验，2 块经魔数扫描重定位）
  - 缺口 `[1536, 2048)` 长度 512（块 `shared-base-3`；坏块(摘要不符)）

**叠加修复覆盖层后：** 全部 3072 字节均由已验证块提供，重组摘要与清单一致（见上）。

#### `logs/week-47.log`（2048 字节）

- 清单期望 SHA-256：`4fea13dc8eefe2e207092cc4b66e1017f406b96f790bbd1b2cbf50ed66a9169d`
- 修复后重组 SHA-256：`4fea13dc8eefe2e207092cc4b66e1017f406b96f790bbd1b2cbf50ed66a9169d` ✅ 与清单一致

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 2048)` 长度 2048（块 `v1-log-0+v1-log-1+v1-log-2+v1-log-3`；全部通过清单 SHA-256 校验，4 块经魔数扫描重定位）

**叠加修复覆盖层后：** 全部 2048 字节均由已验证块提供，重组摘要与清单一致（见上）。


### 归档 `arch-2026-12-01`（sample-backup / 版本 2026-12-01）— 修复后状态：**完整恢复**

#### `shared/base.txt`（3072 字节）

- 清单期望 SHA-256：`ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7`
- 修复后重组 SHA-256：`ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` ✅ 与清单一致

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 1536)` 长度 1536（块 `shared-base-0+shared-base-1+shared-base-2`；全部通过清单 SHA-256 校验，1 块经魔数扫描重定位）
  - 可读 `[2048, 3072)` 长度 1024（块 `shared-base-4+shared-base-5`；全部通过清单 SHA-256 校验，2 块经魔数扫描重定位）
  - 缺口 `[1536, 2048)` 长度 512（块 `shared-base-3`；坏块(摘要不符)）

**叠加修复覆盖层后：** 全部 3072 字节均由已验证块提供，重组摘要与清单一致（见上）。

#### `config/settings.json`（384 字节）

- 清单期望 SHA-256：`0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c`
- 修复后重组 SHA-256：`0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c` ✅ 与清单一致

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 384)` 长度 384（块 `cfg-settings-0`；全部通过清单 SHA-256 校验，1 块经魔数扫描重定位）

**叠加修复覆盖层后：** 全部 384 字节均由已验证块提供，重组摘要与清单一致（见上）。

#### `logs/week-48.log`（2560 字节）

- 清单期望 SHA-256：`2708f94aa8b5034a6877e2b33743c027b26211f265d32dd08070f94d8c4b31a5`
- 修复后重组 SHA-256：`2708f94aa8b5034a6877e2b33743c027b26211f265d32dd08070f94d8c4b31a5` ✅ 与清单一致

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 1024)` 长度 1024（块 `v2-log-0+v2-log-1`；全部通过清单 SHA-256 校验，2 块经魔数扫描重定位）
  - 可读 `[1536, 2560)` 长度 1024（块 `v2-log-3+v2-log-4`；全部通过清单 SHA-256 校验，2 块经魔数扫描重定位）
  - 缺口 `[1024, 1536)` 长度 512（块 `v2-log-2`；坏块(摘要不符)）

**叠加修复覆盖层后：** 全部 2560 字节均由已验证块提供，重组摘要与清单一致（见上）。


### 归档 `arch-2026-12-07`（sample-backup / 版本 2026-12-07）— 修复后状态：**部分可读**

#### `shared/base.txt`（3072 字节）

- 清单期望 SHA-256：`ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7`
- 修复后重组 SHA-256：`ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` ✅ 与清单一致

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 1536)` 长度 1536（块 `shared-base-0+shared-base-1+shared-base-2`；全部通过清单 SHA-256 校验，1 块经魔数扫描重定位）
  - 可读 `[2048, 3072)` 长度 1024（块 `shared-base-4+shared-base-5`；全部通过清单 SHA-256 校验，2 块经魔数扫描重定位）
  - 缺口 `[1536, 2048)` 长度 512（块 `shared-base-3`；坏块(摘要不符)）

**叠加修复覆盖层后：** 全部 3072 字节均由已验证块提供，重组摘要与清单一致（见上）。

#### `config/settings.json`（384 字节）

- 清单期望 SHA-256：`0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c`
- 修复后重组 SHA-256：`0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c` ✅ 与清单一致

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 384)` 长度 384（块 `cfg-settings-0`；全部通过清单 SHA-256 校验，1 块经魔数扫描重定位）

**叠加修复覆盖层后：** 全部 384 字节均由已验证块提供，重组摘要与清单一致（见上）。

#### `logs/week-49.log`（2816 字节）

- 清单期望 SHA-256：`a73e2a2a63df5d94a4ffc115994f407cc02143ce2ab0736294e242388006a7a2`
- 修复后仍不完整：可读 2048/2816 字节；可读字节拼接 SHA-256：`2853cd4284fc26aa5e751b71b6e4fbb6d2d823f0be0e0ba36db45dbd3ccafec3`

**仅基包（损坏现状）可读区间：**
  - 可读 `[0, 2048)` 长度 2048（块 `v3-log-0+v3-log-1+v3-log-2+v3-log-3`；全部通过清单 SHA-256 校验，4 块经魔数扫描重定位）
  - 缺口 `[2048, 2560)` 长度 512（块 `v3-log-4`；截断(帧不完整)）
  - 缺口 `[2560, 2816)` 长度 256（块 `v3-log-5`；缺失(介质中无帧)）

**叠加修复覆盖层后可读区间：**
  - 可读 `[0, 2048)` 长度 2048（块 `v3-log-0+v3-log-1+v3-log-2+v3-log-3`；全部通过清单 SHA-256 校验，4 块经魔数扫描重定位）
  - 缺口 `[2048, 2560)` 长度 512（块 `v3-log-4`；截断(帧不完整)）
  - 缺口 `[2560, 2816)` 长度 256（块 `v3-log-5`；缺失(介质中无帧)）


### 归档 `arch-2026-12-08`（sample-backup / 版本 2026-12-08）— 修复后状态：**无法恢复**

#### `data/only-here.bin`（1536 字节）

- 清单期望 SHA-256：`93b2540c97b27883064b87f98eda6529c5d864a8ee42f3443452f4c03cf33e4f`
- 修复后仍不完整：可读 0/1536 字节；无任何可读字节

**仅基包（损坏现状）可读区间：**
  - 缺口 `[0, 512)` 长度 512（块 `v4-only-0`；缺失(介质中无帧)）
  - 缺口 `[512, 1024)` 长度 512（块 `v4-only-1`；缺失(介质中无帧)）
  - 缺口 `[1024, 1536)` 长度 512（块 `v4-only-2`；缺失(介质中无帧)）

**叠加修复覆盖层后可读区间：**
  - 缺口 `[0, 512)` 长度 512（块 `v4-only-0`；缺失(介质中无帧)）
  - 缺口 `[512, 1024)` 长度 512（块 `v4-only-1`；缺失(介质中无帧)）
  - 缺口 `[1024, 1536)` 长度 512（块 `v4-only-2`；缺失(介质中无帧)）

## 4. 结论清单

- **无法恢复的归档（1）**：`arch-2026-12-08`（2026-12-08）
  - `arch-2026-12-08`：全部 3 个范围无任何已验证块；丢失块：`v4-only-0`, `v4-only-1`, `v4-only-2`
- **可部分读取的归档（1）**：
  - `arch-2026-12-07` / `logs/week-49.log`：可读范围 [0, 2048) (2048B)；残留缺口 [2048, 2560) ← `v3-log-4`(截断(帧不完整)), [2560, 2816) ← `v3-log-5`(缺失(介质中无帧))
- **修复后完整恢复的归档（2）**：`arch-2026-11-20`（2026-11-20）；`arch-2026-12-01`（2026-12-01）

### 修复后文件摘要（SHA-256）

| 归档 | 文件 | 大小 | 修复后 SHA-256 | 校验 |
|---|---|---:|---|---|
| `arch-2026-11-20` | `shared/base.txt` | 3072 | `ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` | ✅ |
| `arch-2026-11-20` | `logs/week-47.log` | 2048 | `4fea13dc8eefe2e207092cc4b66e1017f406b96f790bbd1b2cbf50ed66a9169d` | ✅ |
| `arch-2026-12-01` | `shared/base.txt` | 3072 | `ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` | ✅ |
| `arch-2026-12-01` | `config/settings.json` | 384 | `0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c` | ✅ |
| `arch-2026-12-01` | `logs/week-48.log` | 2560 | `2708f94aa8b5034a6877e2b33743c027b26211f265d32dd08070f94d8c4b31a5` | ✅ |
| `arch-2026-12-07` | `shared/base.txt` | 3072 | `ab87abf0ba09408639e9f6ecb7922dd096ea96c64c77370970dcd0e12a22ccf7` | ✅ |
| `arch-2026-12-07` | `config/settings.json` | 384 | `0caaf2b72e34151aa8407d393853827486ee91c2b279c95f78a4ba44103acf5c` | ✅ |
