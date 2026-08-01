<!--

    Licensed to the Apache Software Foundation (ASF) under one
    or more contributor license agreements.  See the NOTICE file
    distributed with this work for additional information
    regarding copyright ownership.  The ASF licenses this file
    to you under the Apache License, Version 2.0 (the
    "License"); you may not use this file except in compliance
    with the License.  You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing,
    software distributed under the License is distributed on an
    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
    KIND, either express or implied.  See the License for the
    specific language governing permissions and limitations
    under the License.

-->

# Confidential-CompressIoTDB：面向压缩直接计算的 TsFile 认证加密

> **历史报告（已被取代）：** 本文记录 2026-07-26 的 `AGCM/PGCM` 原型，包括随机 nonce、整页
> envelope 与仅 TS_2DIFF 的 frame 路径。它不是当前生产格式或当前验收状态。当前实现采用冻结的
> `CCDB-AS-1.0`、外部规范化 AAD、派生 nonce、认证 directory/manifest 和统一的
> RLE/Dictionary/TS_2DIFF 合同；权威说明见
> `docs/confidential-segments/AUTHENTICATED_SEGMENT_FORMAT_V1.md`、
> `docs/confidential-segments/M8_FOUR_GATE_EVIDENCE.md` 和 `docs/confidential-segments/README.md`。

> Feature Report 与 VLDB Journal 论文化说明
>
> 实现范围：`tsfile/java/tsfile`
>
> 状态日期：2026-07-26
>
> 证据原则：本文严格区分“当前代码已经实现和验证的结论”与“投稿前仍需完成的实验或安全增强”。

## 摘要

本次新增功能为 Apache TsFile 的 Java 实现引入了真实的 AES-GCM 认证加密、版本化密文信封、
文件级独立数据加密密钥（Data-Encryption Key，DEK）以及两种面向不同页面布局的加密粒度。
一般页面采用 compress-then-encrypt 的整页认证加密；未使用外层压缩、且内部采用 `TS_2DIFF`
编码的时间页和数值页，则可以按照编码 pack 独立认证和加密。读取对齐值页时，系统先单独解密行数
与 bitmap 前缀，再仅解密查询实际需要的 pack，并将其直接构造成已有的 `DeltaEncodedColumn`。
因此，系统避免了解密无关 pack，也避免为了聚合而物化完整的绝对值数组。

该设计的核心不是在密文上执行同态计算，而是让认证边界、编码边界和执行边界保持一致：
`ciphertext frame -> authenticated compressed pack -> compressed column operator`。当前实现已经通过
加密文件端到端读写、错误密钥、密文篡改、独立 DEK、ForceAppend、bitmap/null、选择性 pack 解密和
未加密兼容性测试。64 KiB 页面上的单线程 Java 微基准测得 AES-GCM 加解密往返吞吐约
45.1--45.9 MiB/s，整页信封固定增加 39 字节。该数字只是一项可复现的实现基线，不能替代
VLDB Journal 所要求的多数据集、完整查询工作负载和竞争方案对比。

**关键词：** TsFile；IoTDB；authenticated encryption；AES-GCM；compressed execution；
TS_2DIFF；selective decryption；time-series storage

## 1. 论文级系统定位

### 1.1 建议论文题目与英文摘要

建议题目：

> **Confidential-CompressIoTDB: Authenticated Pack-Granular Encryption for Direct Analytics
> over Compressed Time-Series Data**

英文摘要草案：

> Encryption at rest is commonly inserted below a storage engine as a page- or block-level
> transformation. While simple, this placement forces a query to authenticate, decrypt, and often
> materialize an entire storage unit before exploiting the fine-grained structure of a compressed
> column. We present Confidential-CompressIoTDB, an encryption extension to the Java TsFile engine
> that aligns authenticated-encryption boundaries with TS_2DIFF encoding packs. Generic pages use
> versioned whole-page AES-GCM envelopes after compression. For uncompressed TS_2DIFF pages, each
> encoded pack is protected by an independent authenticated frame, while aligned-page row metadata
> is protected by a separate prefix frame. A reader can consequently authenticate and decrypt only
> the packs required by a selected row range and expose each decrypted pack as a compressed
> DeltaEncodedColumn, avoiding full-page value materialization for supported aggregates. Each
> TsFile receives an independently generated data-encryption key wrapped by a configured master
> key. Our current prototype preserves the unencrypted format, detects wrong keys and ciphertext
> tampering, and demonstrates selective pack decryption in the production page-reader path. This
> report describes the format, implementation, threat model, limitations, and the evaluation plan
> required for a full journal submission.

### 1.2 问题定义

传统页级静态加密通常遵循：

```text
read whole page -> decrypt whole page -> decompress/decode whole page -> materialize values -> compute
```

这条路径提供了清晰的保密边界，但它把查询的最小 I/O 和解密单元固定为 Page。当查询只读取一个
窄时间范围、过滤掉大部分行，或者聚合算子能够直接使用压缩表示时，整页解密和完整值物化都会成为
不必要的工作。

本系统关注以下问题：

- **RQ1：** 如何在不破坏 TsFile Page/Chunk/ChunkGroup/File 层次的前提下加入真实认证加密？
- **RQ2：** 如何让加密粒度与 `TS_2DIFF` 的 pack 粒度一致，从而只认证和解密查询需要的数据？
- **RQ3：** 解密后的压缩 pack 能否直接进入已有压缩列执行路径，而不恢复完整的绝对值数组？
- **RQ4：** 细粒度认证所增加的 nonce、tag、上下文和调用次数，在何种 page/pack 大小与查询选择率下
  能够被减少的解密量和物化成本抵消？

### 1.3 论文贡献表述

在完整实验确认之前，建议把贡献表述为“设计与实现”，而不是未经验证的性能优越性：

1. **双粒度认证加密。** 为普通页面提供整页 `AGCM` 信封，为未外层压缩的 `TS_2DIFF` 页面提供
   pack-granular `PGCM` 信封，并保留未加密文件布局。
2. **编码感知的选择性解密。** 将 aligned value page 的行数和 bitmap 作为独立前缀帧，只解密
   行选择实际覆盖的编码 pack。
3. **解密到压缩态的执行衔接。** 每个解密 pack 直接构造成 `DeltaEncodedColumn`，使已有的
   weighted-delta 聚合逻辑能够在 bit-packed residual 上工作，避免完整列物化。
4. **文件级密钥隔离。** 每个新 TsFile 生成独立随机 DEK，由配置的主密钥封装；完成文件追加时
   恢复并复用原 DEK。
5. **可演化格式和系统集成。** 提供版本、长度、nonce、tag、帧序号和页面上下文，接入实际写路径、
   eager/lazy 读路径、i18n 错误处理和兼容性测试。

## 2. 威胁模型、保证与非目标

### 2.1 当前威胁模型

攻击者可以读取、复制、截断或修改 TsFile 的持久化页面内容，但不知道主密钥或文件 DEK。可信计算基
包括 JVM、JCE provider、TsFile 进程地址空间和提供密钥的调用方。AES-GCM 的使用遵循 NIST 对
authenticated encryption with associated data（AEAD）的基本模型：密文提供机密性，tag 同时验证密文
和 AAD。每次加密使用 96-bit 随机 nonce 和 128-bit tag。

当前实现提供：

- 页面或 pack 内容的机密性；
- 错误密钥、密文/tag 修改和信封截断的检测；
- `PGCM` 内部 frame 的序号、总 frame 数、页面明文大小和前缀大小绑定；
- 同一主密钥下不同 TsFile 的 DEK 隔离；
- 未认证尾字节拒绝，避免只验证一个合法前缀后接受附加数据。

### 2.2 必须明确披露的非目标

当前代码不是完整的 confidential-computing 系统，也不是同态加密系统：

- 计算发生在 JVM 明文地址空间中；只是明文保持为压缩 pack 的形式，而不是保持为密文。
- 不保护运行中数据免受操作系统、调试器、内存转储或侧信道攻击；没有集成 SGX/TDX/SEV 等 TEE。
- 不隐藏文件长度、Page/Chunk 边界、schema、统计信息、访问模式或查询选择率。
- 没有 KMS/HSM、密钥轮换、撤销、内存清零和租户级权限模型。
- 当前 AAD 没有绑定 `fileId/chunkId/pageOrdinal/measurementId`。因此，攻击者在同一 DEK 覆盖范围内
  替换或重放一个完整且合法的 `AGCM` 页面时，不一定触发 tag 失败。`PGCM` 能检测页内 frame 重排，
  但还不能密码学地阻止整页替换。
- 随机 nonce 使用 `SecureRandom`，但当前没有持久化计数器、每密钥调用上限或碰撞审计，因此不应
  宣称 FIPS 或完整 NIST 合规。
- 文件级封装 DEK 位于 footer。若进程在 footer 落盘前崩溃，仅凭不完整文件无法恢复随机 DEK。
- 当前仅实现 Java 读写路径；C++ 和 Python TsFile reader 尚不能读取新增的加密页面格式。

这些限制不否定当前 feature，但它们决定了论文结论必须限定为“authenticated encryption at rest and
selective decrypt-to-compressed execution”。

## 3. 系统架构

### 3.1 总体数据流

```mermaid
flowchart LR
  A[typed values] --> B[TS_2DIFF or other encoder]
  B --> C{outer compressor?}
  C -->|LZ4/Snappy/Zstd/etc.| D[compressed page]
  D --> E[whole-page AGCM]
  C -->|UNCOMPRESSED + TS_2DIFF| F[pack boundary parser]
  F --> G[prefix frame + pack frames]
  G --> H[PGCM: independent AGCM per frame]
  C -->|other uncompressed encoding| E
  E --> I[TsFile Page body]
  H --> I

  I --> J{reader path}
  J -->|generic or row-wise| K[authenticate/decrypt whole page]
  K --> L[decompress/decode]
  J -->|aligned direct-column TS_2DIFF| M[decrypt prefix]
  M --> N[bitmap/range selection]
  N --> O[decrypt required packs only]
  O --> P[DeltaEncodedColumn]
  P --> Q[compressed aggregate or lazy value access]
```

系统仍遵循 TsFile 的 `Page -> Chunk -> ChunkGroup -> File` 组织。新增逻辑位于 Page 数据已经编码、
可能已经压缩之后，且在 Page body 写入前执行。原 `PageHeader.compressedSize` 现在表示**实际存储的
page-body 字节数**，其中包括信封、nonce、tag 和 frame 元数据，因此 reader 仍可以跳过不相关页面。

### 3.2 密钥层次与生命周期

```mermaid
flowchart TD
  MK[configured master key] --> W[AES-GCM wrap]
  R[SecureRandom] --> DEK[random 128-bit file DEK]
  DEK --> W
  W --> F[wrapped DEK in TsFile footer metadata]
  DEK --> P1[page/frame encryption]
  DEK --> P2[page/frame decryption]
  F --> U[unwrap during open]
  MK --> U
  U --> P2
  U --> A[ForceAppend reuses existing DEK]
```

对每个新文件，`EncryptUtils.generateFileEncryptParameter` 生成 16 字节随机 DEK。`TsFileIOWriter`
使用调用方提供的主密钥加密该 DEK，并在 footer 中写入 `encryptLevel=2`、加密类型和 wrapped key。
页面写入器只接收 DEK，不直接使用主密钥。读取时，`TsFileSequenceReader` 先解封 DEK，再把同一
`EncryptParameter` 传播到 Chunk/Page reader。`ForceAppendTsFileWriter` 在截断 footer 前先恢复原
文件 DEK，避免追加页面使用第二把随机密钥。

### 3.3 两级降级策略

只有同时满足以下条件时才使用 pack-granular 加密：

1. encryption type 为 `AES_GCM`；
2. outer compression 为 `UNCOMPRESSED`；
3. encoding 为 `TS_2DIFF`；
4. value 类型为 `INT32`、`DATE`、`INT64` 或 `TIMESTAMP`，或者页面为时间页。

其他页面统一退化为整页 `AGCM`。原因是 LZ4、Snappy、Zstd 等 outer compressor 会把多个编码 pack
混成单个压缩流；此时如果不修改 compressor format，无法在只读取其中一个 pack 时独立解压。

## 4. 持久化格式

### 4.1 整页 AGCM v1

| 字段 | 大小 | 含义 |
| --- | ---: | --- |
| `magic` | 4 B | ASCII `AGCM` |
| `encryptionVersion` | 1 B | 当前为 `1` |
| `ciphertextSize` | 4 B | 不含 tag 的密文字节数；GCM 下等于被加密输入大小 |
| `nonceSize` | 1 B | 当前为 `12` |
| `tagSize` | 1 B | 当前为 `16` |
| `nonce` | 12 B | 每次加密新生成的随机 nonce |
| `ciphertext` | `ciphertextSize` | 编码页或压缩页密文 |
| `tag` | 16 B | GCM authentication tag |

固定开销为 `4 + 1 + 4 + 1 + 1 + 12 + 16 = 39` 字节。`magic`、version、各长度字段和 nonce
作为 AAD；密文和 AAD 的任何修改都会导致认证失败。解析器检查负长度、不支持的 version、错误
nonce/tag 长度、截断和附加尾字节。

### 4.2 TS_2DIFF PGCM v1

`PGCM` 是外层 frame directory：

| 字段 | 大小 | 含义 |
| --- | ---: | --- |
| `magic` | 4 B | ASCII `PGCM` |
| `encryptionVersion` | 1 B | 当前为 `1` |
| `granularity` | 1 B | `1 = TS_2DIFF_PACK` |
| `plaintextSize` | 4 B | 原始编码 page 大小 |
| `prefixLength` | 4 B | aligned value page 的行数和 bitmap 大小；时间页为 0 |
| `frameCount` | 4 B | prefix frame 与 pack frame 总数 |
| repeated `frameSize + frame` | 4 B + variable | 每个 frame 的 AGCM 信封 |

每个 frame 在真实 payload 前加密 20 字节认证上下文：

```text
PGCM_MAGIC | frameOrdinal | frameCount | plaintextSize | prefixLength | framePayload
```

因此，除了 18 字节 `PGCM` header，每个 frame 相对原 payload 增加
`4-byte frameSize + 20-byte context + 39-byte AGCM = 63` 字节。细粒度方案会明显放大 nonce、tag
和上下文开销，尤其是在 pack 很小时；它的价值必须通过选择性读取比例与端到端查询实验验证。

aligned value page 的 prefix 为：

```text
rowCount:int32 | bitmap:ceil(rowCount / 8) bytes
```

prefix 单独认证使 reader 可以先确定 null 分布和需要的非 null 值位置，而不必提前解密数据 pack。

### 4.3 兼容性

| 文件/页面类型 | 当前 Java reader | 旧 Java reader | C++/Python reader |
| --- | --- | --- | --- |
| 原有未加密 TsFile | 支持，布局不变 | 支持 | 支持 |
| 整页 `AGCM` | 支持 | 不支持 | 尚不支持 |
| pack `PGCM` | 支持 | 不支持 | 尚不支持 |

新 reader 不要求迁移未加密文件。加密类型使用新增 `EncryptionType.AES_GCM` index `4`。正式发布前
需要决定新格式对应的 file-version/feature flag 策略，以便旧 reader 给出明确的“不支持”错误，而不是
把密文误判为压缩数据损坏。

## 5. 从选择性解密到压缩直接计算

### 5.1 TS_2DIFF pack 的计算接口

一个整数 pack 可抽象为首值 `x0`、最小 delta `m`、方向 `s` 和 bit-packed residual `r_k`：

```text
x_j = x0 + s * (j * m + sum(r_k, k=0..j-1))
```

对于包含 `n` 个位置的完整 pack，其和可以写成：

```text
SUM(x) = n*x0 + s * (m*n*(n-1)/2 + sum((n-1-k)*r_k, k=0..n-2))
```

`DeltaEncodedColumn.getSumSummary` 已经实现这种 weighted-residual 公式，并为选中位置、整数溢出和
定点数语义提供相应路径。本 feature 没有重新实现该列，而是让 `Ts2DiffPackAead` 解密单个 pack 后，
调用 `DeltaBinaryDecoder.readColumn` 直接得到 `DeltaEncodedColumn`。

因此，“direct”包含两个不同但相互衔接的节省：

- **密码学层：** 不认证、不解密查询范围之外的 pack；
- **执行层：** 对已解密的 pack 不构造完整绝对值数组，聚合可直接消费压缩 residual。

### 5.2 实际 reader 路径

选择性路径已经接入生产 `ValuePageReader`，不是仅存在于测试工具：

```text
LazyLoadPageData detects PGCM
  -> decrypt prefix only
  -> ValuePageReader evaluates bitmap and requested row range
  -> readNextDirectColumn requests one pack
  -> decrypt/authenticate that pack
  -> DeltaBinaryDecoder.readColumn
  -> DeltaEncodedColumn appended to SegmentedColumnBuilder
```

当调用方使用普通 row-wise decoder、数据类型不支持 direct column，或者页面有 outer compressor 时，
`ValuePageReader`/`ChunkReader` 使用 `PageDataCrypto.decrypt` 重建并认证完整页面，保持原有语义。

### 5.3 当前选择性范围

当前实现对 aligned value page 提供真实按需 pack 解密。时间页已经按 pack 加密，但普通读取仍可能
走完整页面重建；论文若声称 time predicate 也具备端到端 selective decryption，需要继续把时间 reader
与谓词下推路径接到 pack API，并增加对应测试。

## 6. 全量 Feature 清单

### 6.1 新增文件

| 文件 | 新增内容 |
| --- | --- |
| `encrypt/AES_GCM.java` | JCE `AES/GCM/NoPadding`；128/192/256-bit key；随机 nonce；byte[] 与 ByteBuffer API |
| `encrypt/AesGcmEnvelope.java` | `AGCM v1` 序列化、AAD、元数据检查和公开 inspection API |
| `encrypt/PageDataCrypto.java` | 整页加解密、`PGCM` 分派、未加密 fast path |
| `encrypt/Ts2DiffPackAead.java` | pack 边界解析、独立 frame AEAD、prefix/pack 选择性解密、直接 Column 构造 |
| `AES_GCM_FORMAT.md` | 面向实现者的格式规范与恢复限制 |
| `AesGcmTest.java` | API、nonce、错误密钥、篡改、pack、direct column、bitmap/null 测试 |
| `EncryptedTsFileReadWriteTest.java` | 文件级 E2E、独立 DEK、未加密兼容、aligned TS_2DIFF、ForceAppend |
| `AesGcmPageCryptoBenchmarkTest.java` | 64 KiB 整页 AES-GCM 正确性/吞吐基线 |

### 6.2 修改文件

| 文件 | 修改内容 |
| --- | --- |
| `IEncryptor.java` | 新增 `ByteBuffer -> ByteBuffer`、`getEncryptedSize` 默认 API |
| `IDecryptor.java` | 新增 `ByteBuffer -> ByteBuffer`、`getDecryptedSize` 默认 API |
| `EncryptionType.java` | 注册 `AES_GCM`，序列化 index 为 4 |
| `EncryptUtils.java` | 复用 `SecureRandom`；新增每文件随机 DEK 生成 |
| `TsFileIOWriter.java` | 保存 file DEK、封装 DEK、暴露 writer data key、支持追加恢复 |
| `TsFileWriter.java` | 从底层 writer 取得真正的 file DEK，并传播到 chunk/page writer |
| `AbstractTableModelTsFileWriter.java` | v4/table writer 使用同一 file DEK 流程 |
| `ForceAppendTsFileWriter.java` | 截断 footer 前恢复原 DEK 和加密元数据 |
| `PageWriter.java` | 普通页面改为统一 compress-then-`PageDataCrypto.encrypt` |
| `TimePageWriter.java` | 未压缩 `TS_2DIFF` 时间页使用 pack-granular 加密，其余整页加密 |
| `ValuePageWriter.java` | 计算 aligned prefix 长度；支持四种数值类型的 pack-granular 加密 |
| `TsFileSequenceReader.java` | eager 页面读取统一通过 `PageDataCrypto.decrypt` |
| `ChunkReader.java` | 解密后使用真实 plaintext remaining 长度进行解压 |
| `LazyLoadPageData.java` | lazy decryptor 缓存、PGCM detection、prefix/pack API、测试计数器 |
| `ValuePageReader.java` | 生产 direct-column 路径的按需 pack 解密与 row-wise fallback |
| `messages.properties` | 新增 13 个 AES-GCM/PGCM/read-path 英文错误消息 |
| `messages_zh.properties` | 与英文 bundle 对齐的 13 个简体中文错误消息 |

已有的 `DeltaEncodedColumn` 和 `DeltaBinaryDecoder` 是本功能集成的压缩执行基础，但不属于当前加密
diff 的新增文件。论文应把“复用并接入既有 compressed-column operator”与“本次新写的加密代码”分开。

## 7. 正确性与安全性分析

### 7.1 已验证属性

| 属性 | 验证方式 | 当前结果 |
| --- | --- | --- |
| AES-GCM byte[]/direct ByteBuffer 往返 | 单元测试比较原文 | 通过 |
| 随机化 | 同 key/同 plaintext 连续加密的密文不同 | 通过 |
| version/size/nonce/tag 可解析 | inspection assertions | 通过 |
| 错误 key | DEK 或 page 解密必须抛认证错误 | 通过 |
| 密文/tag 篡改 | 翻转 tag/header 字节 | 通过 |
| 未认证尾字节 | 合法信封后附加字节 | 拒绝 |
| 每文件独立 DEK | 同主密钥写两个文件并比较明文 DEK | 不同 |
| ForceAppend | 追加前后比较 DEK并读取全部行 | 复用且可读 |
| 未加密兼容 | 使用 `UNENCRYPTED` 写读 300 行 | 通过 |
| aligned PGCM E2E | 300 个 `INT32/TS_2DIFF/UNCOMPRESSED` 值 | 通过 |
| selective pack | 读取前 5 个值并统计解密 pack 数 | 只解密 1 pack |
| bitmap/null | 先读 bitmap，再读取带 null 的前 6 行 | bitmap 阶段 0 pack，数据阶段 1 pack |
| 原 Page/Value/Time/Chunk reader 回归 | 现有 writer/reader 与 push-down tests | 通过 |

最终目标测试集包含 49 个测试，每轮均为 0 failures/0 errors；该 Maven 配置执行两个 Surefire test
execution，因此两轮结果一致。涉及文件通过 Checkstyle 和 targeted Spotless 检查。

### 7.2 需要补强的攻击测试

投稿前至少增加以下 adversarial cases：

- 在同一文件内交换两个完整 `AGCM` 页面，证明现状并验证未来 page-identity AAD 修复；
- 交换两个 `PGCM` 页面、交换页内 pack frame、重复 frame、删除 frame、伪造 frameCount；
- 修改 `PageHeader` 的 compressed/uncompressed size、statistics、encoding/compression type；
- 截断 footer、wrapped DEK 和单个 tag；
- nonce 碰撞注入测试和每 DEK 消息数上限测试；
- 随机 bit-flip/property-based fuzzing，以及 malformed size 导致的内存分配上限测试；
- wrong-master-key、wrong-file-DEK、cross-file ciphertext transplant；
- 并发 writer 下 nonce 生成和 decryptor reuse 的线程安全测试。

### 7.3 推荐的下一版安全格式

建议在 AAD 中加入不可伪造的 storage identity：

```text
fileFormatVersion | fileId | chunkOffset | pageOrdinal | columnId |
encodingType | compressionType | uncompressedSize | ciphertextSize
```

其中 `fileId` 应在文件创建时随机生成并写入早期 header；wrapped DEK 也应在第一个数据页之前持久化。
这样既能阻止跨页/跨文件替换，也能支持不完整文件恢复。若需要严格标准化的 key wrapping，应评估
AES-KW/KWP 或外部 KMS envelope encryption，而不是把通用 page AEAD 当成完整 KMS 方案。

## 8. 已有性能基线与 VLDBJ 实验计划

### 8.1 当前可报告数字

`AesGcmPageCryptoBenchmarkTest` 使用固定随机种子生成 64 KiB 页面，16 次 warm-up，256 次 measured
round-trip。最近两轮结果为：

| page size | measured iterations | encrypt+decrypt throughput | AGCM overhead |
| ---: | ---: | ---: | ---: |
| 65,536 B | 256 | 45.90 MiB/s | 39 B |
| 65,536 B | 256 | 45.13 MiB/s | 39 B |

它验证实现能持续执行并返回正确原文，但不是 JMH，也没有独立测量 encrypt/decrypt、GC、CPU cycles、
不同 provider、不同 key size 或未加密 baseline。因此论文只能把它称为“smoke baseline”。

### 8.2 完整实验问题

建议把评估组织成以下研究问题：

- **E1 安全成本：** whole-page AES-GCM 相对未加密 TsFile 的存储、写入和扫描开销是多少？
- **E2 粒度权衡：** 在不同 pack 数、page size 和选择率下，`PGCM` 何时优于 `AGCM`？
- **E3 压缩执行收益：** selective decrypt + `DeltaEncodedColumn` 相对 decrypt-all + value materialization
  能减少多少解密字节、分配、内存带宽和查询时间？
- **E4 数据特征：** 时间单调性、delta width、null density、乱序程度如何影响 break-even point？
- **E5 系统影响：** 在完整 IoTDB 查询、compaction、flush、append 和并发读取中，尾延迟与吞吐变化如何？
- **E6 可恢复性与鲁棒性：** 故障注入、损坏页面和 wrong-key 的失败是否原子、可诊断且不会返回未认证数据？

### 8.3 Baseline 矩阵

至少比较：

| 代号 | 系统路径 | 目的 |
| --- | --- | --- |
| B0 | unencrypted TsFile | 性能上界与兼容基线 |
| B1 | whole-page AGCM | 标准认证页加密成本 |
| B2 | PGCM + decrypt all | 分离 frame 格式开销与选择性收益 |
| B3 | PGCM + selective packs + materialize | 单独测量减少解密量的收益 |
| B4 | PGCM + selective packs + `DeltaEncodedColumn` | 完整方案 |
| B5 | whole-page AGCM + `DeltaEncodedColumn` | 分离压缩执行收益 |

AES-CTR 可以作为“无认证性能参考”，但不能作为安全等价 baseline。若与 DuckDB/Parquet 比较，应固定
数据、compression ratio、查询和硬件，并明确系统目标不同，避免用跨系统数字制造不公平结论。

### 8.4 Workload 与指标

数据集应同时包含真实传感器数据和可控合成数据：稳定周期序列、随机游走、突变、乱序、高/低 null
density，以及 INT32/INT64 时间和值列。工作负载应覆盖 full scan、窄/宽时间范围、projection、过滤、
`COUNT/SUM/AVG/MIN/MAX`、高/低选择率、冷/热缓存、单线程和并发查询。

主要指标：

- end-to-end latency、throughput、p50/p95/p99；
- encrypted/decrypted bytes、authenticated frame 数、read amplification；
- storage amplification、compression ratio；
- allocated bytes、peak RSS、GC time；
- cycles/byte、instructions、LLC misses、memory bandwidth；
- 写入吞吐、flush/compaction/append 开销；
- 每个查询返回值与未加密 oracle 的逐值一致性。

方法学上应报告 CPU、内存、存储、JDK、JCE provider、OS、commit hash、page/pack 参数；每组先 warm-up，
至少重复 5--10 次，报告中位数和 95% confidence interval，并公开原始结果与运行脚本。随机运行顺序、
清理 page cache 与否、CPU frequency governor 和 NUMA 绑定都必须写清楚。

## 9. 与 CWI/DuckDB 工作的关系

### 9.1 DuckDB-SGX2

Ilaria Battiston、Lotte Felius 等人的 DuckDB-SGX2 将 encrypted Parquet（data at rest）与 Intel SGX2
（data in use）组合，在 TPC-H SF30 上分析 confidential analytical processing 的性能税。其重要观察
包括：压缩减少需要解密的数据量；配置不当、cache miss、NUMA 和 enclave paging 会显著放大开销。

本工作的继承点是“compression and encryption should be co-designed”，但系统边界不同：

| 维度 | DuckDB-SGX2 | Confidential-CompressIoTDB |
| --- | --- | --- |
| 数据格式 | Parquet/DuckDB analytical path | TsFile/IoTDB time-series path |
| data in use | SGX2 enclave 保护 | JVM 明文内存，不提供 TEE 保护 |
| 加密粒度 | columnar encrypted storage blocks/pages | whole Page 或 TS_2DIFF pack frame |
| 主要问题 | 端到端 confidential OLAP 与 enclave tuning | 认证粒度、选择性解密和压缩列直接计算 |
| 当前证据 | TPC-H SF30 系统实验 | 正确性测试与 64 KiB 微基准，完整实验待补 |

论文不能把本实现描述成 DuckDB-SGX2 的复现，也不能沿用其“under 2x”结论；它只能作为研究动机和
设计参照。

### 9.2 VCrypt 与 DuckDB data-at-rest encryption

VCrypt 强调 client-side fine-grained encryption、batch-at-a-time cryptography、vectorized/compressed
execution 和 nonce storage compression。DuckDB 1.4 的 data-at-rest encryption 则采用数据库/块级
AES-GCM 或 AES-CTR，并报告 provider 与实现选择对性能的影响。

本工作的差异化候选点是：在原生 time-series file format 中，把 `TS_2DIFF` pack 同时作为
authenticated-decryption unit 和 compressed-column execution unit，并处理 aligned bitmap/null 语义。
这仍需系统性的 prior-art search；在完成检索前，不应使用“first”或“首个系统”等绝对创新声明。

## 10. VLDB Journal 投稿对齐

### 10.1 当前官方规则映射

根据 2026-07-26 核对的 VLDB Journal 官方 author guidelines：

| 要求 | 本报告的处理方式 | 投稿动作 |
| --- | --- | --- |
| Springer 双栏 LaTeX | Markdown 只作为技术底稿 | 转为 Springer macro，选择 `twocolumn` |
| 总长度不超过 25 页 | 提供页面预算 | 所有正文、图表和参考文献一起压到 25 页内 |
| single-blind | 本报告不填写个人信息 | 投稿稿保留作者姓名、单位和联系方式 |
| 标题层级不超过三级 | 本报告只使用 H1/H2/H3 | LaTeX 只用 section/subsection/subsubsection |
| 初稿可交 PDF；终稿须源文件 | 当前为项目文档 | 保存 `.tex`、BibTeX、图源和 artifact scripts |
| 重叠工作披露 | 尚无声明 | 若为会议扩展稿，至少 30% 实质新增并附详细差异说明 |
| conflict of interest | 尚未收集 | 投稿系统中申报与 EIC/编委的冲突及性质 |
| 可读图表、禁止压缩字体取巧 | Mermaid 为设计草图 | 生成矢量 PDF，字体与正文一致 |

建议 24--25 页预算：

| 部分 | 页数 |
| --- | ---: |
| Abstract + Introduction | 2.5 |
| Background and Motivation | 2.0 |
| Threat Model | 1.0 |
| System Design and Format | 5.0 |
| Compressed Execution | 2.5 |
| Security Analysis | 2.0 |
| Implementation | 1.5 |
| Evaluation | 5.0 |
| Related Work | 1.5 |
| Limitations + Conclusion | 1.0 |
| References | 1.0 |
| **总计** | **25.0** |

### 10.2 推荐论文结构

1. Introduction：问题、关键观察、贡献和主要量化结果；
2. Background and Motivation：TsFile、TS_2DIFF、AEAD、DuckDB-SGX2/VCrypt；
3. Threat Model：攻击者能力、可信基和泄漏面；
4. System Design：双粒度策略、key hierarchy、writer/reader；
5. Encoding-Aware Authenticated Format：AGCM/PGCM、AAD 和兼容性；
6. Selective Decryption and Compressed Execution：算法、公式和复杂度；
7. Security Analysis：nonce、tamper、replay、crash recovery；
8. Implementation：代码路径和工程约束；
9. Evaluation：E1--E6、ablation、break-even model；
10. Related Work；
11. Limitations and Future Work；
12. Conclusion。

投稿级稿件必须在 Introduction 中给出可验证的量化主结论，例如“在选择率低于 X% 时减少 Y% 解密
字节并获得 Z 倍聚合加速”，但 X/Y/Z 只能来自完整实验，不能由当前 45 MiB/s 微基准推导。

## 11. 发布前工程路线图

### 11.1 P0：安全正确性

- 把 file/page/column identity 和关键 PageHeader 字段加入 AAD；
- 在文件早期 header 中持久化 fileId 与 wrapped DEK，设计 crash-safe 写入和版本迁移；
- 增加完整页面替换、replay、frame reorder、fuzz 和故障注入测试；
- 定义每 DEK nonce/message 上限、轮换策略和安全失败行为；
- 让旧 reader 通过明确 feature/version flag 拒绝新格式。

### 11.2 P1：论文核心性能路径

- 将 time predicate reader 接入 time-page selective pack decryption；
- 在 aggregate operator 中确认 `DeltaEncodedColumn` summary 被端到端使用，而不是中途物化；
- 缓存 `PGCM` frame directory，避免每取一个 pack 重复 inspect；
- 使用 JMH 拆分 encrypt、decrypt、frame parse、column construction 和 aggregate；
- 完成 B0--B5、E1--E6 以及 ablation study。

### 11.3 P2：可用性与生态

- 增加 C++/Python reader/writer 或明确 Java-only format feature；
- 设计 KMS/HSM 接口、key rotation、reencryption 和 audit metadata；
- 覆盖 compaction、cross-space merge、repair tools、CLI inspect 和备份恢复；
- 提供公开 artifact、数据生成器、benchmark scripts、raw results 和复现实验说明。

## 12. 结论

本 feature 已经完成从“占位式加密”到真实 AES-GCM AEAD 的替换，并把加密集成到 TsFile 的完整 Java
Page 读写路径。更重要的是，它证明了编码感知的加密边界可以进入实际 `ValuePageReader`：查询能够先
认证 aligned prefix，再只解密所需的 `TS_2DIFF` pack，并把解密结果保持为 `DeltaEncodedColumn` 供
压缩执行使用。该原型已经具备清晰的系统论文主线——**让存储认证粒度与压缩执行粒度协同**。

当前成果足以作为 feature merge、设计评审和论文原型的技术底稿，但还不足以直接支撑 VLDB Journal
投稿。投稿前最关键的两项工作是：第一，把 page identity、header 和 crash recovery 纳入密码学格式；
第二，完成端到端、多数据集、分选择率的系统实验，量化 pack-granular 方案的 break-even boundary。

## 参考资料

1. Ilaria Battiston, Lotte Felius, Sam Ansmink, Laurens Kuiper, and Peter Boncz.
   [DuckDB-SGX2: The Good, The Bad and The Ugly within Confidential Analytical Query
   Processing](https://doi.org/10.1145/3662010.3663447). DaMoN 2024.
2. Charlotte Felius and Peter Boncz.
   [VCrypt: Leveraging Vectorized and Compressed Execution for Client-side
   Encryption](https://doi.org/10.48786/edbt.2025.113). EDBT 2025.
3. DuckDB.
   [Data-at-Rest Encryption in DuckDB](https://duckdb.org/2025/11/19/encryption-in-duckdb),
   2025.
4. Morris Dworkin.
   [NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode
   (GCM) and GMAC](https://doi.org/10.6028/NIST.SP.800-38D), 2007. NIST 已宣布正在修订该文档；
   本报告状态日尚无正式 Rev.1 草案。
5. The VLDB Journal.
   [Submission Rules and Author Guidelines](https://www.vldb.org/vldb_journal/index.php/34-author-guidelines/submission-rules/48-submission-rules).
6. Springer Nature.
   [The VLDB Journal: Aims, Scope, and Author Resources](https://link.springer.com/journal/778).
