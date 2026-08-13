# Confidential CompressIoTDB 统一认证分段与压缩直接计算实现目标

> 类型：可独立执行的 Goal Prompt  
> 基线：`main` / `7894a9a`，上游导入基线为 `upstream-baseline` / `62a8a75`  
> 目标：实现面向 RLE、Dictionary、TS_2DIFF 的统一认证分段、查询感知选择性解密和压缩列直接计算，并对 G1/G2/G3 零回归目标进行可复现、不隐藏失败的实测与报告

---

授权与安全边界：

这是针对我方拥有或已获得明确测试授权的本地源代码仓库开展的防御性安全工程工作。
所有输入均为本地合成测试数据、单元测试 fixture 或该仓库自行生成的 TsFile。

不得访问、扫描、利用或测试任何外部系统、第三方服务、真实账户或网络目标；不得获取凭据、建立持久化、绕过访问控制、生成恶意软件、执行数据外传或规避检测；不得将本仓库中的测试工具泛化为针对其他系统的攻击工具。

任务产出仅限于安全格式设计、fail-closed 校验、缺陷修复、有限的本地负向测试和性能测量。

你需要在当前 Confidential CompressIoTDB 仓库中完成本目标。本文件是完整、独立的任务说明；执行时先核验仓库事实，再严格按照“统一设计、评审冻结、公共基础设施、三编码验证、查询集成、三门槛验收”的顺序推进。不得依赖未在本文件中定义的前置目标，也不得以当前 TS_2DIFF 原型替代统一设计。

## 0. 可行性结论

本项目的**功能目标和安全架构可行**，因为仓库已经具备压缩列直算、自然编码单元直接解码、分段列组合、AES-GCM 页加密以及 TS_2DIFF pack 选择性解密所需的大部分基础。真正尚未完成的是统一格式、安全绑定、RLE/Dictionary 接入、时间列与查询选择器接入、生命周期处理，以及可重复的系统实验。

实施顺序必须是：**先完成覆盖 RLE、Dictionary、TS_2DIFF 的统一设计并冻结公共合同，再修改或新增任何单编码 feature 实现。** 当前 TS_2DIFF/PGCM 修改只证明部分技术路径可运行，不构成正式实现基线，也不能反向决定统一格式。若它与冻结后的 descriptor、AAD、nonce、directory、manifest、adapter 或查询合同冲突，必须重构、迁移或删除，而不是为了保留现有代码牺牲统一性。

但是，“查询吞吐不降低、压缩率不降低、内存占用率不提高”三项同时成立，不应被当作无需验证的设计承诺。AES-GCM 的认证、tag、目录和索引具有不可消除的 CPU 与存储成本；只有当选择性读取、少解密、少物化和元数据压缩节省的成本覆盖这些开销时，三项才可能在指定工作负载上同时通过。项目负责人于 2026-08-13 决定：G1/G2/G3 继续作为原样报告的研究目标，但不再作为论文原型的结束前置条件。M8 的完成标准改为：冻结十次 full-profile 完整执行，原始数据和环境可追溯，分析器严格执行，并对噪声超限、失败或无效结果如实报告。确定性认证、nonce、parser 和 publication-barrier 回归仍是强制正确性条件，但不产生 G4 final gate。

本次冻结实验的 M8 收口状态为：**M8 COMPLETE WITH REPORTED INVALID STATISTICAL RUN**。该状态不表示 G1、G2 或 G3 PASS。

可行性分级如下。

| 子目标 | 当前证据 | 可行性 | 主要风险 |
| --- | --- | --- | --- |
| 统一 AES-GCM 认证分段 | 已有 `AES_GCM`、`AesGcmEnvelope`、`PageDataCrypto` 原型 | 高 | 当前 AAD 未绑定文件/Chunk/Page/列身份 |
| TS_2DIFF pack 选择性解密 | 已有 `Ts2DiffPackAead` 和 aligned value reader 路径 | 高 | 仅部分查询路径；当前仅在 outer compression 为 `UNCOMPRESSED` 时成立 |
| RLE 自然单元接入 | decoder 已能按完整 run/bit-packed run 生成 Column | 中高 | 需解析并重封装现有 RLE package，控制小 segment 的 tag 放大 |
| Dictionary 接入 | decoder 已能生成 `DictionaryColumn`，ID 流本身为 RLE | 中 | Dictionary 依赖、ID 到 entry block 的认证映射更复杂 |
| 压缩表示跨 segment 组合 | 已有 `SegmentedColumn`/`SegmentedColumnBuilder` | 高 | 需避免把密码学状态塞入 `Column` 层 |
| 查询自动选择 segment | 已有 page filter、pagination、直接 Column 路径 | 中 | 尚无统一 `QueryRequirement -> SegmentSelection` 路径 |
| 防替换、重排、删除和截断 | 尚无全局认证目录/manifest | 中 | 涉及文件格式、append、recovery、compaction |
| 查询吞吐零回归 | 无端到端 benchmark 证据 | 条件可行 | full scan 加密成本可能无法被选择性收益覆盖 |
| 编码压缩率零回归 | 压缩后加密可保持编码 payload 不变 | 高 | 若指标包含 tag/nonce/index 后的总文件大小，则不能天然成立 |
| 内存占用零回归 | 现有压缩列可避免物化 | 条件可行 | 当前解密/重组存在额外 `ByteBuffer` 和 byte array |

### 0.1 必须明确的物理边界

若“压缩率不降低”指编码器的压缩效果，则可以严格做到：加密发生在编码之后，安全模式下的 compressed plaintext 必须与无加密模式逐字节一致。

若“压缩率不降低”指包含 AEAD tag、nonce、segment directory 和 manifest 的**最终物理文件压缩率**，则仅靠加密无法保证。设无加密压缩数据大小为 `S_base`，segment 数为 `N`，仅 128-bit GCM tag 就至少增加 `16N` 字节，因此在不消除其他元数据或改进压缩的条件下：

```text
S_secure >= S_base + 16N + directory_overhead
```

本目标因此把“编码压缩率不降低”设为强制结束指标，同时把最终物理文件压缩率单独、完整计量。若项目负责人要求“最终文件大小也不得增加”，该项将升级为额外硬门槛；在没有补偿性压缩或元数据削减前，项目必须保持“未完成”，不能通过改口径规避。

### 0.2 结论适用范围

“不降低/不提高”只能在冻结的硬件、JDK、JCE provider、配置、数据集和查询矩阵上作出可证伪结论，不能外推为所有数据和所有查询的普遍定理。本目标要求逐 workload 过门，不允许用低选择率的收益平均掉 full scan 的退化。

### 0.3 统一设计先行的强制原则

这里的“先统一设计”不是先创建几个通用接口，而是必须在进入 feature implementation 前完成并评审以下闭环：

1. 一个可同时表达三种编码自然边界和依赖关系的 segment model；
2. 唯一的 descriptor、AAD serialization、key hierarchy、nonce lifecycle 和错误语义；
3. authenticated directory、manifest、append/recovery/compaction 状态机；
4. `QueryRequirement -> SegmentSelection -> EncryptedSegment -> VerifiedCompressedSegment -> Column` 的端到端合同；
5. RLE、Dictionary、TS_2DIFF 各自到公共合同的完整映射，包括 fallback；
6. format version、feature flag、新旧 reader/writer compatibility；
7. G1/G2/G3 结束指标的基线、公式、workload 和 PASS/FAIL 规则；
8. 当前 AGCM/PGCM/TS_2DIFF 工作区代码的逐文件处置表：保留、重构、替换或删除。

在上述设计通过评审前：

- 不继续扩展 `Ts2DiffPackAead`；
- 不为 RLE 或 Dictionary 各写一套临时 envelope；
- 不把现有 PGCM layout 宣布为正式兼容格式；
- 不以“后续再抽象”为由提交新的单编码安全逻辑；
- 只允许做只读分析、基线记录、实验性验证和设计文档工作。

设计冻结后允许修改任何现有 TS_2DIFF 加密代码。判断标准是公共合同和 G1/G2/G3 结束指标，而不是最小化当前原型 diff。

---

## 1. 仓库事实基线

### 1.1 可审计历史

仓库以 `upstream-baseline` 标签记录 IoTDB 与 TsFile 的导入树，当前已提交优化从该标签顺序演进到 `main`。性能验收不得拿未经控制的最新上游作为基线，而应使用以下两个基线：

- **B0：** `7894a9a`，即当前已提交的 Confidential CompressIoTDB，安全功能关闭；
- **Boff：** 最终实现编译进代码、但安全 feature flag 关闭的路径。

`Boff` 必须先与 `B0` 等价，防止仅仅引入抽象就让非加密模式退化。`upstream-baseline` 只用于说明本项目相对 Apache 上游新增了什么，不作为 G1/G2/G3 结束门槛的直接性能对照。

### 1.2 已提交的压缩直接计算基础

当前仓库没有名为 `CompColumn` 的统一类。本目标中的 `CompColumn` 是对现有压缩 `Column` 体系的统称：

| 现有结构 | 可复用能力 |
| --- | --- |
| `DeltaEncodedColumn` | 保持 TS_2DIFF residual bit-packed；支持 region、positions、仿射变换和 SUM summary |
| `RunLengthEncodedColumn` | 保持重复值与逻辑长度，不展开完整数组 |
| `DictionaryColumn` | 保持 dictionary + ids 表示，支持投影和 compact |
| `SegmentedColumn` | 组合多个异构但逻辑连续的压缩/普通 Column |
| `SegmentedColumnBuilder` | 在 page reader、scan、join 等路径中追加完整 segment 或 region |
| `Decoder.readColumn` | 让 TS_2DIFF、RLE、Dictionary decoder 直接产生上述 Column |
| `EncodedColumnFilterUtils` | 对 RLE、Dictionary、SegmentedColumn 复用编码结构进行过滤 |

IoTDB 侧已经在 scan、join、filter、aggregation 和部分 expression 路径中保留或消费这些 encoded columns。因此本目标不新建一套“安全 CompColumn”，也不复制压缩算子；解密器只负责把密文转换为已认证的压缩 segment，再由 encoding adapter 产出现有 Column。

### 1.3 当前工作区加密原型

当前未提交工作区已经包含：

- JCE `AES/GCM/NoPadding` 实现；
- `AGCM v1` 整页 envelope，固定增加 39 字节；
- `PGCM v1` TS_2DIFF pack envelope，外层 header 为 18 字节，每 frame 约增加 63 字节；
- 每 TsFile 随机 DEK，并由外部 master key 封装到 footer metadata；
- `PageWriter`、`TimePageWriter`、`ValuePageWriter` 和相应 reader 的加解密接入；
- aligned value page 的 prefix 先解密、TS_2DIFF pack 按需解密，并直接构造 `DeltaEncodedColumn`；
- `ForceAppendTsFileWriter` 复用已有文件 DEK。

这证明了竖直切片可行，但它仍是实验原型，不是本目标的正式安全格式。统一设计冻结前不得在其上继续叠加单编码 feature；冻结后必须按逐文件处置表审计，符合公共合同的实现才可复用，其余部分直接重构或替换。

### 1.4 当前已确认缺口

| 缺口 | 代码事实 | 后果 |
| --- | --- | --- |
| 外部身份未进入 AAD | `AES_GCM` 只认证 envelope 自身 header；PGCM 只绑定 frame ordinal/数量/页面尺寸 | 同一 DEK 下跨文件、列、Page、Chunk 替换尚不能完整阻止 |
| 无认证全局 segment directory | 仓库中不存在 `SegmentDescriptor`、authenticated index 或 manifest | 删除、截断、跨页移动和索引欺骗没有统一证明 |
| nonce 为每 envelope 随机存储 | 每 frame 带 12-byte nonce | 存储放大较高，且“绝不重复”只能依赖概率而非分配器不变量 |
| wrapped DEK 仅在 footer metadata | reader 通过文件 metadata 取得 DEK | 未正常写完 footer 的恢复与密钥发现不完整 |
| TS_2DIFF 选择性路径范围有限 | 主要落在 aligned `ValuePageReader`；时间页普通路径可能完整重建 | 尚不能声称时间谓词端到端选择性解密 |
| outer compressor 限制 | 只有 `CompressionType.UNCOMPRESSED` 才走 pack envelope | Snappy/LZ4/ZSTD 等页面仍回退整页解密/解压 |
| RLE/Dictionary 没有 segment AEAD | 当前只有 TS_2DIFF pack framing | 未满足三编码统一目标 |
| benchmark 不是系统基准 | 仅有一个 JUnit 64 KiB round-trip smoke test | 不能证明吞吐、内存或 break-even point |
| 当前测试基线未绿色 | 最新本地 Surefire 报告中 AES-GCM 测试有 3 个失败，根因为错误消息资源解析成 `MissingResourceException` | 在修复并重跑前不能把当前工作区称为可交付实现 |

---

## 2. 强制执行原则

- 必须先完成并评审 RLE、Dictionary、TS_2DIFF 的统一设计，再修改或新增单编码 feature 实现；
- 现有 TS_2DIFF/PGCM 只作为设计输入，冻结前停止扩展，冻结后按公共合同重构、替换或删除；
- 统一 descriptor、AEAD、AAD、nonce、directory、manifest 和失败语义，但不强制三种编码采用相同物理 segment 边界；
- `CompColumn` 映射到真实 `Column`/`SegmentedColumn` 体系，不新增平行列框架，不承载密码学状态；
- `EncryptedSegment` 属于安全存储层，不得实现 `Column`，不得被执行算子直接消费；
- 只有经过认证并转换成 `VerifiedCompressedSegment` 的数据才能交给 encoding adapter；
- 正式交付采用 versioned integrated format；sidecar 只允许用于一次性格式实验，不算里程碑交付；
- 查询支持按 P0/P1 分级，先覆盖真实 page/scan/filter/pagination/aggregation，再扩展 window halo；
- 仅有独立 AEAD frame 不算完整安全设计，position/dependency directory 和 file manifest 必须认证；
- G1/G2/G3 结束指标独立、统计化并逐 workload 判断，不允许相互抵消；
- 统一密码学实现、编码感知分段、查询自动选择、认证后压缩直算、认证失败 fail closed、不引入 TEE。

设计与实现的关系固定为：

```text
仓库事实审计
  -> 三编码统一设计
  -> 设计评审与冻结
  -> 当前 TS_2DIFF 原型处置/公共基础设施实现
  -> TS_2DIFF、RLE、Dictionary 依次验证同一合同
  -> 查询集成与三门槛优化
```

“TS_2DIFF 先实现再抽象”的路线明确禁止。

---

## 3. 最终系统目标

在不改变 Confidential CompressIoTDB 现有压缩编码和查询语义的前提下，为 RLE、Dictionary、TS_2DIFF 建立同一套 versioned authenticated-segment 存储协议，使物理查询可以根据时间范围、逻辑位置、过滤结果、projection、pagination 和聚合需求，只读取、认证并解密必要 segment，再把结果作为现有压缩 Column 交给执行引擎。

最终系统必须同时满足：

1. 在 feature 实现前完成并冻结覆盖三种编码的统一设计；
2. 三种编码共享同一 AEAD、AAD、nonce、目录、manifest 和错误语义；
3. 三种编码按各自格式选择自然 segment，不强制同一物理边界；
4. 查询方不接受用户手写 segment ordinal，而是从查询需求自动推导；
5. position、依赖、顺序和关键统计信息都处于认证覆盖内；
6. 解密后的自然编码单元继续表示为 `DeltaEncodedColumn`、`RunLengthEncodedColumn`、`DictionaryColumn` 或其 `SegmentedColumn` 组合；
7. feature 关闭时保持旧格式和旧路径；
8. feature 开启时通过第 5 节 G1/G2/G3 结束门槛。

### 3.1 非目标

本项目不声称提供：

- 同态加密或在密文上直接执行任意算术；
- TEE、SGX 或对已控制 JVM/数据库进程/操作系统的内存保护；
- 完全隐藏访问模式、查询选择率、I/O 时序和结果大小；
- 在没有外部可信版本号、对象存储条件写或远程见证时，阻止整文件回滚；
- 真实操作系统掉电、设备故障、设备缓存丢失或文件系统崩溃一致性验证；本原型只评估
  进程级中断和重启后的认证边界恢复；
- 一开始覆盖所有 TsFile encoding；
- 只靠一次微基准证明系统级零回归。

### 3.2 生命周期评估范围

**OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED**

项目负责人于 2026-08-03 将真实 OS/power-loss 与设备故障实验移出本论文原型范围。已有
十二点独立 JVM failpoint 矩阵和 1000-cycle append/rewrap/reopen lifecycle/nonce audit
继续作为进程级生命周期证据；它们不评估真实掉电、设备缓存丢失或文件系统崩溃一致性。
真实 host interruption 不是本目标、M7 退出条件或 Definition of Done 的组成部分，不能记录为
PASS、FAIL 或 `HOST VALIDATION REQUIRED`。

---

## 4. 威胁模型和安全不变量

### 4.1 攻击者能力

攻击者可读取、修改、删除、复制、替换、重排或截断磁盘上的 TsFile、segment、page body、索引和 metadata；可把同一 key domain 内的合法密文移动到另一文件、Chunk、Page 或列；可提供错误 master key；可触发进程级异常中断与后续 append/recovery。真实操作系统掉电、设备缓存丢失和文件系统崩溃一致性不在本原型的实证评估范围内。

攻击者不能直接读取受信任进程内的 master key、root DEK 或已经认证的明文，也不能修改正在正确执行的受信任代码。

### 4.2 必须成立的安全不变量

- 每一个对查询语义有影响的 segment 在使用前都通过 AEAD 认证；
- `fileId/chunkGroup/chunk/page/column/encoding/dataType/segmentOrdinal/logicalRange/dependency/version/featureFlags` 均进入规范化 AAD 或其认证 commitment；
- 每个 AEAD key domain 内 nonce 唯一；append、recovery、rewrite、compaction 不复用旧 nonce；
- segment directory、dictionary directory、关键统计和 file manifest 得到认证；
- dictionary ID segment 绑定 dictionary version/root；TS_2DIFF segment 绑定 restart state；RLE segment 绑定 bit width 和完整 run 边界；
- 删除、复制、重排、跨身份移动、非法重叠、越界和截断都被检测；
- wrong key、未知 version、非法 feature combination 和认证失败均终止查询；
- 不把认证失败降级成 null、空页、缺失数据或普通 decompression error；
- API 不产生“查询成功但结果不完整”的状态。对流式结果，必须使用查询级提交/abort 语义或先验证所有选中 ciphertext commitments，再发布结果。

### 4.3 泄漏模式

- **STRICT：** segment statistics 与目录敏感字段加密，只公开定位所必需的最小信息；
- **PERFORMANCE：** 允许公开经过批准的 time range、logical count、offset/length 等元数据，但所有公开字段仍必须认证；
- 每种模式必须列出泄漏项，实验结果不得混用两种模式。

### 4.4 回滚边界

manifest 可阻止文件内部拼接、删除和重排，但攻击者把整份旧文件连同旧 manifest 一起回滚时，需要外部可信 generation 才能检测。本目标要求提供 `externalGeneration`/`fileEpoch` 接口和验证钩子；未配置外部信任源时必须明确报告“整文件回滚不在保护范围”。

---

## 5. G1/G2/G3 三项硬结束门槛

### 5.1 统一测量协议

三项门槛共享同一实验合同：

- 固定 B0 commit、最终 commit、编译参数、CPU、NUMA、内存、磁盘、OS、JDK 和 JCE provider；
- 禁止用不同 page size、encoding 参数或 cache 状态做不对称比较；
- 数据集至少包含真实传感器数据和可控合成数据；
- 合成数据覆盖稳定周期、长 run、低/高 cardinality、随机游走、突变、乱序和不同 null density；
- 覆盖 RLE、Dictionary、TS_2DIFF，aligned/non-aligned，INT32/INT64/FLOAT/DOUBLE/TEXT 的合法组合；
- 覆盖 cold/warm cache、单线程与并发、窄范围/中范围/full scan；
- 每组独立 warm-up，随机交错运行 B0/Boff/secure，至少 10 个有效重复；
- 输出逐次原始 CSV、median、p95/p99、95% paired bootstrap confidence interval；
- 先用重复 B0 测量噪声 `epsilon`，`epsilon` 上限为 1%；环境噪声超过 1% 时该轮实验无效；
- correctness 与 security 先通过，再统计性能。错误结果的快路径不计性能。

### 5.2 G1：查询吞吐不降低

定义每个 workload `w` 的吞吐比：

```text
T_ratio(w) = median(QPS_secure(w)) / median(QPS_B0(w))
```

通过条件：

1. 每个 P0 workload 的 `T_ratio(w) >= 1.00`；
2. 95% 配对置信区间下界 `>= 1 - epsilon`；
3. 不允许只看 geomean，不允许用低选择率收益掩盖 full scan 退化；
4. p95/p99 latency 不得出现超过 `epsilon` 的显著退化；
5. `Boff/B0` 也必须通过同样门槛。

P0 workload 至少包括：

- point/narrow/1%/10%/50%/100% 时间范围；
- projection、time filter、value filter、组合 filter；
- `OFFSET/LIMIT`；
- `COUNT/SUM/AVG/MIN/MAX`；
- encoded-column 能直接执行和必须 fallback 的两类查询；
- 1、4、16 并发读取；
- 每种编码至少一个最有利、一个中性、一个最不利数据分布。

任何 P0 workload 稳定低于 1.00，G1 失败。可以继续优化、调大 segment、选择 whole-page fallback 或缩小“支持矩阵”，但不得把失败 workload 从报告中删除。

### 5.3 G2：压缩率不降低

定义编码 payload 压缩率：

```text
C_payload = logical_raw_bytes / encoded_plaintext_bytes
```

通过条件：

1. 相同 encoder、page 和输入下，secure path 加密前的 `encoded_plaintext` 与 B0 逐字节一致；
2. 每个数据集/编码的 `C_payload_secure >= C_payload_B0`；
3. 不能把 nonce、tag 或 index 排除后称为“最终文件无开销”。

同时必须报告：

```text
C_file = logical_raw_bytes / total_tsfile_bytes
storage_amplification = total_secure_bytes / total_B0_bytes
```

默认结束门槛中的“压缩率不降低”指 `C_payload`，因为它衡量编码压缩是否被安全分段破坏。若评审或项目负责人把“压缩率”定义为 `C_file`，则额外要求 `C_file_secure >= C_file_B0`；该要求在当前格式下预计失败，必须依靠 derived nonce、compact directory、segment 合并或补偿性压缩真实达到后才能结束。

### 5.4 G3：内存占用率不提高

分别测量并约束：

- process peak RSS；
- JVM peak live heap/old-gen；
- allocated bytes/query；
- direct buffer 峰值；
- GC pause 与 GC time。

对每个 P0 workload 定义：

```text
M_ratio(metric, w) = median(metric_secure(w)) / median(metric_B0(w))
```

通过条件：

1. peak RSS 和 peak live heap 的 point estimate 均 `<= 1.00`；
2. allocated bytes/query 和 direct-buffer peak 均 `<= 1.00`；
3. 95% 配对置信区间上界 `<= 1 + epsilon`；
4. 不能通过降低并发度、减小返回结果或触发更多磁盘 spill 来伪造内存通过；
5. `Boff/B0` 同样不得提高。

为满足该门槛，实现必须采用 bounded directory、复用 buffer、slice/duplicate、流式 AEAD、及时释放与 key zeroization；禁止长期同时保留 ciphertext、decrypted encoded bytes 和 fully materialized values 三份数据。

### 5.5 确定性安全回归与 G4 范围

**G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED**

coverage-guided campaign 和独立人工安全审查不属于本论文原型完成条件。以下确定性安全、
nonce、authentication、parser mutation 和 publication-barrier 回归仍必须保留并通过，但
只能作为功能/正确性证据，不能产生 G4 PASS：

- AES-GCM known-answer、wrong-key、bit flip、tag flip、nonce/length/version 篡改测试通过；
- 跨文件、ChunkGroup、Chunk、Page、列、编码、data type、segment ordinal 的替换测试全部失败关闭；
- segment 删除、复制、重排、重叠、截断、尾部追加垃圾均被检测；
- position index、statistics、dictionary directory、dictionary content、TS_2DIFF restart、RLE bit width 篡改均被检测；
- append/recovery/compaction 压测中不存在同 key nonce 重复；
- 认证失败不返回成功结果，不缓存失败明文，不触发未加密 fallback；
- parser 对畸形长度、整数溢出、OOM 诱导和确定性 mutation 输入有界失败；
- key 不写日志，不通过异常泄露；DEK 有明确创建、封装、轮换、销毁和 append 规则；
- 明确记录未保护的 JVM 内存、访问模式和无外部见证时的整文件回滚。

统一范围状态：

```text
COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED
INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED
G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED
```

### 5.6 结束判定规则

G1、G2、G3 必须分别给出 PASS/FAIL 和原始证据。没有数据等同于 FAIL；平均值抵消、仅报告最佳配置、只跑微基准或把错误结果当作缺失值，均不能结束目标。历史 artifact 中的 G4 状态字段必须保留为 `OUT OF SCOPE — NOT EVALUATED`，不得输出 G4 PASS。

---

## 6. 统一架构

```text
SQL / physical operator
        |
        v
QueryRequirementExtractor
        |
        v
AuthenticatedSegmentSelector <--- authenticated directory / statistics
        |
        v
SegmentReader -> EncryptedSegment
        |
        v
AuthenticatedSegmentCodec -> verify AAD/tag -> VerifiedCompressedSegment
        |
        v
EncodingSegmentAdapter (RLE / Dictionary / TS_2DIFF)
        |
        v
existing Column: RLE / Dictionary / Delta / Segmented
        |
        v
existing filter / projection / aggregation / expression operators
```

安全存储层只认识 bytes、descriptor、key、nonce、AAD 和认证状态；压缩执行层只接收已经认证并完成 encoding 适配的现有 `Column`。二者不得循环依赖。

### 6.1 数据状态与类型边界

必须区分三种状态：

```text
EncryptedSegment
  -- AuthenticatedSegmentCodec.open() -->
VerifiedCompressedSegment
  -- EncodingSegmentAdapter.toColumn() -->
CompColumn / existing Column
```

- `EncryptedSegment` 表示 descriptor 与 ciphertext range/ref，属于不可信存储输入；
- `VerifiedCompressedSegment` 表示已经完成身份绑定、AAD 和 tag 验证的编码明文，是安全层交给编码层的唯一能力对象；
- `CompColumn` 是对 `DeltaEncodedColumn`、`RunLengthEncodedColumn`、`DictionaryColumn`、`SegmentedColumn` 等现有压缩 Column 的统称，属于查询执行层；
- authentication failure 不得构造或返回 `VerifiedCompressedSegment`；
- adapter 只能接受 `VerifiedCompressedSegment`，不得接受任意 ciphertext 或未认证 byte buffer。

以下边界是强制要求：

- `EncryptedSegment` 不得实现 `Column`；如果保留 `EncryptedColumn` 名称，它也只能表示 source/ref，不得实现 `Column`；
- `CompColumn` 不得保存 key、nonce、tag、ciphertext、decryptor 或 authentication state；
- `Column.getInt/getLong/getBinary/getRegion/getPositions` 等方法不得隐式触发 I/O、密钥获取、认证或解密；
- query operator 不得直接接触密钥或未认证 bytes；
- dictionary 等共享依赖由 selector/reader 验证后组合，不得把依赖解析隐藏在 Column getter 中；
- 安全层负责 ciphertext 生命周期和明文 buffer 清理，执行层只负责压缩表示与算子语义。

### 6.2 核心抽象

建议以仓库命名风格落地以下职责；最终类名可调整，但职责不可丢失。

| 抽象 | 职责 |
| --- | --- |
| `FileCryptoContext` | fileId、format version、root DEK、nonce domain、key id、policy |
| `SegmentDescriptor` | 物理位置、逻辑范围、身份、encoding/data type、依赖和 ordinal |
| `EncryptedSegment` | descriptor + ciphertext range/ref；不实现 `Column` |
| `VerifiedCompressedSegment` | 已认证的 encoded plaintext + descriptor；不包含 key，不是执行层 Column |
| `AadEncoder` | 对 descriptor 做唯一、规范、跨版本明确的 byte serialization |
| `NonceAllocator` | 在 key domain 内分配唯一 nonce，并支持 append/recovery |
| `AuthenticatedSegmentCodec` | 通用 AEAD seal/open；open 成功后返回 `VerifiedCompressedSegment`，不理解具体 encoding |
| `SegmentDirectory` | logical/time range 到 offset/length/ordinal 的映射 |
| `FileManifest` | 认证目录 root、segment count、总 logical range、文件完成状态 |
| `EncodingSegmentAdapter` | 识别自然边界、依赖、logical count，并把 `VerifiedCompressedSegment` 转为现有 Column |
| `QueryRequirement` | time/logical range、projection、filter、pagination、aggregate、halo |
| `SegmentSelection` | 必选 segment、依赖 segment、可跳过 segment 及理由 |

### 6.3 SegmentDescriptor 最小字段

每个 descriptor 至少表达：

```text
formatVersion
fileId, fileEpoch
chunkGroupOrdinal, chunkOrdinal, pageOrdinal, columnOrdinal
measurementIdentityCommitment
encodingType, dataType, segmentKind
segmentOrdinal
logicalStart, logicalCount
timeMin/timeMax or commitment, when enabled
ciphertextOffset, ciphertextLength, plaintextLength
dependencyId, dependencyVersion, dependencyRoot
compressionType, featureFlags
keyEpoch, nonceCounter
```

offset、length 等可在 directory 中 delta/varint 编码，避免每 frame 重复存储；但逻辑上的字段必须进入 AAD 或被 manifest 间接认证。

### 6.4 AAD

AAD 必须使用规范化二进制编码，固定字段顺序、endianness、缺省值和版本，不得使用 Java `toString()`、对象 hash 或 locale-sensitive serialization。

建议：

```text
AAD = domainSeparator || canonical(FileIdentity) || canonical(SegmentDescriptor)
```

`domainSeparator` 区分 page segment、dictionary、directory、manifest 和 wrapped key，防止跨对象类型替换。不能只认证 frame 内部的 ordinal 和 size。

### 6.5 Key 与 nonce

- 每个新 TsFile 生成随机 root DEK，由 master key/KMS key 封装；
- 从 root DEK 通过 HKDF 分离 `segmentKey`、`manifestKey` 和需要时的 `nonceKey`，禁止同 key 多用途；
- nonce 优先采用 `nonceDomain || counter` 派生，不在每个 frame 重复存储 12-byte nonce；
- counter 单调且有硬上限；接近上限时拒绝写入并轮换 key epoch；
- append 在写新数据前持久化新的 key epoch/nonce reservation；crash recovery 不得回退到可能已经使用的 counter；
- compaction/rewrite 输出新 fileId、新 root DEK 和新 nonce domain，绝不复制旧 `(key, nonce)`；
- wrapped DEK/key id/fileId 的可恢复记录放在文件早期 versioned crypto header，并由 footer manifest 再次 commitment；
- master key 不直接加密 page，root DEK 不以明文进入 metadata、日志或异常。

### 6.6 Authenticated directory 与 manifest

P0 采用“紧凑目录整体认证 + file manifest”的方案：

- page/local directory 记录 segment 的 logical range、offset、length、kind 和 dependency；
- directory 使用独立 AEAD 或 MAC 认证；
- footer manifest commitment 所有 page directory root、segment 数、文件 logical end、crypto header 和完成标记；
- reader 在使用任何 unauthenticated statistics 做 skip 前先验证对应 directory/manifest；
- append 生成新 manifest generation，旧 generation 只作为恢复输入，不与新结果混合；
- 超大文件若目录加载违反 G3，再引入分层/Merkle directory；不在第一阶段过早实现完整 Merkle tree。

---

## 7. 三类编码的实际映射

### 7.1 RLE

仓库 RLE 是 hybrid RLE/bit-packing：一个外层 package 含共享 bit width 和多个 `rle-run`/`bit-packed-run`。`IntRleDecoder` 与 `LongRleDecoder` 已能把一个完整内部 run 直接返回为 `RunLengthEncodedColumn` 或普通 packed value Column。

实现规则：

- segment 只能由一个或多个**完整内部 run**组成，不得在 varint header、repeated value 或 bit-packed payload 中切断；
- 共享 bit width 作为认证依赖写入 descriptor/AAD；
- 长重复 run 保持单 segment；连续小 run 可按目标 ciphertext 大小合并，降低 tag 放大；
- 一个 bit-packed run 是最小原子单元；
- directory 记录每个 segment 的 logical count，使范围查询不解密前序 run；
- 解密后复用 RLE decoder/direct-column 路径，重复 run 保持 `RunLengthEncodedColumn`；
- 跨 segment aggregate 在现有 `SegmentedColumn`/aggregation 工具中合并，不展开全列。

RLE segment size 不能写死。writer 根据 encoded bytes、logical count、查询粒度和 tag overhead 选择 4--64 KiB 的候选目标，并由实验确定默认值。

### 7.2 Dictionary

仓库 Dictionary 格式是 `<map><indexes>`，其中 indexes 由 `IntRleEncoder` 编码。本目标将其明确拆成两类依赖对象：

- `DICT_VALUES`：dictionary entries 或连续 entry blocks；
- `DICT_IDS`：一个或多个完整 RLE ID run/group。

规则：

- 每个 ID segment 的 AAD 绑定 `dictionaryId/version/root`；
- dictionary directory 记录 entry id 到 value block 的映射并经过认证；
- `COUNT` 或仅依赖 null/position 的查询可以不解密 dictionary values；
- 需要输出/比较值时，先认证 ID segment，收集实际引用 id，再只读取相应 dictionary value blocks；
- 解密后的 ids 和 dictionary 复用现有 `DictionaryColumn`；如只加载子集，必须显式 remap id 并验证映射，不允许缺失 entry 被解释为 null；
- dictionary 替换、entry reorder、id 越界、错误 version 和跨页复用均 fail closed；
- 第一可交付版本可把整个 map 作为一个 `DICT_VALUES` segment，以正确性优先；最终性能版本再按 entry block 细分，但两者使用同一 dependency contract。

### 7.3 TS_2DIFF

TS_2DIFF 默认 block size 为 128；每个 pack 已含 count、width、min delta 和 first value，天然具有 restart state。当前 `Ts2DiffPackAead` 已证明 pack 可独立解密并通过 `DeltaBinaryDecoder.readColumn` 变成 `DeltaEncodedColumn`。

实现规则：

- 一个或若干连续完整 pack 组成 segment；默认从一个 pack 起步，再用实验决定是否合并；
- count、width、min delta、first value 及方向/定点参数都在 ciphertext 内并由 tag 认证；
- descriptor 绑定 pack logical start/count、data type 和 column identity；
- aligned bitmap/prefix 使用独立认证 segment，不再作为无身份的 frame 0；
- time page 与 value page 共用 adapter 和 format；
- time predicate reader 根据认证 time directory 选择 pack，不能在普通路径中静默 decrypt all 后仍声称 selective；
- 已解密 pack 继续使用 `DeltaEncodedColumn.getSumSummary` 等路径，避免 absolute-value array；
- FLOAT/DOUBLE 的定点和 raw-bit fallback 语义必须与现有 `FloatDecoder` 完全一致。

### 7.4 Outer compression

当前 pack 选择性路径只适用于 `CompressionType.UNCOMPRESSED`。实现必须显式区分：

- **segment-capable mode：** encoding segment 独立加密；若启用 outer compressor，则每个 segment 独立压缩，不能跨 segment 建立压缩依赖；
- **whole-page fallback：** 现有 Snappy/LZ4/ZSTD/GZIP 页面可继续 compress-then-AEAD，但不声称 segment selective；
- writer 只能在通过 G1/G2/G3 的前提下自动选择 mode；
- 实验必须把 outer compressor 作为独立自变量，不能拿 `UNCOMPRESSED` secure path 与 compressed B0 比较。

---

## 8. 查询路径

### 8.1 QueryRequirement

从真实查询路径抽取：

```text
timeRanges
logicalRanges
projectedColumns
valuePredicateCapabilities
offset, limit
aggregationKind
windowPreceding, windowFollowing
scanOrder
strictLeakageMode
```

selector 输出数据 segment 与 dependency segment 集合，而不是让上层指定 segment ordinal。

### 8.2 P0 查询范围

P0 必须端到端支持：

- aligned 与 non-aligned scan；
- time range 与连续 logical range；
- projection；
- time/value filter；
- `OFFSET/LIMIT`；
- `COUNT/SUM/AVG/MIN/MAX`；
- page deletion/null bitmap；
- ascending/descending scan；
- 多 segment 结果拼接；
- feature-off 与旧文件读取。

### 8.3 P1 查询范围

- window function 的 preceding/following halo；
- 非连续 position selection 的最小 segment cover；
- 多列共享 time selection；
- dictionary predicate 的 id-domain evaluation；
- compaction/repair/CLI inspect 的 segment-aware fast path。

P1 不影响三编码基础功能的完成，但若论文声称支持 window 或完整 IoTDB query coverage，相应项必须在投稿前升级为 P0。

### 8.4 读取与执行流程

1. 读取 crypto header，解析 key id/fileId/version；
2. 获取/解封 root DEK，验证 manifest generation；
3. 读取并认证相关 page directory；
4. 从 predicate、pagination、projection 和 aggregate 推导 `SegmentSelection`；
5. 合并相邻 ciphertext range，减少小 I/O；
6. 验证 descriptor/AAD/tag，只解密选中 segment 与依赖；
7. adapter 产生现有压缩 Column；
8. `SegmentedColumnBuilder` 组合 logical result；
9. 现有 filter/aggregation/expression 消费压缩表示；
10. 查询成功提交，或在任一认证失败时整体 abort。

### 8.5 Fallback 规则

- 旧文件、未支持 encoding、跨 segment outer compression 或不支持 direct-column 的 operator 可走 whole-page/普通 materialization；
- fallback 必须可观测，记录 reason code 和字节量；
- 安全模式下 fallback 仍必须使用认证加密，绝不能回退到未认证解密或未加密读取；
- G1/G3 评估必须包含 fallback workload。

---

## 9. 文件格式与兼容性

### 9.1 格式版本

当前 `AGCM v1`/`PGCM v1` 仅作为原型读取兼容候选。正式格式使用新的 file feature/version 和 segment envelope version，禁止在不改 version 的情况下改变 AAD 或 nonce 语义。

正式文件至少包含：

```text
CryptoHeader(fileId, formatVersion, keyId, wrappedRootDEK, noncePolicy, flags)
Chunk/Page headers
AuthenticatedSegmentContainer(directory, ciphertext frames)
AuthenticatedFileManifest(directory roots, counts, logical end, generation, completion marker)
```

### 9.2 兼容矩阵

| 文件 | 新 reader | 旧 reader |
| --- | --- | --- |
| 旧未加密 TsFile | 必须支持 | 支持 |
| 旧 legacy encryption | 必须保持已有语义或明确拒绝 | 按旧能力 |
| AGCM/PGCM v1 原型 | 测试期可迁移读取；发布前决定是否保留 | 明确不支持 |
| 正式 authenticated-segment 文件 | 支持 | 通过 file feature/version 明确拒绝，不能误报压缩损坏 |

### 9.3 Writer 生命周期

- new file：生成 fileId/root DEK，先持久化 crypto header，再写 page；
- flush：segment directory 与数据原子对应，不留下可被当成完整页的半成品；
- close：写 manifest 与 completion marker；
- force append：验证旧 manifest，创建新 generation/key epoch，续写 nonce domain；
- crash recovery：只接受最后一个完整认证边界，绝不复用可能已消费的 nonce；
- compaction/rewrite：输出新 fileId/root DEK/manifest，不复制旧 segment ciphertext 到新身份后继续使用旧 AAD；
- key rotation：支持 metadata-only rewrap root DEK；数据 key 轮换需要显式 rewrite 或多 epoch key table。

---

## 10. 具体代码落点

### 10.1 TsFile 安全基础设施

优先演进现有类，而不是另起平行实现：

- `encrypt/AES_GCM.java`：增加 external AAD、caller-supplied/derived nonce 和 key separation API；
- `encrypt/AesGcmEnvelope.java`：升级 version，移除每 frame 重复字段，保留严格 parser；
- `encrypt/PageDataCrypto.java`：演进为通用 authenticated segment dispatch；
- `encrypt/Ts2DiffPackAead.java`：迁移到统一 codec，保留 adapter 逻辑，删除独立安全协议；
- 新增 `encrypt/segment/` 下的 context、descriptor、`EncryptedSegment`、`VerifiedCompressedSegment`、AAD、nonce、directory、manifest、selector 核心；
- `EncryptUtils`/`EncryptParameter`：引入 key id/provider/epoch，减少全局静态 key cache 的长期驻留；
- 中英文 i18n key 必须成对更新，异常路径测试必须实际加载打包资源。

### 10.2 TsFile Writer/Reader

- `TsFileIOWriter`、`TsFileWriter`、v4 writer：管理 file crypto context、早期 header、manifest 和 generation；
- chunk/page writer：传播完整身份 ordinal，调用 encoding adapter；
- `TsFileSequenceReader`：验证 crypto header/manifest，按 feature version 分派；
- `ChunkReader`、`LazyLoadPageData`：缓存已认证 directory，执行 range read 与 bounded buffer reuse；
- `TimePageReader`、`PageReader`、`ValuePageReader`、aligned page reader：接入 selector 和直接 Column；
- `ForceAppendTsFileWriter`、restorable writer：实现 nonce-safe generation 恢复；
- compaction writer/reader：显式传入输出文件的新 crypto context。

### 10.3 Encoding Adapter

- `RleSegmentAdapter`：解析外层 package 与完整内部 run；
- `DictionarySegmentAdapter`：拆 map/value blocks 与 RLE ID segments；
- `Ts2DiffSegmentAdapter`：复用当前 pack parser/direct column；
- 公共 adapter contract 必须在三个实现前冻结，并有同一组 contract tests。

### 10.4 IoTDB 执行层

优先复用当前已经修改的：

- `SeriesScanOperator`、`AlignedSeriesScanOperator`、table scan；
- time join；
- `FilterAndProjectOperator`；
- `CompressedColumnAggregationUtils` 与 tree/table accumulators；
- encoded-column expression transformer。

执行层新增的主要内容应是 query requirement/selection hint、fallback telemetry 和查询级 abort，不是重新实现密码学。

---

## 11. 分阶段实施计划

### M0：冻结事实基线与统一设计输入

交付：

- 记录 B0 commit、硬件/JDK/JCE/config；
- 保存当前未提交加密 diff、测试报告和格式文档，避免把工作区状态误当成已提交基线；
- 逐条画出 RLE、Dictionary、TS_2DIFF 的 encoder/decoder/page reader/query operator 调用链；
- 记录当前 3 个 `MissingResourceException` 测试失败，但本阶段不通过继续补 TS_2DIFF feature 来绕过它们；
- 记录 B0 correctness、throughput、compression、memory 测量协议和第一份 B0 数据；
- 为 `AGCM v1`、`PGCM v1` 标记 prototype-only；
- 列出当前原型中可复用的事实、已知安全缺口和待裁决问题。

阶段限制：只允许只读审计、基线运行和设计材料修改，不新增或扩展任何编码的加密 feature 代码。

退出条件：B0 可一键复现；三编码的真实物理结构、查询路径、当前原型差异和未决问题均有可审查记录。

### M1：三编码统一设计、评审与冻结

交付：

- threat model、leakage mode、segment descriptor、AAD byte layout；
- key hierarchy、nonce lifecycle、append/recovery state machine；
- directory/manifest 格式、version/feature compatibility；
- 三编码 adapter contract 和 `QueryRequirement -> SegmentSelection -> EncryptedSegment -> VerifiedCompressedSegment -> Column` contract；
- RLE 完整 run/bit-packed run、Dictionary values/IDs 依赖、TS_2DIFF restart pack 到公共模型的逐字段映射；
- aligned bitmap、time/value 对齐、outer compression、statistics 和 fallback 的统一决策；
- 格式黄金向量、parser negative case 和 attack matrix 设计；
- G1/G2/G3 的 benchmark/test specification；
- 当前工作区逐文件处置表，至少覆盖 `AES_GCM`、`AesGcmEnvelope`、`PageDataCrypto`、`Ts2DiffPackAead`、writer 和 reader 修改；
- 设计评审记录，所有 blocking question 必须得到明确答案。

阶段限制：设计评审完成前仍不得修改 feature 实现代码。

退出条件：

1. RLE、Dictionary、TS_2DIFF 都能完整映射到同一合同；
2. 安全审查未发现身份、依赖或生命周期字段缺失；
3. writer、reader、query、append、recovery、compaction 都能沿设计闭环；
4. 当前原型每个相关文件都有保留/重构/替换/删除结论；
5. 设计文档打上不可变 version，后续变更必须通过显式 design amendment，而不能由单编码实现私自改变。

### M2：当前原型归并与统一安全基础设施

交付：

- 先按 M1 处置表隔离、重构或删除不符合统一设计的 AGCM/PGCM/TS_2DIFF 逻辑；
- external AAD、derived nonce、key separation；
- authenticated directory 与 manifest；
- early crypto header；
- bounded parser、错误分类、telemetry；
- byte[]/heap ByteBuffer/direct ByteBuffer 路径；
- 修复当前 3 个 `MissingResourceException` 及统一错误语义，重跑相关回归；
- 建立 correctness、throughput、compression、memory 的统一 benchmark harness；
- synthetic RLE/Dictionary/TS_2DIFF adapter fixtures，确保基础设施不是 TS_2DIFF 特化。

退出条件：通用 attack matrix 通过；公共包中不包含 TS_2DIFF 专属字段；`EncryptedSegment` 不实现 `Column`，`VerifiedCompressedSegment` 是进入 adapter 的唯一已认证输入；尚未接生产 adapter 时也能用三类 synthetic contract tests 验证替换、删除、重排和截断；相关测试基线恢复绿色。

### M3：TS_2DIFF 竖直切片迁移

交付：

- 把 PGCM 独立协议迁移到统一 codec；
- aligned/non-aligned time/value page；
- time predicate 与 value range 自动选择；
- prefix/bitmap 独立认证；
- `DeltaEncodedColumn`、SUM/AVG 端到端证据；
- v1 prototype migration/拒绝策略。

退出条件：TS_2DIFF 不再拥有一套独立 AES/AAD/index 逻辑；查询只解密 cover range 所需 pack；正确性和确定性安全回归子集通过。

M3 的目的只是用 TS_2DIFF 验证已经冻结的统一设计，不允许把新发现的 TS_2DIFF 特例直接塞进公共格式。若发现公共设计缺陷，必须暂停实现，提交 design amendment，并重新检查 RLE 与 Dictionary 映射后才能继续。

### M4：RLE Adapter

交付：

- 完整 run/bit-packed run parser；
- logical position directory；
- coalescing policy；
- direct `RunLengthEncodedColumn` 与 mixed `SegmentedColumn`；
- long run、最大 repeat、bit-packed tail、边界 range 攻击测试。

退出条件：任意合法 query range 的 segment cover 正确；不切断 run；不展开重复值；tag 放大有数据报告。

### M5：Dictionary Adapter

交付：

- dictionary value segment、ID segment、dependency root；
- entry directory 认证与可选 block 化；
- 只按实际 ID 加载依赖；
- `DictionaryColumn` remap/compact；
- dictionary replacement、reorder、missing entry、id overflow 测试。

退出条件：Dictionary 依赖模型通过攻击测试；COUNT 等可省略 dictionary 的查询确实不解密 values；输出值逐项等于 B0。

### M6：完整查询集成

交付：

- `QueryRequirementExtractor`/selector；
- time/logical range、filter、projection、pagination、aggregate；
- scan/join/filter/aggregation/expression 的 encoded-column preservation；
- range batching、directory cache、fallback reason；
- 查询级 success/abort 语义。

退出条件：P0 查询矩阵逐值正确；用户无需指定 segment；认证失败不能产生成功的部分结果。

### M7：生命周期与兼容性

交付：

- old file/feature-off/new file compatibility；
- flush/close/force append/recovery；
- compaction/rewrite/repair；
- key rewrap、rotation policy、CLI inspect；
- 十二点进程级 crash/fault injection；不包含真实 OS/power-loss 或设备故障实验。

退出条件：每种受支持生命周期操作都有 nonce audit 和 manifest audit；十二点进程级
failpoint 与长周期 lifecycle/nonce audit 通过；旧 reader 明确拒绝新 feature；新 reader
保持旧文件可读。真实 OS/power-loss、设备缓存丢失和文件系统崩溃一致性不属于退出条件。

### M8：G1/G2/G3 三门槛实测与如实报告

交付：

- segment size/adaptive whole-page fallback 的 cost model；
- derived nonce 与 compact/delta directory；
- directory parse cache 与 batched AEAD；
- buffer pool、zero-copy slice、bounded plaintext lifetime；
- B0/Boff/whole-page/segment-selective/materialize/direct-column 消融；
- G1/G2/G3 最终 dashboard，并保留状态固定为 `OUT OF SCOPE — NOT EVALUATED` 的历史 G4 字段。

退出条件：冻结十次 full-profile 完整执行；raw CSV、运行环境、代码身份和分析输出可追溯；不隐藏缺行、噪声、失败 workload 或不利结果。G1/G2/G3 PASS 不再是本论文原型的完成前置条件；G4 不参与 completion。后续性能优化是新的研究阶段，不回写或美化本次实验。

### M9：Artifact 与论文证据

状态：**M9 COMPLETE — AUTHOR ARTIFACT; STATISTICAL RUN INVALID**。冻结 M8 原始数据、严格 dashboard、
论文表格、可编辑 SVG、匿名包和逐声明追溯表由离线一键脚本生成。统计运行仍如实
标记为噪声失效，不产生 G1/G2/G3 最终 PASS。

交付：

- 一键构建、数据生成、实验、画图脚本；
- raw CSV、环境 manifest、commit hash、配置；
- 格式、安全分析、实现和限制说明；
- break-even model 与消融图；
- 匿名 artifact 包和作者复现说明。

退出条件：作者可以从 B0 和 final commit 一键重现实验结论；论文中的每个量化结论都能追溯到原始数据。第三方复现不是本论文原型退出条件。

### 11.1 时间估计

不得通过压缩 M1 或一边写 TS_2DIFF 一边补设计来追赶进度。G1/G2/G3 零回归门槛具有研究不确定性，不能用固定时间替代 PASS 数据。若物理 `C_file` 也要求不下降，周期和失败风险都会显著增加。

---

## 12. 测试与实验矩阵

### 12.1 正确性

- 每种编码/类型/页形态与 B0 逐值对比；
- empty/single value/full pack/tail pack/long run/high cardinality/all null；
- segment 首尾、跨 segment、非连续 selection、descending；
- deletion、bitmap、offset/limit、filter 组合；
- SUM/AVG 的 overflow/rounding/NaN/infinity 语义；
- random property test：随机输入、随机 query range、随机 segment target size；
- 新旧格式、feature on/off、Java reader 各路径等价。

### 12.2 安全与鲁棒性

- 每个字段逐位篡改；
- 合法 ciphertext 的跨身份 swap/replay；
- segment/delete/duplicate/reorder/truncate/append garbage；
- dictionary/restart/bitmap/statistics/directory/manifest 攻击；
- wrong key、wrong key id、unknown version；
- nonce audit、counter overflow、append crash；
- deterministic mutation regression：envelope、varint、length、directory、manifest；coverage-guided campaign 为 `OUT OF SCOPE — NOT EVALUATED`；
- 受控内存上限下验证畸形文件不能诱导无界分配。

### 12.3 性能消融

| Baseline | 含义 |
| --- | --- |
| B0 | `7894a9a`，无加密当前系统 |
| Boff | 最终代码，安全 feature 关闭 |
| Bpage | whole-page AES-GCM |
| Bseg-all | segment format，但全部 segment 解密 |
| Bseg-select-materialize | 选择性解密后物化普通 Column |
| Bseg-select-direct | 最终选择性解密 + 压缩 Column 直算 |

至少回答：

1. AEAD 本身的 cycles/byte 和 provider 差异；
2. segment 数与 storage amplification；
3. 选择率与 break-even point；
4. 少解密和少物化各自贡献；
5. directory/manifest/cache 的成本；
6. outer compression 的交互；
7. 并发、cold cache、NUMA 和 tail latency；
8. append/compaction/write throughput；
9. G1/G2/G3 是否逐 workload 达标。

---

## 13. 论文层面的系统解释

论文主张不应是“给 TsFile 加了 AES-GCM”，而应是：

> 将认证解密单元与压缩执行单元对齐，使查询选择性能够同时减少 I/O、认证解密字节和解压后物化，并用统一的 dependency-aware segment contract 覆盖状态依赖不同的 RLE、Dictionary 与 TS_2DIFF。

建议研究问题：

- **RQ1：** 自然编码边界能否成为统一的 authenticated-decryption unit？
- **RQ2：** segment 粒度、tag/index 开销和查询选择率的 break-even boundary 在哪里？
- **RQ3：** selective decryption 与 compressed-column direct execution 的收益能否叠加？
- **RQ4：** RLE、Dictionary 和 TS_2DIFF 的依赖差异如何影响安全格式与查询选择？
- **RQ5：** 在严格安全绑定下，能否同时达到吞吐、编码压缩率和内存零回归？
- **RQ6：** append、recovery 和 compaction 如何维持 nonce 与 manifest 不变量？

预期贡献只有在 G1/G2/G3 实验和确定性验证完成后才能写成结果：

1. dependency-aware authenticated segment abstraction；
2. 三种编码的自然边界与独立性规则；
3. authenticated position/dependency directory；
4. query-aware selective decryption 到 existing compressed operators 的端到端路径；
5. 关于粒度、选择率、安全元数据和零回归门槛的系统性实验。

不使用“首个”“零开销”“完全机密计算”等未经证据支持的表述；不把 DuckDB-SGX2 的 TEE 威胁模型套用到普通 JVM。

---

## 14. 最终交付物

- 可编译、可测试的 TsFile + IoTDB 代码；
- versioned crypto/segment/directory/manifest format specification；
- threat model、安全边界与确定性安全回归记录；
- RLE、Dictionary、TS_2DIFF adapter 及 contract tests；
- query requirement/selector 与 fallback telemetry；
- correctness、attack、deterministic mutation、compatibility、recovery 测试；
- benchmark harness、数据生成器、raw CSV、分析脚本；
- G1/G2/G3 dashboard，以及为历史兼容保留且固定为 `OUT OF SCOPE — NOT EVALUATED` 的 G4 字段；
- architecture、migration、configuration、key lifecycle 文档；
- 论文技术报告和可复现 artifact。

---

## 15. Definition of Done

只有以下检查项**全部完成**，本目标才结束：

范围说明：**OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED**。真实掉电、设备缓存丢失和
文件系统崩溃一致性不属于以下完成条件；论文必须把这一限制与已经完成的进程级十二点
failpoint、1000-cycle lifecycle/nonce audit 区分陈述。

其余缩减范围统一为：

```text
COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED
INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED
THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED
G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED
```

### 15.1 功能与正确性

- [x] 在新增单编码 feature 实现前，三编码统一设计已经评审、冻结并带 version；
- [x] 当前 TS_2DIFF/PGCM 原型已按处置表完成保留、重构、替换或删除，没有遗留独立安全协议；
- [x] `EncryptedSegment`、`VerifiedCompressedSegment` 和现有压缩 Column 三种状态通过类型边界隔离；
- [x] `EncryptedSegment`/`EncryptedColumn` 不实现 `Column`，任何 Column getter 都不会隐式触发 I/O、密钥获取或解密；
- [x] 现有压缩 Column 不保存 key、nonce、tag、ciphertext、decryptor 或 authentication state；
- [x] RLE、Dictionary、TS_2DIFF 使用同一 authenticated segment 基础设施；
- [x] 每种编码保持各自自然边界和依赖规则；
- [x] query 自动选择 segment，不需要用户输入 ordinal；
- [x] time/value、aligned/non-aligned、filter、pagination、aggregate 的 P0 矩阵正确；
- [x] 解密结果保持为现有压缩 Column，非必要路径不全量物化；
- [x] feature-off 和旧 TsFile 保持可用；
- [x] append、recovery、compaction 和 rewrite 正确。

### 15.2 G1/G2/G3 实测结果

- [x] **G1 查询吞吐：** 已完整测量并保留原始行；B0/B0_REPEAT 噪声超过 1% 冻结上限，因此 G1 不被接受为 PASS；
- [x] **G2 编码 payload：** 12/12 数据集计算一致，dashboard 子结果为 PASS，但因整轮统计无效而不提升为最终 Gate PASS；`C_file` 与 storage amplification 已完整报告；
- [x] **G3 内存：** 已完整测量并保留原始行；因基线噪声失效且候选指标存在回归，G3 不被接受为 PASS；

若“压缩率”被定义为最终物理文件压缩率，还必须增加：

- [x] **G2b 范围处置（未启用的额外目标）：** 当前原型已如实报告认证元数据导致的物理存储放大，未将 G2b 设为完成门槛。

### 15.3 证据与可复现性

- [x] 所有相关 unit/integration/regression 和确定性 mutation 测试全绿；
- [x] G1/G2/G3 均有原始 CSV、环境信息、commit 和配置；
- [x] 不隐藏失败 workload，不以平均值替代逐项门槛；
- [x] 仓库 artifact 命令可从冻结 B0/final identity 一键复现主要图表和 PASS/FAIL；
- [x] 文档明确系统边界、泄漏和未保护项。

---

## 16. 停止与降级规则

- M1 设计评审通过前，不得继续修改 `Ts2DiffPackAead` 或新增 RLE/Dictionary 加密实现；
- 若 M1 无法为三编码定义共同安全合同，停止实现并重做格式，不允许继续堆三套 AEAD；
- 若当前 TS_2DIFF 原型与冻结设计冲突，修改原型而不是修改统一设计来迁就原型；
- 若实现阶段确实发现统一设计缺陷，必须先形成 design amendment，并重新验证三编码映射与 G1/G2/G3 定义，之后才能恢复编码实现；
- 若 G1 或 G3 仅在删减结果、降低并发或改变语义后通过，视为失败；
- 若 G2 payload 下降，优先修复分段对编码的影响，不允许把下降归为“加密开销”；
- 若 G2b 被要求但无法通过，应如实把系统定位为“编码压缩率保持、物理存储有受控认证开销”，而不能宣称总文件压缩率不降低；
- 若某类 query 只能 whole-page fallback，应在 capability matrix 中明确，不得计入 selective-decryption 支持；
- 任一里程碑都不得以“接口已建但实现为空”“只能编译不能读写”或“测试被跳过”结束。

本目标的完成标准不是代码量，而是：统一设计真实落到当前仓库，三种编码和完整查询链路正确，确定性安全不变量有可追溯证据，并且 G1/G2/G3 有完整的原始测量与不美化的最终报告。本次 M8 因 B0/B0_REPEAT 噪声超限而不产生任何最终 G1/G2/G3 PASS 声明；该结果本身是已完成并需在论文中披露的实验结论。G4 final gate 不在本论文原型范围内。
