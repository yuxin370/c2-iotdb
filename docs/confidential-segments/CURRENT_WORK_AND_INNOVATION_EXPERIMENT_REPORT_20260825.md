# 安全压缩列直算系统：当前工作量、创新性与实验结果报告

日期：2026-08-25
代码库：`/home/tangyuxin/iotdb-homo/confidential-compressiotdb`
论文实现：`/home/tangyuxin/iotdb-homo/compressiotdb/CompressIoTDB`
论文文稿：`/home/tangyuxin/latex_work_space`

## 摘要

本工作以论文 CompressIoTDB 的“压缩数据直接计算”体系为基础，将其扩展为具有机密性、
完整性和查询可用性的安全 TsFile 系统。原论文的核心是 Homomorphic Query（HQ）模型、
统一的 CompColumn 压缩列结构，以及 RLE、Dictionary、TS_2Diff 上的过滤、聚合、表达式、
窗口、连接和切片计算；当前工作的新增重点不是重写一套安全 SQL 算子，而是在认证、解密
之后继续向 IoTDB 原有算子暴露编码列，并将安全格式、密钥生命周期、认证目录、查询范围
选择、明文生命周期和失败原子性纳入同一系统设计。

在本次固定数据和查询契约下，四个版本的 52 个“版本 × 查询”正确性案例全部通过。
Secure-Paper 的 TsFile 总大小为 1,368,829,330 字节，相比 CompressIoTDB 的
1,313,705,881 字节增加 4.196%；相对未压缩数据仍只占 33.18%。在 67.09 分钟的
`paper-aligned-short` 端到端测试中，Secure-Paper 相对 CompressIoTDB 的 13 查询吞吐
几何平均为 0.945×，相对 IoTDB 为 0.924×。

这些吞吐数值只能用于说明当前完整系统的可运行性和端到端成本，不能直接解释为“纯加密
开销”：Secure-Paper 基于 IoTDB 2.0.11，而三个论文基线基于 1.3.3；同时 runner 为每次
查询启动一次 CLI/JVM，计时包含进程启动、连接和结果格式化成本。当前最强的实验结论是
正确性闭环、存储开销较小以及安全系统未产生数量级吞吐退化；算子级收益和认证本身的净
成本仍需同版本、长连接、带执行模式遥测的补充实验。

## 1. 研究问题与范围

本报告回答以下问题：

1. 原论文具体实现了什么方法，哪些能力应视为继承基础？
2. 当前安全扩展增加了哪些系统机制，工作量落在哪些模块？
3. 当前实验使用了哪些 baseline、数据集、查询和平台？
4. 正确性、压缩率和查询吞吐结果如何？
5. 哪些创新性主张已有证据支持，哪些仍需补充实验或相关工作对比？

本报告只使用当前代码、论文文稿和本地冻结实验产物。NoLate 和 Secure-Selective 未纳入
本轮主结果；内存占用、不同选择率、不同重复率和超大规模长度 sweep 也未在本轮重复执行。

## 2. 原论文 CompressIoTDB 的实现方法

### 2.1 Homomorphic Query 理论

论文将未压缩和压缩时间序列分别表示为代数系统 `(S_u, Π)` 与 `(S_c, Θ)`，其中算子集合
覆盖 Filter、Timestamp-based Join、Aggregation、Group-by Sliding Window、Expression
和 Slicing。若压缩域算子执行后的解码结果与未压缩域算子结果一致，则构成 Homomorphic
Query。论文进一步区分：

- Direct Homomorphic Query：整个计算过程不产生供算子处理的未压缩数据段；
- Partially Homomorphic Query：在第一个不支持压缩域映射的算子处延迟解压；
- Effective Homomorphic Query：压缩域恢复和计算的总成本低于未压缩路径。

其性能逻辑是：查询流水线中的数据规模通常单调不增，因此即使最终必须回退，也应尽可能
晚地解压，只处理已被前序过滤、切片或窗口缩小后的数据。

### 2.2 CompColumn 与编码能力

CompColumn 将编码数据、压缩偏移索引和访问方法封装为与普通 Column 相容的对象，使算子
通过列类型分派复用统一接口，而不在规划器中传播编码细节。论文实现覆盖三类典型编码：

| 编码 | 设计依据 | 原论文主要能力 |
|---|---|---|
| RLE | repeat + bit-packing | 以 run 和重复权重执行过滤、聚合、表达式、窗口、连接和切片 |
| Dictionary | dictionary + RLE | 字典项只计算一次，通过字典 ID 和重复结构复用结果 |
| TS_2Diff | delta + bit-packing | 利用差分/基值性质支持聚合和部分表达式；随机访问类算子能力受限 |

当前冻结能力契约延续这一边界：RLE 和 Dictionary 在论文查询覆盖的 Filter、Aggregation、
Expression、Window、Timestamp Join、Slice 上标记为 DIRECT；TS_2Diff 只对聚合和部分
表达式直接支持，其余路径必须显式报告 PARTIAL 或 SCALAR_FALLBACK，不能夸大为 DIRECT。

### 2.3 原论文的系统优化

原论文的性能并非只来自新增压缩算子，还包括：

- late decompression：先把压缩 chunk 载入缓存，将外层 LZ4 解压延迟到真正访问 page；
- dynamic auxiliary management：以编码域形式恢复 null、删除等辅助信息；
- Compression Offset Index：把逻辑位置映射到压缩单元；
- HintIndex：顺序访问时复用上次位置，避免反复从索引起点查找；
- 引用式 slice/reverse：尽量引用原始压缩数据，减少复制和中间数组；
- 编码列贯穿算子流水线，仅最终结果返回客户端时物化。

论文报告的原始结论包括：相对 IoTDB 平均吞吐提升 53.4%，相对 Uncompressed 提升 29.9%，
平均内存降低 20%，HintIndex 平均提升 11.7%。这些是论文原平台和原协议下的历史主张，
不能用作本次实验的实测数值。

## 3. 当前安全扩展的方法

### 3.1 设计目标与分层

当前实现遵循以下数据路径：

```text
认证目录与文件清单
        ↓
按查询范围选择 page/segment
        ↓
认证并解密必要压缩体
        ↓
恢复为现有编码 Column / SegmentedColumn
        ↓
复用 IoTDB filter / accumulator / transformer / window / join / slice
        ↓
仅在不支持边界执行正确且有记录的回退
```

安全层负责机密性、完整性、身份绑定和发布边界，不应决定 SQL 支持哪些聚合函数。DataNode
接入被限制在现有 reader/writer 工厂、load/recovery 和 key-provider 边界；查询规划器和
普通 accumulator 不依赖安全文件类型。

### 3.2 安全格式与密钥生命周期

当前 CCDB-AS 安全格式的主要机制包括：

- AES-256-GCM 对 segment、目录、manifest 和关键元数据提供认证加密；
- root DEK 由外部 master key 包装，HKDF-SHA256 按文件、用途和 epoch 派生子密钥；
- canonical AAD 绑定文件身份、页/列身份、segment descriptor、逻辑范围和物理位置；
- epoch reservation 在发放 nonce 前持久化并 force，防止 crash/recovery 后 nonce 重用；
- authenticated directory 记录 segment 边界、依赖和密文摘要；
- authenticated manifest 绑定文件代际、目录集合和提交状态，篡改、错误密钥或不完整发布
  在返回结果前失败；
- sealed v5 文件可通过普通 DataNode SQL 读取，v4 普通 TsFile 保持原路径。

AES-GCM、HKDF 和 SHA-256 本身不是密码学创新；潜在创新在于它们如何与 TsFile 页面、压缩
单元、查询范围和数据库恢复语义组合。

### 3.3 与压缩列直算相容的物理布局

当前实现区分两种布局：

- PAGE_PRESERVING / Secure-Paper：直接认证加密已有压缩 page body，不解码逻辑值，也不
  重新选择编码；这是本轮论文一致性实验使用的格式。
- SEGMENTED_SELECTIVE / Secure-Selective：把轻量编码数据重分帧，使页内 segment 可以
  独立选择、认证和解密；这是查询选择性扩展，本轮未作为主 baseline。

Page-preserving 转换器只接受新目标文件，完成后重新打开验证并以原子移动发布，从流程上
排除了“先全面解压、再为实验重新压缩”的回退式数据制造方式。

### 3.4 查询与性能机制

当前系统在论文思想上新增或重建了以下机制：

- 查询局部 SegmentCursor/Hint：顺序访问均摊 O(1)，随机访问回退二分查找，不在共享
  Column 中保存跨查询可变状态；
- LogicalPositionRanges：连续选择以区间传递，避免逻辑行数大小的 `boolean[N]` 或
  `long[N]` 中间数组；
- query requirement/cost model：从投影、时间范围、过滤、分页和依赖提取所需 segment；
- page/chunk pruning：查询前裁掉无关 page 和 chunk，减少不必要认证、解密和读取；
- 文件上下文缓存 epoch 派生密钥，并按线程复用 Cipher；每个 segment 仍重新初始化 nonce
  和 AAD；
- 有界明文 buffer pool：借出、归还和上下文关闭时擦除，不跨查询缓存业务明文；
- DIRECT、PARTIAL、SCALAR_FALLBACK、MATERIALIZED 等执行模式和原因可被遥测区分。

## 4. Baseline 定义

| 版本 | 软件与数据路径 | 角色 |
|---|---|---|
| CompressIoTDB | 原论文 IoTDB 1.3.3 修改版；RLE/Dictionary 等压缩数据 | 论文方法与吞吐参考 |
| IoTDB | 官方 IoTDB 1.3.3；与 CompressIoTDB 使用同一压缩 TsFile | 官方压缩基线，查询时走普通解码路径 |
| Uncompressed | 官方 IoTDB 1.3.3；使用 PLAIN/未压缩数据路线 | 正确性 oracle 与存储基准 |
| Secure-Paper | 当前 IoTDB 2.0.11；page-preserving 认证压缩 TsFile | 当前完整安全系统 |

NoLate 未纳入本轮，因为当前目标是比较原论文实现、官方压缩/未压缩路径和最新安全系统。
Secure-Selective 也未纳入，以免把安全扩展布局和论文物理布局混为一谈。

## 5. 数据集与查询

### 5.1 数据集

| 数据集 | 论文属性数 | 论文长度 | 当前查询 |
|---|---:|---:|---|
| Weather Forecast (WF) | 6 | 910,576 | Q1–Q2 |
| AMPds | 11 | 10,490,860 | Q3–Q4 |
| Smart Grid (SG) | 5 | 100,000,000 | Q5–Q6 |
| Linear Road (LR) | 6 | 108,437,193 | Q7–Q8 |
| Computer Monitor (CM) | 4 | 144,370,688 | Q9–Q10 |
| IoT-benchmark | 5 | 本轮固定 100,000,000 | QT1–QT3 |

当前导入资产在每个实例中共有 39 条时间序列。WF 资产实际包含 8 条序列，而论文表记录 6
个属性；Q1/Q2 只使用冻结查询所需字段，四个版本共享同一逻辑资产并通过结果门禁。数据集
manifest 的统一身份为：

`511c3de5253e09dbc1d8f793f3f7fad2be3378d7452b0b5479854cce7a5394ff`。

### 5.2 查询覆盖

- Q1：值过滤 + 算术表达式 + AVG；
- Q2：时间窗口 + 双列 AVG；
- Q3：STDDEV + VARIANCE；
- Q4：双列 SUM；
- Q5–Q6：日窗口上的 AVG/SUM；
- Q7：跨列值过滤 + 窗口 + VARIANCE；
- Q8：窗口 + AVG；
- Q9–Q10：窗口 + VARIANCE；
- QT1：五列时间过滤 + AVG；
- QT2：五列组合值过滤 + AVG；
- QT3：五列表达式 + 组合值过滤 + AVG 固定大小 sink。

QT1–QT3 的 RLE 文件使用 `float_precision=2`，而 PLAIN oracle 保留生成器的四位小数。
因此 oracle 比较采用 0.005 的编码量化边界；IoTDB 与 Secure-Paper 还必须通过相对
CompressIoTDB 的独立严格 peer check，避免宽容差掩盖编码实现错误。

## 6. 实验平台与协议

### 6.1 当前平台

| 项目 | 配置 |
|---|---|
| CPU | 2 × Intel Xeon Gold 5318Y @ 2.10 GHz |
| 核心 | 48 物理核，96 逻辑 CPU，2 个 NUMA 节点 |
| LLC | 72 MiB（2 个实例） |
| 内存 | 2.0 TiB |
| 操作系统 | Ubuntu，Linux 6.14.0-37-generic，x86_64 |
| Java | OpenJDK 21.0.11 64-bit |
| Maven | 3.8.7 |
| 数据盘 | NVMe，实验资产位于 `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace` |

原论文平台为 Intel Core i9-9900K @ 3.60 GHz、64 GB RAM，因此当前绝对时延不能与论文图
直接对比。

### 6.2 本轮协议

- 四套服务器同时常驻，runner 对每轮版本顺序做确定性随机化；
- warm-cache，2 次 warmup，最终 6 次正式测量；
- 13 个查询 × 4 个版本 = 52 个组合，共 312 条正式计时记录；
- 单查询 timeout 120 秒，总墙钟硬限制 5400 秒；
- Q1、Q6、Q10、QT1、QT2 做 2 次短时噪声预检，最大 CV 0.2443，小于 0.30；
- 主机预检 `load / logical CPU = 0.0927`；
- 正确性先于计时，并在复用证据时重新验证 manifest、52 个结果和存储快照；
- 计时结束后再次核对文件集合、大小和修改时间不变。

论文的精确协议是每查询 200 次，其中 50 次 warmup、150 次计时。本机 ETA 为
123,757.53 秒（34.38 小时），超过用户要求的 90 分钟上限，因此本轮严格标记为
`paper-aligned-short`，不是论文精确复现。

另一个重要限制是 runner 的 `elapsed_seconds` 包围完整的 `subprocess.run(start-cli.sh)`。
也就是说，每次样本都包含 Bash/Java CLI 启动、JDBC 连接、查询、输出格式化和进程退出。
因此下文“QPS”是端到端命令吞吐，不是持久 Session 内的纯查询引擎吞吐。

## 7. 实验结果

### 7.1 正确性与可运行性

- 52/52 版本/查询组合 PASS；
- 四个实例在测试后仍为可查询状态，每个实例 `COUNT TIMESERIES root.** = 39`；
- 结果覆盖时间戳、行列结构、空值和数值；
- Q1–Q10 使用默认 `1e-8` 绝对/相对容差；
- QT1–QT3 通过 0.005 PLAIN 量化容差，并通过严格编码 peer check；
- 存储在整个计时阶段保持不可变。

这说明安全格式已经接入普通 DataNode SQL 读取路径，而不是仅能通过测试中的专用 TsFile
API 运行。

### 7.2 存储与压缩率

这里同时给出物理大小比例 `F = compressed / uncompressed` 和论文定义的空间节省率
`CPR = 1 - F`，避免将两者混淆。

| 版本 | TsFile 字节 | F | 空间节省率 | 相对 CompressIoTDB |
|---|---:|---:|---:|---:|
| CompressIoTDB | 1,313,705,881 | 0.3184 | 68.16% | 1.0000 |
| IoTDB | 1,313,705,881 | 0.3184 | 68.16% | 1.0000 |
| Uncompressed | 4,126,035,251 | 1.0000 | 0% | 3.1408 |
| Secure-Paper | 1,368,829,330 | 0.3318 | 66.82% | 1.0420 |

安全格式总存储开销为 4.196%，仍保留了绝大多数原压缩收益。

| 数据集 | CompressIoTDB 字节 | Uncompressed 字节 | Secure-Paper 字节 | 压缩大小比例 F | 安全额外开销 |
|---|---:|---:|---:|---:|---:|
| WF | 4,316,646 | 8,605,281 | 4,526,240 | 0.5016 | 4.86% |
| AMPds | 49,028,402 | 86,795,057 | 51,426,751 | 0.5649 | 4.89% |
| CM | 117,002,880 | 238,236,982 | 130,659,839 | 0.4911 | 11.67% |
| LR | 760,945,276 | 1,257,300,656 | 776,761,045 | 0.6052 | 2.08% |
| SG | 270,273,364 | 463,953,103 | 281,628,795 | 0.5825 | 4.20% |
| IoT-benchmark | 112,139,313 | 2,071,144,172 | 123,826,660 | 0.0541 | 10.42% |

CM 和 IoT-benchmark 的相对开销较高，说明固定页/目录/tag 成本会在小 page、短 segment 或
高压缩比数据上被放大；LR 文件体量大，因此固定开销被摊薄到 2.08%。

### 7.3 吞吐汇总

以下数值为逐查询 QPS 比值的几何平均：

| 版本 | 全部查询 vs CompressIoTDB | Q1–Q10 vs CompressIoTDB | QT1–QT3 vs CompressIoTDB | 全部查询 vs IoTDB |
|---|---:|---:|---:|---:|
| IoTDB | 1.0222 | 0.9827 | 1.1653 | 1.0000 |
| Uncompressed | 0.9721 | 1.0127 | 0.8481 | 0.9510 |
| Secure-Paper | 0.9448 | 0.9472 | 0.9370 | 0.9243 |

Secure-Paper 相对 Uncompressed 的全部查询几何平均为 0.9719×；真实查询为 0.9353×，合成
查询为 1.1048×。从完整系统角度看，安全版本没有出现数量级退化，但尚不能把 5.5% 或
7.6% 的平均差值解释为纯加密成本。

### 7.4 逐查询端到端结果

| 查询 | CompressIoTDB QPS | IoTDB QPS | Uncompressed QPS | Secure-Paper QPS | Secure / CompressIoTDB | Secure / IoTDB |
|---|---:|---:|---:|---:|---:|---:|
| Q1 | 1.0821 | 0.9693 | 1.0860 | 0.8448 | 0.7807 | 0.8715 |
| Q2 | 1.0441 | 1.0267 | 1.0712 | 0.7032 | 0.6735 | 0.6849 |
| Q3 | 0.3354 | 0.2700 | 0.3839 | 0.2478 | 0.7388 | 0.9177 |
| Q4 | 0.1944 | 0.3295 | 0.3638 | 0.3066 | 1.5777 | 0.9307 |
| Q5 | 1.2953 | 1.3105 | 1.3319 | 1.2092 | 0.9335 | 0.9227 |
| Q6 | 1.2882 | 1.3139 | 1.2992 | 1.2209 | 0.9477 | 0.9292 |
| Q7 | 0.0322 | 0.0369 | 0.0380 | 0.0319 | 0.9902 | 0.8655 |
| Q8 | 0.0461 | 0.0504 | 0.0404 | 0.0386 | 0.8358 | 0.7651 |
| Q9 | 0.1621 | 0.1470 | 0.1199 | 0.2096 | 1.2930 | 1.4260 |
| Q10 | 0.1831 | 0.1095 | 0.1189 | 0.1834 | 1.0015 | 1.6756 |
| QT1 | 1.3197 | 1.2952 | 1.3180 | 1.2066 | 0.9143 | 0.9316 |
| QT2 | 0.0608 | 0.0789 | 0.0431 | 0.0571 | 0.9389 | 0.7232 |
| QT3 | 0.0420 | 0.0522 | 0.0361 | 0.0402 | 0.9585 | 0.7717 |

Q1、Q2、Q3 和 Q8 是相对 CompressIoTDB 最明显的剩余慢点；Q4、Q9、Q10 的反向提升则
很可能混合了 IoTDB 2.0.11 与 1.3.3 的执行器差异。IoTDB/QT2 的预检 CV 达 0.2443，
因此 QT2 的跨版本比值应谨慎解读。

### 7.5 与原论文结果的关系

原论文报告 CompressIoTDB 相对 IoTDB 平均吞吐提升 53.4%。本轮端到端短测中：

- CompressIoTDB 对 IoTDB：全部 13 查询为 0.9783×；
- CompressIoTDB 对 IoTDB：Q1–Q10 为 1.0176×；
- CompressIoTDB 对 IoTDB：QT1–QT3 为 0.8581×。

因此本轮没有复现论文的原始吞吐幅度，不能将当前结果表述为“论文性能复现成功”。主要差异
来源至少包括平台、IoTDB 版本、短测重复数、当前固定查询实例、缓存状态，以及每样本重新
启动 CLI/JVM。它仍然是论文查询集合上的正确性和完整系统可用性实验，但算子性能复现需要
长连接 benchmark client。

## 8. 当前工作量分析

以下规模是撰写本报告前的当前工作树相对 Git HEAD 快照，用于估计工程量；其中可能包含
多个阶段的累计修改，不能机械地等同于某一项单独创新，也不包含本报告自身的行数。

| 类别 | 规模 |
|---|---:|
| 已修改的 tracked 文件 | 68 个，+5,091 / −1,279 行 |
| 新增 untracked 文件 | 56 个，共 12,426 行 |
| IoTDB production 既有文件接入 | 8 个，+88 / −63 行 |
| IoTDB production 新文件 | 2 个，226 行 |
| TsFile production 既有文件修改 | 40 个，+3,775 / −1,048 行 |
| TsFile production 新文件 | 18 个，4,705 行 |
| Java 测试 | 13 个既有测试 +954/−119；9 个新测试 1,194 行 |
| 新增 Python 实验/分析程序 | 11 个，2,364 行 |

这些数字反映出两个特点：

1. IoTDB 查询引擎本体的接入较窄：生产代码只修改 8 个既有 IoTDB 文件，并增加 2 个安全
   访问边界文件；主要复杂度集中在可独立演化的 TsFile 安全格式、编码适配和测试模块。
2. 工作不仅是格式编码器：它覆盖读写生命周期、恢复、key provider、load TsFile、查询
   选择、编码列桥接、fallback、分页、聚合、测试、数据 manifest、噪声预检和报告工具。

本轮额外形成了可重复实验闭环：268 个压缩 TsFile 被绑定到 manifest，另有对应 secure
page-preserving 资产；四套运行时完成数据导入、52 项正确性门禁和 312 条正式计时记录。

## 9. 创新性分析

### 9.1 明确继承自原论文的部分

下列内容是当前工作的理论和系统基础，不应重复作为新的独立创新点申报：

- Homomorphic Query、Direct/Partial/Effective 的理论定义；
- CompColumn 统一压缩列抽象；
- RLE、Dictionary、TS_2Diff 的压缩域运算规律；
- 原有 Filter、Aggregation、Expression、Window、Join、Slice 直算方法；
- late decompression、Compression Offset Index 和原始 HintIndex 思路。

当前工作对这些能力做了迁移、修复、重建和工程化，但创新表述应强调“安全语义下如何保持
这些性质”，而不是再次声称发明压缩列直算。

### 9.2 当前工作中证据较强的新贡献

1. **认证加密与压缩列直算的组合格式。** 安全格式直接保护既有压缩 page/segment，并在
   验证后恢复编码 Column，使安全边界不迫使查询引擎全面物化。page-preserving 转换还为
   原论文物理数据提供了无逻辑重编码的迁移路径。
2. **查询可选择的认证目录。** 目录把密文范围、逻辑范围、编码依赖、列/页身份和 tag
   绑定，使读取器能够在认证语义下先裁 page/segment，再解密必要内容。这比“整文件加密后
   查询前全部解密”更符合压缩数据直接计算目标。
3. **数据库生命周期中的 nonce 与发布安全。** epoch reservation、forced persistence、
   manifest generation、失败关闭恢复和原子发布共同处理 append、crash、rewrap 和 recovery，
   这是把 AEAD 正确嵌入 TsFile 生命周期的系统工作，而非一次性文件加密工具。
4. **安全层与算子层解耦。** DataNode 只在窄 reader/writer/load/recovery 接口识别安全文件，
   后续复用正式 Column 和 IoTDB 算子；这减少了对官方查询规划器的侵入，也避免维护第二套
   `AuthenticatedXXXOperator` 体系。
5. **明文生命周期与固定成本优化。** 文件上下文缓存派生密钥、按线程复用 Cipher、有界且
   可擦除的 buffer pool，以及查询局部 cursor，将性能优化限制在安全上下文内，同时保持
   每段 nonce/AAD 独立和查询结束后明文擦除。
6. **面向论文契约的验证基础设施。** 固定 Q1–Q10/QT1–QT3、数据 SHA-256 manifest、双 oracle
   正确性、存储不可变检查、噪声门禁和 90 分钟协议降级，使错误数据、静默 fallback 和统计
   无效结果更难被误报为性能提升。

### 9.3 可作为候选创新、但仍需补证的部分

- Secure-Selective 的页内选择和 cost model 已有实现，但本轮主实验只覆盖 Secure-Paper，
  尚缺与 page-preserving、同版本普通 TsFile 的完整消融。
- LogicalPositionRanges、查询局部 Hint/SegmentCursor 和编码 selection 传递符合原论文方向，
  但需要 Q1–Q10/QT1–QT3 的逐算子 DIRECT/fallback 遥测证明没有隐藏物化。
- 安全格式在威胁模型和 crash/recovery 上具有系统性设计，但“相对已有 encrypted database、
  searchable encryption、encrypted column store 的学术新颖性”仍需单独的相关工作对比。
- 当前结果证明 4.196% 存储开销和完整系统可用性，但没有隔离纯认证加密 CPU 成本。

### 9.4 不应基于当前实验宣称的结论

- 不能声称复现了论文 53.4% 吞吐提升；
- 不能把 Secure-Paper / CompressIoTDB 的 0.945× 直接称为“加密仅带来 5.5% 开销”；
- 不能仅凭结果正确就声称全部查询为 DIRECT；
- 不能把 AES-GCM、HKDF、SHA-256 或普通 key wrapping 本身作为密码学创新；
- 不能从本轮推导内存降低、选择率曲线、重复率曲线或 10^9 规模可扩展性；
- 不能把 2 warmup + 6 measurement 标记为论文 50 + 150 精确复现。

## 10. 结论与下一步实验

从当前证据看，这项工作已经超过“在 TsFile 读取入口加一层解密”的范围：它形成了安全物理
格式、密钥与 nonce 生命周期、查询选择、编码列恢复、IoTDB 接入、fallback 语义、内存擦除
和实验复现工具的完整链条。工程量主要集中在 TsFile 层，IoTDB 官方查询引擎接入保持较窄，
与“安全层只负责恢复编码列、后续复用已有算子”的架构目标一致。

现有最可靠的量化结论是：52/52 正确性通过；安全格式相对压缩参考增加 4.196% 存储；在
包含 CLI 启动和跨版本差异的端到端短测中，Secure-Paper 保持 CompressIoTDB 的 94.5% 和
IoTDB 的 92.4% 几何平均吞吐。该结果支持“安全扩展可用且成本受控”，但不足以完成对
“认证开销很小”或“所有论文算子继续直接计算”的最终证明。

下一步应按以下顺序补齐证据：

1. 建立 IoTDB 2.0.11 普通 TsFile 同版本对照，保持 JVM、heap、数据、查询和缓存完全一致；
2. 将 runner 改为持久 JDBC/Session client，把 CLI/JVM 启动移出测量区间；
3. 只先重测 Q1、Q2、Q3、Q8、QT2、QT3，并记录 page/chunk/segment 读取量、认证字节、
   DIRECT/PARTIAL/MATERIALIZED 次数和明文分配；
4. 对 Secure-Paper 与 Secure-Selective 做短消融，验证选择性收益是否覆盖额外目录/tag 成本；
5. 在短测稳定后，再决定是否执行更高重复数，不重复 34 小时量级的保守长测。

## 11. 证据位置

- 原论文方法与实验：`/home/tangyuxin/latex_work_space/3_theory.tex`、`4_overview.tex`、
  `5_implementation.tex`、`6_evaluation.tex`；
- 查询能力契约：`docs/confidential-segments/PAPER_QUERY_CAPABILITY_CONTRACT.md`；
- 实验协议：`benchmarks/confidential-segments/PAPER_EXPERIMENT.md`；
- 查询目录：`benchmarks/confidential-segments/paper_queries.json`；
- variant 配置：`benchmarks/confidential-segments/variants.json`；
- 数据 manifest：`benchmarks/confidential-segments/paper_dataset_manifest.json`；
- 正确性证据：
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/correctness-paper-paired-v5-20260825`；
- 吞吐与压缩率证据：
  `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/paper-throughput-paired-v2-20260825`；
- 简版结果摘要：`docs/confidential-segments/PAPER_ALIGNED_RESULT_20260825.md`。
