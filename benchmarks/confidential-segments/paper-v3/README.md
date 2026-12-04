# 第三版稿件图 13 的 QT4 和 QT1 实验

对应《VLDBJ_tangyuxin-3.pdf》§6.5.1。入口通过真实的树模型 JDBC 执行 QT4，完整消费结果。每次运行在新的输出目录中生成配置、数据和本地单节点实例。需要 Python 3.11+、JDK 17+ 和带当前 TsFile JAR 的 IoTDB all-bin。本机本轮构建在 `results/qt4-predicate/dist-measured`，运行时各个 JAR 的 SHA-256 见结果目录的 `protocol.json`。

### 正式数据

本机已用一亿行输入和相同密文完成每格 50 次预热、150 次计时。[三布局对照表](../../../results/qt4-predicate/measured-50-150/qt4-comparison.csv)给出读取器的逻辑字节数、打开段数和 JDBC 平均延迟。[逐项指标](../../../results/qt4-predicate/measured-50-150/summary.csv)保留载荷与目录认证成本。布局按 Page、SegmentAll、Fixed 顺序运行，独立启动服务，延迟适用于本机本轮。0.1% 聚集命中时，Fixed 相对同文件 SegmentAll 的读取量下降 96.70%；相同命中率但分散排列时下降 12.53%。分散命中率在 1%、10%、50% 时，三列投影需要的分段覆盖了整个候选范围，实测读取量与 SegmentAll 相等。

一亿行冻结输入位于 `results/qt4-predicate/formal-100m`。五个 FLOAT 数据列各自用固定种子，独立生成长度可变的重复序列，每 1,000 个生成位置随机分配 500 次重复。文件回读核对每个时间戳、值和每列的实际相邻重复次数。101 个分片按顺序覆盖同一设备，测量窗口固定在第 50,000,000 行起的 100,000 行。该分片额外存储十个独立谓词列；每条 SQL 读取其中一列，并投影同一组 v2、v3、v4。数据库内部的时间分区可能切分外围文件，运行器核验候选窗口保留原始文件 SHA-256。该窗口里的其它谓词列不出现在查询请求中。

```bash
dist=results/qt4-predicate/dist-measured
python3 benchmarks/confidential-segments/paper-v3/run_qt4.py \
  --distribution "$dist" --formal-data results/qt4-predicate/formal-100m \
  --output results/qt4-formal-reproduction
```

要复用已有 Page 与分段密文，在命令中加入 `--reuse-layouts results/qt4-predicate/formal-final`。驱动按明文 SHA-256 匹配 DataNode 在本轮分配的文件名，并校验每个受保护文件的 SHA-256。

若需重新生成输入，运行以下命令，目标目录必须尚未存在。生成器在全量回读、命中数和五列重复率验证全部通过后发布 `manifest.tsv`。同目录的 `queries.tsv`、`repetition.tsv` 给出固定窗口的 SQL、预期行数和实际重复率。

```bash
java -Xmx1g -cp "$dist/lib/*" benchmarks/confidential-segments/paper-v3/FormalQt4Data.java results/qt4-formal-input-reproduction
```

### 历史模板对照

```bash
dist=results/qt4-predicate/dist-measured
python3 benchmarks/confidential-segments/paper-v3/run_qt4.py \
  --distribution "$dist" \
  --pack "$HOME/c2-repro-inputs/datasets/generated-paper-v3/historical-100m-rle.pack" \
  --output results/qt4-local-reproduction
```

使用新的输出目录。默认从 18730 起占用七个本地端口，可用 `--base-port` 调整。试跑每格预热 1 次、计时 2 次。`--paper-counts` 将次数改为 50 和 150，数据规模和布局轮次保持原设置。原始计时按查询、按布局分别保存，供检查波动及运行次序。

## 数据与对照

- 固定 100,000 行候选窗口，三个 FLOAT 投影复用历史模板。独立 FLOAT 谓词列的命中率依次为 0.1%、1%、10%、50%、100%。聚集组取窗口前部连续行，分散组按固定置换挑选行，两组在 100% 时重合。四个值列统一使用 RLE＋LZ4。
- Page 保护原始页体。SegmentAll 和 Fixed 共用一次离线转换得到的分段文件，目标为 1,024 个逻辑位置。每轮结束检查文件集合和 SHA-256。三种模式使用相同的显式 SQL 和投影。
- `time_control_512` 在 100% 命中的同一设备上仅缩短时间范围，从偏移 3,127 起读取 512 行，用于验证选择性读路径。该项单独列示，QT1 的五列 AVG 由下文的独立工作负载测量。
- 明文与每种认证布局先逐行校验时间戳、顺序、NULL 状态和三列值。随后比较每次计时结果摘要与本布局的正确性轮次，跨布局再比一次。服务端按 SQL 指纹核验执行成功、认证成功及样本数。

## 输出与论文口径

在 IoTDB 判断普通对齐页可以下推行过滤后，TsFile 的选择性读取器接收带列序号和类型的单列值谓词，先认证时间和谓词列，再按命中的逻辑位置请求投影列。复合布尔条件、重叠页合并和需要详细过滤行数统计的查询继续走原有过滤流程。选择率相同时，读取收益取决于命中位置跨越多少个分段。

`summary.csv` 汇集十个 QT4 条件和一个窄时间范围对照的三布局测量。`cases.tsv` 记录实际 SQL、窗口和预期命中数。`files.json` 记录三套文件哈希。`protocol.json` 记录驱动、模板和运行时 JAR 的身份。各布局的 `client/`、`oracle.log` 和 `telemetry.jsonl` 保留每次客户端和服务端观测。输出根目录的 `experiment.key` 只供重开本次私有数据使用。

`payload_aead_bytes` 与 `directory_aead_bytes` 分别统计密文、AAD 和每次成功打开的 16 字节 GCM tag。`page_container_aead_ratio` 是二者之和除以相同查询的 Page 值。索引验证另记次数；完整的稿件指标还需计入查询实际触发的索引、manifest 等元数据认证输入字节。`bytes_read` 来自读取器，表示逻辑读取量。分段压缩帧的解压路径没有上报完整的外层解压字节，分析时需保留这一限制。

正式图 13 同时评估 QT1 和 QT4。历史参数 0.5 对应五个源传感器平均约 94.86% 的相邻重复率。延迟比较还应固定缓存状态、记录冷热元数据成本，并在相同资源条件下交错或平衡布局的运行顺序。历史图表的复用范围见[旧结果核对](RESULT_REUSE.md)。

## 图 13 的 QT1 时间窗口聚合

表 2 中的 AGG 沿用仓库已有的 AVG，对 v1 至 v5 分别求平均。用 `--qt1 all` 运行四档窗口和全域；`ranges` 或 `full` 可以分开测。程序从装载后的明文时间页头统计页长，取出现次数最多的页长作为一页，用固定随机种子为每档抽三个起点。相同 SQL 用于全部布局。每条 SQL 返回一行，覆盖多少个输入点见 `cases.tsv` 的第 5 列。后五列是由已经过全量回读校验的生成器独立重放得到的精确整数和，每个 AVG 均通过 JDBC 核对。

```bash
python3 benchmarks/confidential-segments/paper-v3/run_qt4.py \
  --distribution results/qt4-predicate/dist-measured \
  --formal-data results/qt4-predicate/formal-100m \
  --reuse-layouts results/qt4-predicate/measured-50-150 \
  --qt1 all --paper-counts --output results/qt1-fig13/reproduction
```

全域 AVG 可以利用文件或块的统计信息。试跑中该查询的载荷打开数为零；如果 Page 的页容器认证字节数为零，与它相比的认证字节比值留空。文件元数据验证成本须单独度量。
