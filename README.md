# Confidential CompressIoTDB

本仓库把 Apache IoTDB 与 Apache TsFile 放在同一个 Git 工作区中，作为面向机密计算、压缩列直算、过滤下推和聚合优化的统一开发基础。

## 目录

- `iotdb/`：Apache IoTDB 源码及本项目的执行引擎优化。
- `tsfile/`：Apache TsFile 源码及本项目的编码列优化。
- `benchmarks/confidential-segments/paper-v3/`：统一实验入口、数据生成、查询校验和结果汇总，使用方法见 [`SUITE.md`](benchmarks/confidential-segments/paper-v3/SUITE.md)。

两个目录都是由仓库根目录统一管理的源码树，不包含嵌套的 Git 仓库。IoTDB 原有的 Go 客户端仍保留为子模块，克隆后可执行 `git submodule update --init` 获取。

## 当前实现

`main` 已合入实验修复和读取优化，后续开发以这一份源码为准：

- 对齐页的单列值谓词下推到 TsFile，先读取谓词列，再按命中位置选择投影列的认证分段。
- 同页分段复用已验证的字典；逻辑区间通过二分查找匹配，裁剪时避免重复遍历。
- RLE/Dictionary 重组、Ts_2Diff 分段目标、对齐页偏移和认证文件恢复使用统一实现。
- 实验入口从当前 Git 提交记录源码版本。生成的运行包、数据、密钥和实验结果不作为源码提交。

这些改动的收益取决于查询和数据布局。历史实验中仍有认证规模 QT1 的 AVG 数值待核查；跨布局结果一致不能替代独立正确性验证。

## 上游基线

根提交 `62a8a75e56` 同时导入以下上游 Git 树，并标记为 `upstream-baseline`：

- IoTDB：`apache/iotdb` 的 `master`，提交 `5bb15d980f`。
- TsFile：`apache/tsfile` 的 `develop`，提交 `0ae3e752`。

原优化分支上的提交按项目原顺序重放，提交消息、作者和作者日期均保留。由于源码增加了 `iotdb/` 或 `tsfile/` 路径前缀，新仓库中的提交 SHA 会与原仓库不同。

原提交与本仓库提交的逐项映射、Git tree 校验值见 [`HISTORY.md`](HISTORY.md)。本地可执行以下命令检查基线标签、目录边界、对象完整性和 whitespace：

```bash
./scripts/verify-history.sh
```

查看相对上游基线的完整修改：

```bash
git diff --stat upstream-baseline..main
git diff upstream-baseline..main -- iotdb
git diff upstream-baseline..main -- tsfile
git log --reverse --oneline upstream-baseline..main
```

## 本地联调

TsFile 当前项目版本为 `2.3.2-SNAPSHOT`，IoTDB 上游 POM 默认引用 `2.3.2-260616-SNAPSHOT`。本地联调时先安装本仓库的 TsFile，再通过 Maven 属性让 IoTDB 使用它：

```bash
cd tsfile
mvn -Pwith-java -pl java/tsfile -am install -DskipTests

cd ../iotdb
mvn -Dtsfile.version=2.3.2-SNAPSHOT -pl iotdb-core/calc-commons -am test
```

每次后续优化应在 `main` 之上提交；需要审计本项目全部优化时，以 `upstream-baseline` 为比较起点。
