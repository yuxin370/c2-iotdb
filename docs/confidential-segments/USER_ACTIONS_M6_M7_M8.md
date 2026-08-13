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

# User actions for M6, M7 and M8

Status: **M8 EXECUTION COMPLETE — ONLY PAPER/OPTIONAL OPTIMIZATION ACTIONS REMAIN**

Updated: 2026-08-13

Run only in a disposable experiment directory on an authorized host. The commands below do not
authorize production-data use. M8 full-profile and its real-sensor validation are already complete.
The three accepted M7/B0 packages and accepted M6 P0 package do not
need to be repeated unless `FINAL_EVIDENCE_IMPACT_AUDIT.md` says a later source-content change
affects them.

## M6 P0 public executor: one resumable command

任务：冻结当前完整 source identity，逐 key 运行真实公共 reader/ENGINE aggregation，使用
detached B0 classpath 生成冻结 v4 fixture，并生成完整 Maven、Surefire、环境、manifest 与
checksum 证据。runner 不会用 focused test、矩阵定义或复制行填充结果。  
前置条件：本地 Maven 依赖缓存；Java 17+；普通用户权限；新的绝对输出目录；无网络；只用
本地生成 TsFile；本地 Git 对象中存在冻结 B0 commit。推荐先使用 16 个顺序分片；中断后
原样重跑同一命令会自动使用 `--resume`。唯一完整执行命令：

```bash
cd /home/tangyuxin/iotdb-homo/confidential-compressiotdb
OUTPUT=/home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/new_m6_p0_evidence SHARDS=16; \
for SHARD in $(seq 0 $((SHARDS - 1))); do \
  RESUME=(); [[ -e "$OUTPUT" ]] && RESUME=(--resume); \
  benchmarks/confidential-segments/run_m6_p0_host_validation.sh \
    --output "$OUTPUT" --shard-count "$SHARDS" --shard-index "$SHARD" "${RESUME[@]}"; \
done
```

预计时长：依主机与 Maven cache 而定，通常为数小时；首个分片可用于标定，但不得作为完整
PASS。预计资源：4–8 CPU、8 GiB 内存、20 GiB 可用磁盘、普通用户权限。  
成功判据：最后一个分片后 runner 输出 `M6 P0 HOST VALIDATION: PASS`；strict analyzer 接受
精确 8,352 行且 key 唯一；`M6_P0_MISSING_KEYS.csv` 仅有表头；每个 shard 的 B0/final Maven
exit 均为 0；source identity 前后一致；detached worktree 全部清理；`checksums.sha256` 全部
匹配。中间分片只允许输出 `MORE SHARDS REQUIRED`，不表示矩阵 PASS。  
输出文件：冻结矩阵、分片 CSV、合并的 `m6-p0-results.csv`、B0 observations、每 key fixture/
`.mods2`/日志、missing-key CSV、每 shard 完整 Maven 日志和 Surefire XML/TXT、真实 exit
status、B0/final runtime identity、source/run manifest、JDK/CPU/NUMA/内存/文件系统/挂载
信息、`commands.log`、`analysis.log` 和 checksums。  
失败时需要保留：整个输出目录并用同一 source tree、同一 shard count 和 `--resume` 继续；
不得只回传摘要或删除 FAIL 行/日志。  
回传给代理：完整 `/home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/new_m6_p0_evidence` 目录。

## M7 target-host validation: one command

任务：在同一 source identity 下依次执行十二点子进程矩阵和 1000-cycle
append/rewrap/reopen nonce audit，并生成可复核证据包。  
原因：分别复制 Surefire 报告或手工拼接日志不能证明两次运行使用同一完整代码树。  
前置条件：仓库与 Maven 依赖已在目标主机本地缓存；Java 17+；普通用户权限；稳定电源；
新的绝对输出目录；只使用本地生成测试文件。  
唯一执行命令：

```bash
cd /home/tangyuxin/iotdb-homo/confidential-compressiotdb
benchmarks/confidential-segments/run_m7_host_validation.sh \
  --cycles 1000 \
  --seed 20260729 \
  --output /home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/new_m7_host_evidence
```

脚本在第一项测试前冻结 HEAD、`git status --porcelain=v2`、staged/unstaged binary diff，
并为所有参与构建的 tracked changes 与未跟踪生产代码、测试、脚本、配置和文档记录相对
路径、长度及 SHA-256。它在每次 Maven 前及第二次 Maven 后复算同一 identity；任一变化
立即失败。两个 Maven 命令均为 offline mode，stdout/stderr 通过 `tee` 完整保存，并使用
`PIPESTATUS` 记录 Maven 的真实退出状态。

预计时长：数十分钟至数小时，主要由 1000-cycle 部分决定。  
预计资源：2 CPU，2–10 GiB 可用磁盘，普通用户权限。  
成功判据：脚本退出 0 且 `summary.md` 为 PASS；`failpoints.csv` 精确 12 行；
`lifecycle.csv` 精确 1000 个周期；两个 Maven exit status 均为 0；三次 source identity
复算一致；`checksums.sha256` 验证通过。  
输出文件：两份完整 Maven 日志、两组 Surefire XML/TXT、`failpoints.csv`、
`lifecycle.csv`、`source-identity/`、三份 identity check、环境/文件系统/挂载信息、
`run-manifest.json`、`summary.md` 和 `checksums.sha256`。  
失败时需要保留：整个输出目录，不得只回传摘要或覆盖后重跑。  
回传给代理：完整 `/home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/new_m7_host_evidence` 目录。

## Operating-system/power-loss scope

**OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED**

项目负责人于 2026-08-03 决定停止真实 OS/power-loss 与设备故障实验准备。本论文原型不执行
任何 host interruption，也不要求用户准备专用 VM、snapshot、磁盘克隆或 host attestation。
不得运行 `run_m7_powerloss_guest_workload.sh` 或把任何 host/device interruption 作为本论文
验收动作。

论文限制必须明确：已有十二点进程级独立 JVM failpoint 和 1000-cycle
append/rewrap/reopen lifecycle/nonce audit，但未评估真实掉电、设备缓存丢失或文件系统崩溃
一致性。保留的 guest/recovery/analyzer 文件只是历史 harness 与本地合同，不表示该范围的
PASS、FAIL 或待执行验证。

## Real-sensor offline validation

将冻结 CSV 由用户离线放到本地后，唯一校验命令：

```bash
python3 benchmarks/confidential-segments/verify_real_sensor_dataset.py \
  --input /home/tangyuxin/iotdb-homo/datasets/NAB-ea702d75cc2258d9d7dd35ca8e5e2539d71f3140/data/realKnownCause/machine_temperature_system_failure.csv \
  --output /home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/real_sensor_validation
```

工具不下载数据。该命令已成功执行；SHA-256、`timestamp,value` header、22,695 行、22,695
个 value、解析和文件长度均符合冻结文档，PASS manifest 保存在
`artifacts/real_sensor_validation_6038a08_20260803/real-sensor-manifest.json`。除非输入文件或
校验合同变化，不需要重复执行。

## Final-tree freeze

按 `FINAL_TREE_FREEZE_CHECKLIST.md` 逐项完成。冻结依据是 full source-content identity，
不能只记录 `HEAD`。生产/测试/analyzer/script 的后续变化必须通过
`FINAL_EVIDENCE_IMPACT_AUDIT.md` 判断需要重跑哪些证据；本次收尾只需为最终 closure commit
生成新的 source identity v2 和 freeze record，不重跑 M8。

## Frozen B0 compatibility

任务：在 detached worktree 中执行冻结 B0 兼容矩阵。  
原因：当前树 feature-off 不能替代冻结提交 `7894a9a484148a7678db86776efa661add3fbdc1`。  
前置条件：本地已有冻结提交对象和 Maven 依赖；Java 17+；最终树应先提交为干净状态；无生产数据。  
命令：

```bash
cd /home/tangyuxin/iotdb-homo/confidential-compressiotdb
benchmarks/confidential-segments/run_b0_compatibility.sh \
  --output /home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/artifacts/b0_compatibility_evidence
```

若最终树尚未提交但必须绑定当前完整内容，可显式增加 `--allow-dirty`；runner 会把 tracked
diff、未跟踪文件名及其 SHA-256 纳入 `final-tree-identity.txt`。默认模式拒绝 dirty tree。
预计时长：1–3 小时。  
预计资源：4 CPU，10 GiB 可用磁盘，普通用户权限。  
成功判据：`summary.md` 为 PASS；精确 11 个 case 全部 PASS；B0/新 reader 双向读取允许的
v4；B0 明确拒绝 v5；missing/wrong/unknown-version 和 AGCM/PGCM 分类与矩阵一致。  
输出文件：`compatibility.csv`、`summary.md`、`commands.log`、`environment.json`、
`fixtures/checksums.sha256`、双方 identity、逐 case Surefire XML/TXT 和总 `checksums.sha256`。  
失败时需要保留：失败 fixture、双方 reader 日志和提交身份。  
回传给代理：完整兼容证据包。

## Completed M8 full-profile

M8 ten-repeat full-profile 已在
`benchmarks/confidential-segments/artifacts/m8_full_ba70399_20260810_clean1` 完整执行，不再有
用户必须执行的 full-profile 命令。不得为了获得 PASS 而删除噪声行、改写原始 CSV
或放宽冻结阈值。

已完成事实：

- pinned real-sensor 离线校验 PASS；
- 140/140 测量组完成；
- 292,320 条 raw observation 和 292,320 个唯一 run ID；
- 十次 repetition、七个 variant、cold/warm cache 完整；
- `correct=false=0`，row-count mismatch=0，result-digest mismatch=0；
- strict corrected analyzer 执行完成，结果为基线噪声超限导致的统计无效。

最终状态：

```text
M8 COMPLETE WITH REPORTED INVALID STATISTICAL RUN
G1: NOT ACCEPTED
G2: COMPUTED PASS — NOT PROMOTED TO FINAL GATE PASS
G3: NOT ACCEPTED
```

**OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED**，不再是 prerequisite 或 blocker。
**COVERAGE-GUIDED FUZZ: OUT OF SCOPE — NOT EVALUATED**。

**INDEPENDENT HUMAN SECURITY REVIEW: OUT OF SCOPE — NOT EVALUATED**。

**THIRD-PARTY REPRODUCTION: OUT OF SCOPE — NOT EVALUATED**。

**G4 FINAL GATE: OUT OF SCOPE — NOT EVALUATED**。

原始数据、日志、环境和候选 dashboard 必须原样保留。后续用户操作仅包括：

1. 审阅并使用现有结果撰写论文图表；
2. 将每个量化结论绑定到 raw/dashboard CSV 行；
3. 如需开启新的性能优化阶段，先单独修改、跑 focused benchmark，不覆盖本次证据。

不需再执行 M6、M7、B0 或 M8 full-profile，除非未来修改了相关生产语义并由
`FINAL_EVIDENCE_IMPACT_AUDIT.md` 明确要求重跑。
