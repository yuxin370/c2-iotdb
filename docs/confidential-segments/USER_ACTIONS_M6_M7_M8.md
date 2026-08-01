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

Status: **HOST VALIDATION REQUIRED**  
Updated: 2026-07-31

Run only in a disposable experiment directory on an authorized host. The commands below do not
authorize production-data use. M8 full-profile, G4 campaign and independent review must wait until
their prerequisites are met. The three accepted M7/B0 packages and accepted M6 P0 package do not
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

## Operating-system/power-loss validation

任务：按 `M7_OS_POWERLOSS_USER_PROCEDURE.md` 在项目负责人批准的专用、可丢弃 VM 或实验
主机上执行十二个独立真实中断/恢复 case。当前 agent 不执行 host interruption。  
前置条件：书面批准、每 case 的干净 snapshot、新的实验目录、明确 hypervisor/host、guest
OS、文件系统/挂载、虚拟磁盘/缓存模式，以及由用户确认的 host-side interruption 方法。
不得使用共享主机、生产数据或重要磁盘。

每个 case 的 guest workload 命令形态：

```bash
benchmarks/confidential-segments/run_m7_powerloss_guest_workload.sh \
  --case-dir /absolute/disposable/evidence/cases/<case-id> \
  --boundary <FROZEN_FORCE_BOUNDARY> \
  --acknowledge-disposable
```

等待 guest 的 `boundary-reached.json` 已 force，且 host console 已观察到同一 case/boundary
后，才由用户在 host 侧执行审批方案中的显式占位动作。本仓库不提供也不自动执行 host
掉电命令。恢复后先保存失败磁盘副本/host console，再在 guest 内运行：

```bash
benchmarks/confidential-segments/inspect_m7_powerloss_recovery.sh \
  --case-dir /absolute/disposable/evidence/cases/<case-id> \
  --host-attestation /absolute/external/host-attestation.json \
  --host-console /absolute/external/host-console.log
```

十二个 case 都完成后，按 procedure 使用 `analyze_m7_powerloss_evidence.py seal` 和
`analyze`；不得以少于十二个 case 或本地正常返回的 workload 声称 PASS。预计每 case
20–60 分钟，总计约 4–12 小时；需要专用 VM/主机、snapshot/磁盘克隆空间和 host 管理员
配合，但 guest 命令只需普通用户权限。成功判据：只恢复最后完整 authenticated
generation，未提交行不可见，文件仍为 v5，无 legacy downgrade，结果摘要一致，nonce
duplicate 为 0，十二点 evidence/manifests/checksums 全部通过。回传完整 evidence 根目录，
失败 case 的磁盘副本、host/guest 日志和 attestation 均不得丢弃。

## Real-sensor offline validation

将冻结 CSV 由用户离线放到本地后，唯一校验命令：

```bash
python3 benchmarks/confidential-segments/verify_real_sensor_dataset.py \
  --input /absolute/input/machine_temperature_system_failure.csv \
  --output /absolute/output/real-sensor-validation
```

工具不下载数据。成功要求 SHA-256、`timestamp,value` header、22,695 行、22,695 个 value、
解析和文件长度全部符合冻结文档，并生成状态为 `PASS` 的
`real-sensor-manifest.json`。缺文件时只报告应提供的绝对路径和冻结校验要求；在 manifest
通过前 M8 仍为 `NOT READY`。

## Final-tree freeze

按 `FINAL_TREE_FREEZE_CHECKLIST.md` 逐项完成。冻结依据是 full source-content identity，
不能只记录 `HEAD`。生产/测试/analyzer/script 的后续变化必须通过
`FINAL_EVIDENCE_IMPACT_AUDIT.md` 判断需要重跑哪些证据；最终 G4、独立审查和 M8
full-profile 必须绑定同一冻结身份。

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

## Deferred M8 and G4 work

任务：M8 full-profile、coverage-guided fuzz campaign 与独立人工安全审查。  
原因：`M8_READINESS_REPORT.md` 当前为 `NOT READY`，本轮明确禁止执行。  
前置条件：完整 M6 P0 raw evidence 通过，M8 admission 缺口关闭，最终树冻结；已接受的 M7
十二点/1000-cycle/B0 compatibility 不需重跑，但 OS/power-loss 与独立审查仍是各自未完成项。  
命令：`DO NOT RUN YET`。  
预计时长：数小时至数天，人工审查另计。  
预计资源：固定 CPU/NUMA/JVM/存储实验主机、fuzz 资源、独立 reviewer。  
成功判据：由 `TEST_AND_BENCHMARK_SPEC_V1.md` 和 `M9_ARTIFACT.md` 判定；READY 不等于 gate PASS。  
输出文件：完整 raw artifact、dashboard、campaign evidence 和独立审查报告。  
失败时需要保留：所有 raw rows、日志、crash/reproducer 和环境身份。  
回传给代理：完整原始证据，不能只回传摘要。
