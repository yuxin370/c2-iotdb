#!/usr/bin/env bash

# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

set -euo pipefail

readonly REPOSITORY=/home/tangyuxin/iotdb-homo/confidential-compressiotdb
readonly SCRIPT_DIR=${REPOSITORY}/benchmarks/confidential-segments
readonly WORKSPACE=/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace
readonly SOURCE_RUNTIME=${WORKSPACE}/current/ccdb-paper-segment-production-runtime-20260827
readonly RUNTIME=${CCDB_DATANODE_HEALTH_RUNTIME:-${WORKSPACE}/current/ccdb-paper-security-health-runtime-20260827-v1}
readonly OUTPUT_DIR=${1:-${WORKSPACE}/results/datanode-post-tamper-health-20260827-v1}
readonly PORT=7469
readonly SERVER_CPUSET=${CCDB_SERVER_CPUSET:-24-39}
readonly NUMA_NODE=${CCDB_NUMA_NODE:-1}
readonly BASELINE_SQL='SELECT AVG(9 * bottom_temperature / 5 + 32) AS AvgBottomTemp_F FROM root.air.wf WHERE bottom_temperature > 20'
readonly HEALTH_SQL='SELECT STDDEV(I) AS CurrentStandardDeviation, VARIANCE(I) AS CurrentVariance FROM root.amp'

stop_runtime() {
  CCDB_SEGMENT_RUNTIME=${RUNTIME} \
    "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" stop >/dev/null 2>&1 || true
}

start_runtime() {
  local phase=$1
  CCDB_SEGMENT_RUNTIME=${RUNTIME} \
  CCDB_QUERY_TELEMETRY_FILE=${OUTPUT_DIR}/${phase}-telemetry.jsonl \
  CCDB_BENCHMARK_RUN_ID=$(basename "${OUTPUT_DIR}")-${phase} \
  CCDB_SERVER_CPUSET=${SERVER_CPUSET} \
  CCDB_NUMA_NODE=${NUMA_NODE} \
    "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" start-segment-selective
}

run_sql() {
  local sql=$1
  local output=$2
  set +e
  bash "${RUNTIME}/sbin/start-cli.sh" \
    -h 127.0.0.1 -p ${PORT} -u root -pw root -e "${sql}" >"${output}" 2>&1
  local status=$?
  set -e
  printf '%s\n' "${status}" >"${output}.exit-code"
}

normalize_result() {
  sed -E '/^It costs /d' "$1" >"$2"
}

[[ -d ${SOURCE_RUNTIME} ]] || { echo "Missing source runtime: ${SOURCE_RUNTIME}" >&2; exit 1; }
[[ ! -e ${RUNTIME} ]] || { echo "Refusing to overwrite runtime: ${RUNTIME}" >&2; exit 1; }
[[ ! -e ${OUTPUT_DIR} ]] || { echo "Refusing to overwrite evidence: ${OUTPUT_DIR}" >&2; exit 1; }

mkdir -p "${OUTPUT_DIR}"
cp -a --reflink=auto "${SOURCE_RUNTIME}" "${RUNTIME}"
trap stop_runtime EXIT INT TERM
stop_runtime

start_runtime baseline
run_sql "${BASELINE_SQL}" "${OUTPUT_DIR}/baseline-query.txt"
grep -q 'Total line number' "${OUTPUT_DIR}/baseline-query.txt"
stop_runtime

python3 "${SCRIPT_DIR}/tamper_authenticated_runtime_file.py" corrupt \
  --runtime "${RUNTIME}" \
  --backup "${OUTPUT_DIR}/tampered-file.backup" \
  --manifest "${OUTPUT_DIR}/tamper-manifest.json" \
  >"${OUTPUT_DIR}/tamper-action.json"

start_runtime tampered
readonly PID_BEFORE=$(lsof -nP -iTCP:${PORT} -sTCP:LISTEN -t | head -1)
[[ -n ${PID_BEFORE} ]]
printf '%s\n' "${PID_BEFORE}" >"${OUTPUT_DIR}/pid-before-failure.txt"
run_sql "${BASELINE_SQL}" "${OUTPUT_DIR}/tampered-query.txt"
grep -Eq 'SecureFormatException|authentication|Authenticated|Encrypt problem|failed|Error|Msg:' \
  "${OUTPUT_DIR}/tampered-query.txt"
! grep -q 'Total line number' "${OUTPUT_DIR}/tampered-query.txt"

run_sql 'SHOW CLUSTER' "${OUTPUT_DIR}/post-failure-cluster.txt"
[[ $(grep -c 'Running' "${OUTPUT_DIR}/post-failure-cluster.txt") -ge 2 ]]
run_sql "${HEALTH_SQL}" "${OUTPUT_DIR}/post-failure-health-query.txt"
grep -q 'Total line number' "${OUTPUT_DIR}/post-failure-health-query.txt"
readonly PID_AFTER=$(lsof -nP -iTCP:${PORT} -sTCP:LISTEN -t | head -1)
[[ ${PID_BEFORE} == "${PID_AFTER}" ]]
printf '%s\n' "${PID_AFTER}" >"${OUTPUT_DIR}/pid-after-health-query.txt"
stop_runtime

python3 "${SCRIPT_DIR}/tamper_authenticated_runtime_file.py" restore \
  --runtime "${RUNTIME}" \
  --manifest "${OUTPUT_DIR}/tamper-manifest.json" \
  >"${OUTPUT_DIR}/restore-action.json"

start_runtime restored
run_sql "${BASELINE_SQL}" "${OUTPUT_DIR}/restored-query.txt"
grep -q 'Total line number' "${OUTPUT_DIR}/restored-query.txt"
normalize_result "${OUTPUT_DIR}/baseline-query.txt" "${OUTPUT_DIR}/baseline-query.normalized"
normalize_result "${OUTPUT_DIR}/restored-query.txt" "${OUTPUT_DIR}/restored-query.normalized"
cmp "${OUTPUT_DIR}/baseline-query.normalized" "${OUTPUT_DIR}/restored-query.normalized"
stop_runtime

python3 "${SCRIPT_DIR}/validate_datanode_post_tamper_health.py" --run-dir "${OUTPUT_DIR}"

trap - EXIT INT TERM
echo "DATANODE_POST_TAMPER_HEALTH_PASS output=${OUTPUT_DIR}"
