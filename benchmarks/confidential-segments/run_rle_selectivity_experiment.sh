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
readonly CONFIG=${CCDB_RLE_SELECTIVITY_CONFIG:-${SCRIPT_DIR}/rle_selectivity_variants.json}
readonly PLAIN_RUNTIME=${CCDB_RLE_PLAIN_RUNTIME:-${WORKSPACE}/current/ccdb-paper-plain-production-runtime-20260827}
readonly WHOLE_RUNTIME=${CCDB_RLE_WHOLE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-whole-production-runtime-20260827}
readonly SEGMENT_RUNTIME=${CCDB_RLE_SEGMENT_RUNTIME:-${WORKSPACE}/current/ccdb-paper-segment-production-runtime-20260827}
readonly SEGMENT_LOGICAL_POSITIONS=${CCDB_RLE_SEGMENT_LOGICAL_POSITIONS:-1024}
readonly OUTPUT_DIR=${1:-${WORKSPACE}/results/rle-selectivity-formal-$(date +%Y%m%d-%H%M%S)}
readonly QUERIES=${2:-RLE_SCAN_TIME_001,RLE_SCAN_TIME_01,RLE_SCAN_TIME_10,RLE_SCAN_TIME_50,RLE_SCAN_TIME_100}
readonly WARMUPS=${3:-5}
readonly MEASUREMENTS=${4:-15}
readonly RESULT_CLASS=FORMAL
readonly RUN_ID=$(basename "${OUTPUT_DIR}")
readonly AUTO_SELECT_CPUS=${CCDB_AUTO_SELECT_CPUS:-false}
readonly CPU_BINDING_MODE=${CCDB_CPU_BINDING_MODE:-CPUSET}
SERVER_CPUSET=${CCDB_SERVER_CPUSET:-0-15}
CLIENT_CPUSET=${CCDB_CLIENT_CPUSET:-16-19}
NUMA_NODE=${CCDB_NUMA_NODE:-0}
readonly MAX_HOST_CPU_UTILIZATION=${CCDB_MAX_HOST_CPU_UTILIZATION:-0.75}
readonly CPU_SELECTION_FILE=${OUTPUT_DIR}.cpu-selection.json

if [[ ${AUTO_SELECT_CPUS} != true && ${AUTO_SELECT_CPUS} != false ]]; then
  echo 'CCDB_AUTO_SELECT_CPUS must be true or false.' >&2
  exit 2
fi
if [[ ${CPU_BINDING_MODE} != CPUSET && ${CPU_BINDING_MODE} != NUMA ]]; then
  echo 'CCDB_CPU_BINDING_MODE must be CPUSET or NUMA.' >&2
  exit 2
fi
if [[ ${AUTO_SELECT_CPUS} == true ]]; then
  [[ ! -e ${OUTPUT_DIR} ]] || { echo "Refusing to overwrite output: ${OUTPUT_DIR}" >&2; exit 1; }
  [[ ! -e ${CPU_SELECTION_FILE} ]] \
    || { echo "Refusing to overwrite CPU selection: ${CPU_SELECTION_FILE}" >&2; exit 1; }
  python3 "${SCRIPT_DIR}/select_m8_quiet_cpu_set.py" \
    --output "${CPU_SELECTION_FILE}" \
    --server-count 16 \
    --client-count 4 \
    --sample-count 5 \
    --sample-seconds 2 \
    --max-core-utilization "${MAX_HOST_CPU_UTILIZATION}"
  SERVER_CPUSET=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["server_cpu_set"])' "${CPU_SELECTION_FILE}")
  CLIENT_CPUSET=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["client_cpu_set"])' "${CPU_SELECTION_FILE}")
  NUMA_NODE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["numa_node"])' "${CPU_SELECTION_FILE}")
fi
if [[ ${CPU_BINDING_MODE} == NUMA ]]; then
  SERVER_CPUSET=$(<"/sys/devices/system/node/node${NUMA_NODE}/cpulist")
  CLIENT_CPUSET=${SERVER_CPUSET}
fi
readonly SERVER_CPUSET CLIENT_CPUSET NUMA_NODE

freeze_storage_manifest() {
  local runtime=$1
  local output=$2
  find "${runtime}/data/datanode/data" -type f \
    \( -name '*.tsfile' -o -name '*.resource' -o -name '*.mods' \) \
    -printf '%P\t%s\t%T@\n' | LC_ALL=C sort >"${output}"
}

stop_all() {
  CCDB_SECURE_RUNTIME=${WHOLE_RUNTIME} \
  CCDB_SEGMENT_RUNTIME=${SEGMENT_RUNTIME} \
  CCDB_PLAIN_RUNTIME=${PLAIN_RUNTIME} \
    "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" stop >/dev/null 2>&1 || true
}

schema_smoke() {
  local runtime=$1
  local port=$2
  local output=$3
  bash "${runtime}/sbin/start-cli.sh" \
    -h 127.0.0.1 -p "${port}" -u root -pw root \
    -e 'COUNT TIMESERIES root.**' >"${output}"
  grep -Eq '\|[[:space:]]*39[[:space:]]*\|' "${output}"
}

record_binding() {
  local port=$1
  local output=$2
  local pid
  pid=$(lsof -nP -iTCP:"${port}" -sTCP:LISTEN -t | head -1)
  [[ -n ${pid} ]]
  local cpus
  local numa_mappings
  cpus=$(awk '/Cpus_allowed_list/ {print $2}' "/proc/${pid}/status")
  numa_mappings=$(
    awk -v policy="bind:${NUMA_NODE}" '$2 == policy {count++} END {print count + 0}' \
      "/proc/${pid}/numa_maps"
  )
  {
    echo "datanode_pid=${pid}"
    echo "requested_server_cpuset=${SERVER_CPUSET}"
    echo "requested_numa_node=${NUMA_NODE}"
    echo "actual_server_cpuset=${cpus}"
    echo "numa_bind_policy_mapping_count=${numa_mappings}"
    taskset -pc "${pid}"
  } >"${output}"
  [[ ${cpus} == "${SERVER_CPUSET}" && ${numa_mappings} -gt 0 ]]
}

run_block() {
  local block=$1
  local action=$2
  local variant=$3
  local runtime=$4
  local port=$5
  local root=${OUTPUT_DIR}/blocks/${block}
  mkdir -p "${root}"
  stop_all
  sleep 3
  if [[ ${CPU_BINDING_MODE} == NUMA ]]; then
    python3 "${SCRIPT_DIR}/select_m8_quiet_cpu_set.py" \
      --output "${root}/host-capacity-preflight.json" \
      --server-count 16 \
      --client-count 4 \
      --sample-count 5 \
      --sample-seconds 2 \
      --max-core-utilization "${MAX_HOST_CPU_UTILIZATION}" \
      --numa-node "${NUMA_NODE}"
  else
    python3 "${SCRIPT_DIR}/check_m8_host_load.py" \
      --output "${root}/host-load-preflight.json" \
      --cpu-set "${SERVER_CPUSET},${CLIENT_CPUSET}" \
      --max-utilization "${MAX_HOST_CPU_UTILIZATION}" \
      --sample-seconds 2
  fi
  CCDB_SECURE_RUNTIME=${WHOLE_RUNTIME} \
  CCDB_SEGMENT_RUNTIME=${SEGMENT_RUNTIME} \
  CCDB_PLAIN_RUNTIME=${PLAIN_RUNTIME} \
  CCDB_QUERY_TELEMETRY_FILE=${root}/server-telemetry.jsonl \
  CCDB_BENCHMARK_RUN_ID=${RUN_ID} \
  CCDB_SERVER_CPUSET=${SERVER_CPUSET} \
  CCDB_NUMA_NODE=${NUMA_NODE} \
  CCDB_CPU_BINDING_MODE=${CPU_BINDING_MODE} \
    "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" "${action}"
  schema_smoke "${runtime}" "${port}" "${root}/schema-smoke.txt"
  record_binding "${port}" "${root}/resource-binding.txt"
  local client_bind_command="numactl --physcpubind=${CLIENT_CPUSET} --membind=${NUMA_NODE}"
  if [[ ${CPU_BINDING_MODE} == NUMA ]]; then
    client_bind_command="numactl --cpunodebind=${NUMA_NODE} --membind=${NUMA_NODE}"
  fi
  CCDB_BENCHMARK_CONFIG=${CONFIG} \
  CCDB_CLIENT_BIND_COMMAND="${client_bind_command}" \
    "${SCRIPT_DIR}/run_persistent_jdbc_benchmark.sh" "${root}/client" \
      --variants "${variant}" \
      --queries "${QUERIES}" \
      --warmups "${WARMUPS}" \
      --measurements "${MEASUREMENTS}"
  stop_all
}

if [[ -e ${OUTPUT_DIR} ]]; then
  echo "Refusing to overwrite output: ${OUTPUT_DIR}" >&2
  exit 1
fi
if (( WARMUPS != 5 || MEASUREMENTS != 15 )); then
  echo 'Formal RLE selectivity runs require exactly 5 warmups and 15 measurements.' >&2
  exit 2
fi
for required in \
  "${CONFIG}" \
  "${PLAIN_RUNTIME}/sbin/start-standalone.sh" \
  "${WHOLE_RUNTIME}/sbin/start-standalone.sh" \
  "${SEGMENT_RUNTIME}/sbin/start-standalone.sh"; do
  [[ -e ${required} ]]
done

mkdir -p "${OUTPUT_DIR}/blocks"
if [[ ${AUTO_SELECT_CPUS} == true ]]; then
  cp "${CPU_SELECTION_FILE}" "${OUTPUT_DIR}/cpu-selection.json"
fi
freeze_storage_manifest "${WHOLE_RUNTIME}" "${OUTPUT_DIR}/whole-storage-before.tsv"
freeze_storage_manifest "${SEGMENT_RUNTIME}" "${OUTPUT_DIR}/segment-storage-before.tsv"
freeze_storage_manifest "${PLAIN_RUNTIME}" "${OUTPUT_DIR}/plain-storage-before.tsv"
{
  echo 'schema_version=CCDB-RLE-SELECTIVITY-FORMAL-RUN-2'
  echo "result_class=${RESULT_CLASS}"
  echo "run_id=${RUN_ID}"
  echo "queries=${QUERIES}"
  echo "config=${CONFIG}"
  echo "plain_runtime=${PLAIN_RUNTIME}"
  echo "whole_runtime=${WHOLE_RUNTIME}"
  echo "segment_runtime=${SEGMENT_RUNTIME}"
  echo 'protocol_id=formal_20_5_15_mean'
  echo 'phase=formal'
  echo "total_runs_per_variant=$((WARMUPS + MEASUREMENTS))"
  echo "warmups_per_variant=${WARMUPS}"
  echo "measurements_per_variant=${MEASUREMENTS}"
  echo 'latency_statistic=arithmetic_mean'
  echo 'block_order=A-plain,B-whole,C-all,D-selective'
  echo "segment_logical_positions=${SEGMENT_LOGICAL_POSITIONS}"
  echo "server_cpuset=${SERVER_CPUSET}"
  echo "client_cpuset=${CLIENT_CPUSET}"
  echo "numa_node=${NUMA_NODE}"
  echo "cpu_binding_mode=${CPU_BINDING_MODE}"
  echo "cpu_selection_mode=$([[ ${AUTO_SELECT_CPUS} == true ]] && echo AUTO_QUIET_PHYSICAL || echo EXPLICIT)"
  echo "maximum_pre_block_host_cpu_utilization=${MAX_HOST_CPU_UTILIZATION}"
} >"${OUTPUT_DIR}/run-protocol.properties"

record_exit() {
  local status=$?
  stop_all
  if (( status == 0 )); then
    printf 'PASS\n' >"${OUTPUT_DIR}/run.status"
  else
    printf 'FAIL exit_code=%d\n' "${status}" >"${OUTPUT_DIR}/run.status"
  fi
  return "${status}"
}

trap record_exit EXIT
run_block A-plain start-plain-production PLAIN_COMPRESSED "${PLAIN_RUNTIME}" 7369
run_block B-whole start-secure WHOLE_PAGE_AEAD "${WHOLE_RUNTIME}" 7269
run_block C-all start-segment-all SEGMENT_AEAD_ALL "${SEGMENT_RUNTIME}" 7469
run_block D-selective start-segment-selective SEGMENT_AEAD_SELECTIVE "${SEGMENT_RUNTIME}" 7469

freeze_storage_manifest "${WHOLE_RUNTIME}" "${OUTPUT_DIR}/whole-storage-after.tsv"
freeze_storage_manifest "${SEGMENT_RUNTIME}" "${OUTPUT_DIR}/segment-storage-after.tsv"
cmp "${OUTPUT_DIR}/whole-storage-before.tsv" "${OUTPUT_DIR}/whole-storage-after.tsv"
cmp "${OUTPUT_DIR}/segment-storage-before.tsv" "${OUTPUT_DIR}/segment-storage-after.tsv"
freeze_storage_manifest "${PLAIN_RUNTIME}" "${OUTPUT_DIR}/plain-storage-after.tsv"
cmp "${OUTPUT_DIR}/plain-storage-before.tsv" "${OUTPUT_DIR}/plain-storage-after.tsv"
printf 'PASS\n' >"${OUTPUT_DIR}/storage-invariance.status"

python3 "${SCRIPT_DIR}/validate_rle_selectivity.py" \
  --run-dir "${OUTPUT_DIR}" \
  --query-catalog "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["query_catalog"])' "${CONFIG}")" \
  --segment-logical-positions "${SEGMENT_LOGICAL_POSITIONS}" \
  --output-dir "${OUTPUT_DIR}/validated"

stop_all
trap - EXIT INT TERM
printf 'PASS\n' >"${OUTPUT_DIR}/run.status"
echo "RLE_SELECTIVITY_${RESULT_CLASS}_PASS output=${OUTPUT_DIR}"
