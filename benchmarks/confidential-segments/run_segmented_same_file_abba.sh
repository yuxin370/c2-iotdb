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
readonly CONFIG=${CCDB_SEGMENT_BENCHMARK_CONFIG:-${SCRIPT_DIR}/segmented_mechanism_variants.json}
readonly RUNTIME=${CCDB_SEGMENT_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-segmented-runtime-20260827}
readonly OUTPUT_DIR=${1:-${WORKSPACE}/results/segmented-same-file-abba-$(date +%Y%m%d-%H%M%S)}
readonly QUERIES=${2:-RLE_TIME_01,RLE_SLICE_1000,RLE_WINDOW_01}
readonly WARMUPS=${3:-0}
readonly MEASUREMENTS=${4:-1}
readonly RUN_ID=$(basename "${OUTPUT_DIR}")
readonly SERVER_CPUSET=${CCDB_SERVER_CPUSET:-0-15}
readonly CLIENT_CPUSET=${CCDB_CLIENT_CPUSET:-16-19}
readonly NUMA_NODE=${CCDB_NUMA_NODE:-0}

freeze_storage_manifest() {
  find "${RUNTIME}/data/datanode/data" -type f \
    \( -name '*.tsfile' -o -name '*.resource' -o -name '*.mods' \) \
    -printf '%P\t%s\t%T@\n' | LC_ALL=C sort >"$1"
}

stop_all() {
  "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" stop >/dev/null 2>&1 || true
}

schema_smoke() {
  local output=$1
  bash "${RUNTIME}/sbin/start-cli.sh" \
    -h 127.0.0.1 -p 7469 -u root -pw root \
    -e 'COUNT TIMESERIES root.**' >"${output}"
  grep -Eq '\|[[:space:]]*39[[:space:]]*\|' "${output}"
}

record_binding() {
  local output=$1
  local pid
  pid=$(lsof -nP -iTCP:7469 -sTCP:LISTEN -t | head -1)
  [[ -n ${pid} ]]
  local cpus
  local numa_mappings
  cpus=$(awk '/Cpus_allowed_list/ {print $2}' "/proc/${pid}/status")
  numa_mappings=$(awk -v policy="bind:${NUMA_NODE}" '$2 == policy {count++} END {print count + 0}' "/proc/${pid}/numa_maps")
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
  local root=${OUTPUT_DIR}/blocks/${block}
  mkdir -p "${root}"
  stop_all
  sleep 3
  CCDB_QUERY_TELEMETRY_FILE=${root}/server-telemetry.jsonl \
  CCDB_BENCHMARK_RUN_ID=${RUN_ID} \
  CCDB_SERVER_CPUSET=${SERVER_CPUSET} \
  CCDB_NUMA_NODE=${NUMA_NODE} \
    "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" "${action}"
  schema_smoke "${root}/schema-smoke.txt"
  record_binding "${root}/resource-binding.txt"
  CCDB_BENCHMARK_CONFIG=${CONFIG} \
  CCDB_CLIENT_BIND_COMMAND="numactl --physcpubind=${CLIENT_CPUSET} --membind=${NUMA_NODE}" \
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
if (( WARMUPS < 0 || MEASUREMENTS < 1 )); then
  echo 'Warmups must be non-negative and measurements positive.' >&2
  exit 2
fi
for required in "${CONFIG}" "${RUNTIME}/sbin/start-standalone.sh"; do
  if [[ ! -e ${required} ]]; then
    echo "Required path does not exist: ${required}" >&2
    exit 1
  fi
done

mkdir -p "${OUTPUT_DIR}/blocks"
freeze_storage_manifest "${OUTPUT_DIR}/storage-before.tsv"
{
  echo 'schema_version=CCDB-SEGMENTED-SAME-FILE-ABBA-RUN-1'
  echo "run_id=${RUN_ID}"
  echo "queries=${QUERIES}"
  echo "warmups_per_block=${WARMUPS}"
  echo "measurements_per_block=${MEASUREMENTS}"
  echo 'block_order=A-all,B-selective,C-selective,D-all'
  echo 'shared_runtime_and_data=true'
  echo "server_cpuset=${SERVER_CPUSET}"
  echo "client_cpuset=${CLIENT_CPUSET}"
  echo "numa_node=${NUMA_NODE}"
} >"${OUTPUT_DIR}/run-protocol.properties"

trap stop_all EXIT INT TERM
run_block A-all start-segment-all SEGMENT_AEAD_ALL
run_block B-selective start-segment-selective SEGMENT_AEAD_SELECTIVE
run_block C-selective start-segment-selective SEGMENT_AEAD_SELECTIVE
run_block D-all start-segment-all SEGMENT_AEAD_ALL

freeze_storage_manifest "${OUTPUT_DIR}/storage-after.tsv"
cmp "${OUTPUT_DIR}/storage-before.tsv" "${OUTPUT_DIR}/storage-after.tsv"
printf 'PASS\n' >"${OUTPUT_DIR}/storage-invariance.status"

validator=(
  python3 "${SCRIPT_DIR}/validate_segmented_abba.py"
  --run-dir "${OUTPUT_DIR}"
  --output-dir "${OUTPUT_DIR}/validated"
)
if [[ ${CCDB_SEGMENT_ENFORCE_NOISE:-0} == 1 ]]; then
  validator+=(--enforce-noise)
fi
if [[ ${CCDB_SEGMENT_EXPECT_FULL_SELECTION:-0} == 1 ]]; then
  validator+=(--expect-full-selection)
fi
if [[ ${CCDB_SEGMENT_REQUIRE_STRICT_REDUCTION:-0} == 1 ]]; then
  validator+=(--require-strict-reduction)
fi
"${validator[@]}"

stop_all
trap - EXIT INT TERM
echo "SEGMENTED_SAME_FILE_ABBA_PASS output=${OUTPUT_DIR}"
