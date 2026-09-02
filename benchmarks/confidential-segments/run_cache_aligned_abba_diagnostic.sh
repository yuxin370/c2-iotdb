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
readonly CONFIG=${SCRIPT_DIR}/cache_aligned_variants.json
readonly PLAIN_RUNTIME=${CCDB_PLAIN_RUNTIME:-${WORKSPACE}/current/ccdb-paper-plain-compressed-2.0-runtime-20260826}
readonly SECURE_RUNTIME=${CCDB_SECURE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-paired-runtime-20260825}
readonly OUTPUT_DIR=${1:-${WORKSPACE}/results/cache-aligned-abba-$(date +%Y%m%d-%H%M%S)}
readonly QUERIES=${2:-Q3,Q8,QT2}
readonly WARMUPS=${3:-5}
readonly MEASUREMENTS=${4:-10}
readonly RUN_ID=$(basename "${OUTPUT_DIR}")
readonly SERVER_CPUSET=${CCDB_SERVER_CPUSET:-0-15}
readonly CLIENT_CPUSET=${CCDB_CLIENT_CPUSET:-16-19}
readonly NUMA_NODE=${CCDB_NUMA_NODE:-0}

freeze_storage_manifest() {
  local runtime=$1
  local output=$2
  find "${runtime}/data/datanode/data" -type f \
    \( -name '*.tsfile' -o -name '*.resource' -o -name '*.mods' \) \
    -printf '%P\t%s\t%T@\n' | LC_ALL=C sort >"${output}"
}

stop_all() {
  "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" stop >/dev/null 2>&1 || true
}

schema_smoke() {
  local runtime=$1
  local port=$2
  local output=$3
  bash "${runtime}/sbin/start-cli.sh" \
    -h 127.0.0.1 -p "${port}" -u root -pw root \
    -e 'COUNT TIMESERIES root.**' >"${output}"
  if ! grep -Eq '\|[[:space:]]*39[[:space:]]*\|' "${output}"; then
    echo "Expected 39 time series; see ${output}" >&2
    return 1
  fi
}

record_binding() {
  local port=$1
  local output=$2
  local pid
  pid=$(lsof -nP -iTCP:"${port}" -sTCP:LISTEN -t | head -1)
  if [[ -z ${pid} ]]; then
    echo "No DataNode listener found on port ${port}" >&2
    return 1
  fi
  local actual_cpus
  local actual_mems
  local bound_numa_mappings
  actual_cpus=$(awk '/Cpus_allowed_list/ {print $2}' "/proc/${pid}/status")
  actual_mems=$(awk '/Mems_allowed_list/ {print $2}' "/proc/${pid}/status")
  bound_numa_mappings=$(
    awk -v policy="bind:${NUMA_NODE}" '$2 == policy {count++} END {print count + 0}' \
      "/proc/${pid}/numa_maps"
  )
  {
    echo "datanode_pid=${pid}"
    echo "requested_server_cpuset=${SERVER_CPUSET}"
    echo "requested_numa_node=${NUMA_NODE}"
    echo "actual_server_cpuset=${actual_cpus}"
    echo "actual_mems_allowed=${actual_mems}"
    echo "numa_bind_policy_mapping_count=${bound_numa_mappings}"
    taskset -pc "${pid}"
  } >"${output}"
  if [[ ${actual_cpus} != "${SERVER_CPUSET}" || ${bound_numa_mappings} -eq 0 ]]; then
    echo "CPU/NUMA binding mismatch; see ${output}" >&2
    return 1
  fi
}

run_block() {
  local block_id=$1
  local action=$2
  local variant=$3
  local runtime=$4
  local port=$5
  local block_dir=${OUTPUT_DIR}/blocks/${block_id}
  mkdir -p "${block_dir}"

  stop_all
  sleep 3
  CCDB_QUERY_TELEMETRY_FILE=${block_dir}/server-telemetry.jsonl \
  CCDB_BENCHMARK_RUN_ID=${RUN_ID} \
  CCDB_SERVER_CPUSET=${SERVER_CPUSET} \
  CCDB_NUMA_NODE=${NUMA_NODE} \
    "${SCRIPT_DIR}/control_cache_aligned_runtime.sh" "${action}"

  schema_smoke "${runtime}" "${port}" "${block_dir}/schema-smoke.txt"
  record_binding "${port}" "${block_dir}/resource-binding.txt"
  CCDB_BENCHMARK_CONFIG=${CONFIG} \
  CCDB_CLIENT_BIND_COMMAND="numactl --physcpubind=${CLIENT_CPUSET} --membind=${NUMA_NODE}" \
    "${SCRIPT_DIR}/run_persistent_jdbc_benchmark.sh" "${block_dir}/client" \
      --variants "${variant}" \
      --queries "${QUERIES}" \
      --warmups "${WARMUPS}" \
      --measurements "${MEASUREMENTS}"
  stop_all
}

if [[ -e ${OUTPUT_DIR} ]]; then
  echo "Refusing to overwrite existing diagnostic output: ${OUTPUT_DIR}" >&2
  exit 1
fi
if (( WARMUPS < 0 || MEASUREMENTS < 1 )); then
  echo 'Warmups must be non-negative and measurements must be positive.' >&2
  exit 2
fi
for required in \
  "${CONFIG}" \
  "${PLAIN_RUNTIME}/sbin/start-standalone.sh" \
  "${SECURE_RUNTIME}/sbin/start-standalone.sh"; do
  if [[ ! -e ${required} ]]; then
    echo "Required path does not exist: ${required}" >&2
    exit 1
  fi
done

mkdir -p "${OUTPUT_DIR}/blocks"
freeze_storage_manifest "${PLAIN_RUNTIME}" "${OUTPUT_DIR}/plain-storage-before.tsv"
freeze_storage_manifest "${SECURE_RUNTIME}" "${OUTPUT_DIR}/secure-storage-before.tsv"
{
  echo "schema_version=CCDB-CACHE-ALIGNED-ABBA-RUN-1"
  echo "run_id=${RUN_ID}"
  echo "queries=${QUERIES}"
  echo "warmups_per_block=${WARMUPS}"
  echo "measurements_per_block=${MEASUREMENTS}"
  echo "block_order=A-plain,B-secure,C-secure,D-plain"
  echo "server_cpuset=${SERVER_CPUSET}"
  echo "client_cpuset=${CLIENT_CPUSET}"
  echo "numa_node=${NUMA_NODE}"
  echo "java_tool_options=${JAVA_TOOL_OPTIONS:-}"
} >"${OUTPUT_DIR}/run-protocol.properties"

trap stop_all EXIT INT TERM
run_block A-plain start-plain PLAIN_COMPRESSED_CACHE_BYPASS "${PLAIN_RUNTIME}" 7369
run_block B-secure start-secure WHOLE_PAGE_AEAD "${SECURE_RUNTIME}" 7269
run_block C-secure start-secure WHOLE_PAGE_AEAD "${SECURE_RUNTIME}" 7269
run_block D-plain start-plain PLAIN_COMPRESSED_CACHE_BYPASS "${PLAIN_RUNTIME}" 7369

freeze_storage_manifest "${PLAIN_RUNTIME}" "${OUTPUT_DIR}/plain-storage-after.tsv"
freeze_storage_manifest "${SECURE_RUNTIME}" "${OUTPUT_DIR}/secure-storage-after.tsv"
cmp "${OUTPUT_DIR}/plain-storage-before.tsv" "${OUTPUT_DIR}/plain-storage-after.tsv"
cmp "${OUTPUT_DIR}/secure-storage-before.tsv" "${OUTPUT_DIR}/secure-storage-after.tsv"
printf 'PASS\n' >"${OUTPUT_DIR}/storage-invariance.status"

python3 "${SCRIPT_DIR}/validate_cache_aligned_diagnostic.py" \
  --run-dir "${OUTPUT_DIR}" \
  --output-dir "${OUTPUT_DIR}/validated"

stop_all
trap - EXIT INT TERM
echo "CACHE_ALIGNED_ABBA_PASS output=${OUTPUT_DIR}"
