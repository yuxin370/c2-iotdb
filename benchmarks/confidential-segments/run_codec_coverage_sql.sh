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
readonly RUNTIME=${CCDB_CODEC_RUNTIME:-${WORKSPACE}/current/ccdb-paper-segmented-codec-coverage-v2-runtime-20260827}
readonly KEY_FILE=${WORKSPACE}/secrets/m8-reproducible-master-key.hex
readonly CONFIG=${SCRIPT_DIR}/codec_coverage_variants.json
readonly QUERY_CATALOG=${SCRIPT_DIR}/codec_coverage_queries.json
readonly OUTPUT_DIR=${1:-${WORKSPACE}/results/segmented-codec-coverage-$(date +%Y%m%d-%H%M%S)}
readonly RUN_ID=$(basename "${OUTPUT_DIR}")
readonly SERVER_CPUSET=${CCDB_SERVER_CPUSET:-24-39}
readonly CLIENT_CPUSET=${CCDB_CLIENT_CPUSET:-40-43}
readonly NUMA_NODE=${CCDB_NUMA_NODE:-1}
readonly HOST=127.0.0.1
readonly PORT=7469

freeze_storage_manifest() {
  local output=$1
  find "${RUNTIME}/data/datanode/data" -type f \
    \( -name '*.tsfile' -o -name '*.resource' -o -name '*.mods' \) \
    -printf '%P\t%s\t%T@\n' | LC_ALL=C sort >"${output}"
}

stop_runtime() {
  if [[ -x ${RUNTIME}/sbin/stop-standalone.sh ]]; then
    bash "${RUNTIME}/sbin/stop-standalone.sh" -f >/dev/null 2>&1 || true
  fi
}

run_cli() {
  local sql=$1
  bash "${RUNTIME}/sbin/start-cli.sh" \
    -h "${HOST}" -p "${PORT}" -u root -pw root -e "${sql}"
}

wait_until_ready() {
  local attempt
  for attempt in $(seq 1 60); do
    if run_cli 'SHOW CLUSTER' >"${OUTPUT_DIR}/show-cluster.log" 2>&1 \
      && [[ $(grep -c 'Running' "${OUTPUT_DIR}/show-cluster.log" || true) -ge 2 ]]; then
      return 0
    fi
    sleep 2
  done
  cat "${OUTPUT_DIR}/show-cluster.log" >&2 || true
  echo "Codec-coverage runtime did not become ready on port ${PORT}." >&2
  return 1
}

clear_environment() {
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  unset IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT || true
  unset IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE || true
  unset IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE || true
  unset IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID || true
  unset IOTDB_CONFIDENTIAL_VARIANT || true
  unset IOTDB_CONFIDENTIAL_LAYOUT || true
}

cleanup() {
  clear_environment
  stop_runtime
}

for required in \
  "${RUNTIME}/sbin/start-standalone.sh" \
  "${RUNTIME}/source-files.tsv" \
  "${RUNTIME}/conversion-manifest.tsv" \
  "${RUNTIME}/conversion-policy.properties" \
  "${KEY_FILE}" \
  "${CONFIG}" \
  "${QUERY_CATALOG}"; do
  if [[ ! -e ${required} ]]; then
    echo "Required path does not exist: ${required}" >&2
    exit 1
  fi
done
if [[ -e ${OUTPUT_DIR} ]]; then
  echo "Refusing to overwrite output: ${OUTPUT_DIR}" >&2
  exit 1
fi

mkdir -p "${OUTPUT_DIR}"
freeze_storage_manifest "${OUTPUT_DIR}/storage-before.tsv"
cp "${RUNTIME}/source-files.tsv" "${OUTPUT_DIR}/source-files.tsv"
cp "${RUNTIME}/conversion-manifest.tsv" "${OUTPUT_DIR}/conversion-manifest.tsv"
cp "${RUNTIME}/conversion-policy.properties" "${OUTPUT_DIR}/conversion-policy.properties"
{
  echo 'schema_version=CCDB-CODEC-COVERAGE-RUN-1'
  echo 'result_class=FORMAL_CORRECTNESS'
  echo "run_id=${RUN_ID}"
  echo 'variant=SEGMENT_AEAD_SELECTIVE'
  echo 'warmups=1'
  echo 'measurements=2'
  echo "server_cpuset=${SERVER_CPUSET}"
  echo "client_cpuset=${CLIENT_CPUSET}"
  echo "numa_node=${NUMA_NODE}"
  echo 'performance_claims=NONE'
  echo 'source_data_policy=EXISTING_TSFILES_STRUCTURE_PRESERVING_SEGMENT_REFRAMING'
} >"${OUTPUT_DIR}/run-protocol.properties"

trap cleanup EXIT INT TERM
stop_runtime
IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
export IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT=FORCE_SEGMENTED
export IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE=SEGMENT_AEAD_SELECTIVE
export IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE=${OUTPUT_DIR}/server-telemetry.jsonl
export IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID=${RUN_ID}
export IOTDB_CONFIDENTIAL_VARIANT=SEGMENT_AEAD_SELECTIVE
export IOTDB_CONFIDENTIAL_LAYOUT=SEGMENTED_AUTHENTICATED
unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true

numactl --physcpubind="${SERVER_CPUSET}" --membind="${NUMA_NODE}" \
  bash "${RUNTIME}/sbin/start-standalone.sh"
clear_environment
wait_until_ready
run_cli 'SHOW TIMESERIES root.confidential.**' >"${OUTPUT_DIR}/show-timeseries.log"
grep -Eq 'root\.confidential\.benchmark\.labels.*DICTIONARY' \
  "${OUTPUT_DIR}/show-timeseries.log"
grep -Eq 'root\.confidential\.benchmark\.delta.*TS_2DIFF' \
  "${OUTPUT_DIR}/show-timeseries.log"

CCDB_BENCHMARK_CONFIG=${CONFIG} \
CCDB_CLIENT_BIND_COMMAND="numactl --physcpubind=${CLIENT_CPUSET} --membind=${NUMA_NODE}" \
  "${SCRIPT_DIR}/run_persistent_jdbc_benchmark.sh" "${OUTPUT_DIR}/client" \
    --variants SEGMENT_AEAD_SELECTIVE \
    --queries DICT_FILTER_COUNT,TS2_SUM_RANGE,TS2_EXPR_SUM_RANGE \
    --warmups 1 \
    --measurements 2

stop_runtime
freeze_storage_manifest "${OUTPUT_DIR}/storage-after.tsv"
cmp "${OUTPUT_DIR}/storage-before.tsv" "${OUTPUT_DIR}/storage-after.tsv"
printf 'PASS\n' >"${OUTPUT_DIR}/storage-invariance.status"

python3 "${SCRIPT_DIR}/validate_codec_coverage.py" \
  --run-dir "${OUTPUT_DIR}" \
  --query-catalog "${QUERY_CATALOG}" \
  --output-dir "${OUTPUT_DIR}/validated"

trap - EXIT INT TERM
echo "CODEC_COVERAGE_FORMAL_CORRECTNESS_PASS output=${OUTPUT_DIR}"
