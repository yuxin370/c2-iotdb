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
readonly PLAIN_RUNTIME=${CCDB_PLAIN_RUNTIME:-${WORKSPACE}/current/ccdb-paper-plain-compressed-2.0-runtime-20260826}
readonly SECURE_RUNTIME=${CCDB_SECURE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-paired-runtime-20260825}
readonly OUTPUT_DIR=${1:-${WORKSPACE}/results/same-version-p0-telemetry-$(date +%Y%m%d-%H%M%S)}
readonly WARMUPS=${2:-5}
readonly MEASUREMENTS=${3:-10}
readonly QUERIES=${4:-Q1,Q2,Q3,Q8,QT2,QT3}
readonly RUN_ID=$(basename "${OUTPUT_DIR}")
readonly TELEMETRY_DIR=${OUTPUT_DIR}/server-telemetry
readonly CLIENT_DIR=${OUTPUT_DIR}/client

freeze_storage_manifest() {
  local runtime=$1
  local output=$2
  find "${runtime}/data/datanode/data" -type f \
    \( -name '*.tsfile' -o -name '*.resource' -o -name '*.mods' \) \
    -printf '%P\t%s\t%T@\n' | LC_ALL=C sort >"${output}"
}

if [[ -e ${OUTPUT_DIR} ]]; then
  echo "Refusing to overwrite existing preflight output: ${OUTPUT_DIR}" >&2
  exit 1
fi
if (( WARMUPS < 0 || MEASUREMENTS < 1 )); then
  echo 'Warmups must be non-negative and measurements must be positive.' >&2
  exit 2
fi

mkdir -p "${OUTPUT_DIR}"
freeze_storage_manifest "${PLAIN_RUNTIME}" "${OUTPUT_DIR}/plain-storage-before.tsv"
freeze_storage_manifest "${SECURE_RUNTIME}" "${OUTPUT_DIR}/secure-storage-before.tsv"
cleanup() {
  "${SCRIPT_DIR}/control_same_version_runtimes.sh" stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

"${SCRIPT_DIR}/control_same_version_runtimes.sh" stop
CCDB_QUERY_TELEMETRY_DIR=${TELEMETRY_DIR} \
CCDB_BENCHMARK_RUN_ID=${RUN_ID} \
  "${SCRIPT_DIR}/control_same_version_runtimes.sh" start

"${SCRIPT_DIR}/run_persistent_jdbc_benchmark.sh" "${CLIENT_DIR}" \
  --queries "${QUERIES}" \
  --warmups "${WARMUPS}" \
  --measurements "${MEASUREMENTS}"

freeze_storage_manifest "${PLAIN_RUNTIME}" "${OUTPUT_DIR}/plain-storage-after.tsv"
freeze_storage_manifest "${SECURE_RUNTIME}" "${OUTPUT_DIR}/secure-storage-after.tsv"
cmp "${OUTPUT_DIR}/plain-storage-before.tsv" "${OUTPUT_DIR}/plain-storage-after.tsv"
cmp "${OUTPUT_DIR}/secure-storage-before.tsv" "${OUTPUT_DIR}/secure-storage-after.tsv"
printf 'PASS\n' >"${OUTPUT_DIR}/storage-invariance.status"

python3 "${SCRIPT_DIR}/validate_same_version_telemetry.py" \
  --client-dir "${CLIENT_DIR}" \
  --plain-jsonl "${TELEMETRY_DIR}/plain.jsonl" \
  --secure-jsonl "${TELEMETRY_DIR}/secure.jsonl" \
  --output-dir "${OUTPUT_DIR}/validated"

python3 "${SCRIPT_DIR}/freeze_same_version_experiment.py" \
  --output "${OUTPUT_DIR}/experiment-identity.json"

cleanup
trap - EXIT INT TERM
echo "SAME_VERSION_P0_PREFLIGHT_PASS output=${OUTPUT_DIR}"
