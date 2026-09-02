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
readonly WORKSPACE=/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace
readonly SOURCE_DISTRIBUTION=${REPOSITORY}/iotdb/distribution/target/apache-iotdb-2.0.11-SNAPSHOT-all-bin/apache-iotdb-2.0.11-SNAPSHOT-all-bin
readonly SOURCE_ROOT=${WORKSPACE}/datasets/codec-coverage-selective-v2
readonly RUNTIME=${CCDB_CODEC_RUNTIME:-${WORKSPACE}/current/ccdb-paper-segmented-codec-coverage-v2-runtime-20260827}
readonly LOG_DIR=${WORKSPACE}/logs/segmented-codec-coverage-v2-import-20260827
readonly SCRATCH_ROOT=${WORKSPACE}/scratch
readonly KEY_FILE=${WORKSPACE}/secrets/m8-reproducible-master-key.hex
readonly SYSTEM_PROPERTIES=${REPOSITORY}/benchmarks/confidential-segments/runtime/iotdb-system-secure-segmented.properties
readonly DATANODE_MEMORY_SIZE=${CCDB_DATANODE_MEMORY_SIZE:-24G}
readonly CONFIGNODE_MEMORY_SIZE=${CCDB_CONFIGNODE_MEMORY_SIZE:-2G}
readonly HOST=127.0.0.1
readonly PORT=7469
readonly -a SOURCE_FILES=(
  ${SOURCE_ROOT}/selective-dictionary-text-cardinality_4-nonaligned-snappy-131072.tsfile
  ${SOURCE_ROOT}/selective-ts_2diff-int32-stable-nonaligned-snappy-131072.tsfile
)
readonly -a CURRENT_JARS=(
  ${REPOSITORY}/iotdb/iotdb-core/calc-commons/target/calc-commons-2.0.11-SNAPSHOT.jar
  ${REPOSITORY}/iotdb/iotdb-core/datanode/target/iotdb-server-2.0.11-SNAPSHOT.jar
  ${REPOSITORY}/tsfile/java/tsfile/target/tsfile-2.3.2-SNAPSHOT.jar
)

STAGING=

require_path() {
  if [[ ! -e $1 ]]; then
    echo "Required path does not exist: $1" >&2
    exit 1
  fi
}

set_node_memory() {
  local file=$1
  local value=$2
  if [[ ! ${value} =~ ^[1-9][0-9]*[MG]$ ]] || ! grep -q '^MEMORY_SIZE=' "${file}"; then
    echo "Cannot configure absolute memory ${value} in ${file}" >&2
    exit 1
  fi
  sed -i -E "0,/^MEMORY_SIZE=.*/s//MEMORY_SIZE=${value}/" "${file}"
  grep -qx "MEMORY_SIZE=${value}" "${file}"
}

source_manifest() {
  local output=$1
  : >"${output}"
  local source
  for source in "${SOURCE_FILES[@]}"; do
    printf '%s\t%s\t%s\n' \
      "$(basename "${source}")" \
      "$(stat -c '%s' "${source}")" \
      "$(sha256sum "${source}" | awk '{print $1}')" >>"${output}"
  done
}

stop_runtime() {
  if [[ -x ${RUNTIME}/sbin/stop-standalone.sh ]]; then
    bash "${RUNTIME}/sbin/stop-standalone.sh" -f >/dev/null 2>&1 || true
  fi
}

cleanup() {
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  unset IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT || true
  unset IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE || true
  stop_runtime
  if [[ -n ${STAGING} && ${STAGING} == "${SCRATCH_ROOT}/codec-coverage-import-"* ]]; then
    rm -rf -- "${STAGING}"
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
    if run_cli 'SHOW CLUSTER' >"${LOG_DIR}/show-cluster.log" 2>&1 \
      && [[ $(grep -c 'Running' "${LOG_DIR}/show-cluster.log" || true) -ge 2 ]]; then
      cat "${LOG_DIR}/show-cluster.log"
      return 0
    fi
    sleep 2
  done
  cat "${LOG_DIR}/show-cluster.log" >&2 || true
  echo "Codec-coverage runtime did not become ready on port ${PORT}." >&2
  return 1
}

for required in \
  "${SOURCE_DISTRIBUTION}/sbin/start-standalone.sh" \
  "${SOURCE_DISTRIBUTION}/tools/import-data.sh" \
  "${SYSTEM_PROPERTIES}" \
  "${SOURCE_ROOT}/conversion-manifest.tsv" \
  "${SOURCE_ROOT}/conversion-policy.properties" \
  "${SOURCE_FILES[@]}" \
  "${CURRENT_JARS[@]}"; do
  require_path "${required}"
done
if [[ -e ${RUNTIME} ]]; then
  echo "Target runtime already exists; refusing to overwrite: ${RUNTIME}" >&2
  exit 1
fi

mkdir -p "$(dirname "${RUNTIME}")" "${LOG_DIR}" "${SCRATCH_ROOT}" "$(dirname "${KEY_FILE}")"
source_manifest "${LOG_DIR}/source-files-before.tsv"

mkdir -p "${RUNTIME}"
rsync -a --exclude=/data/ --exclude=/logs/ "${SOURCE_DISTRIBUTION}/" "${RUNTIME}/"
mkdir -p "${RUNTIME}/data" "${RUNTIME}/logs"
for current_jar in "${CURRENT_JARS[@]}"; do
  install -m 0644 "${current_jar}" "${RUNTIME}/lib/$(basename "${current_jar}")"
done
cp "${SYSTEM_PROPERTIES}" "${RUNTIME}/conf/iotdb-system.properties"
set_node_memory "${RUNTIME}/conf/datanode-env.sh" "${DATANODE_MEMORY_SIZE}"
set_node_memory "${RUNTIME}/conf/confignode-env.sh" "${CONFIGNODE_MEMORY_SIZE}"

umask 077
printf '%s' 'm8-reproducible-authenticated-key' | od -An -v -tx1 | tr -d ' \n' >"${KEY_FILE}"
printf '\n' >>"${KEY_FILE}"

STAGING=$(mktemp -d "${SCRATCH_ROOT}/codec-coverage-import-XXXXXX")
for source in "${SOURCE_FILES[@]}"; do
  install -m 0444 "${source}" "${STAGING}/$(basename "${source}")"
done

trap cleanup EXIT INT TERM
IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
export IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT=FORCE_SEGMENTED
export IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE=SEGMENT_AEAD_SELECTIVE
unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true

bash "${RUNTIME}/sbin/start-standalone.sh"
wait_until_ready
timeout 600 bash "${RUNTIME}/tools/import-data.sh" \
  -ft tsfile -h "${HOST}" -p "${PORT}" -u root -pw root \
  -s "${STAGING}" -os none -of none -tn 1 >"${LOG_DIR}/import.log" 2>&1
if grep -Eq 'Failed to import|Processed fail file|LoadTsFile.*failed|Exception in thread' \
  "${LOG_DIR}/import.log"; then
  cat "${LOG_DIR}/import.log" >&2
  echo 'Codec-coverage import failed.' >&2
  exit 1
fi

run_cli 'SHOW TIMESERIES root.confidential.**' >"${LOG_DIR}/show-timeseries.log"
grep -Eq 'root\.confidential\.benchmark\.labels.*DICTIONARY' "${LOG_DIR}/show-timeseries.log"
grep -Eq 'root\.confidential\.benchmark\.delta.*TS_2DIFF' "${LOG_DIR}/show-timeseries.log"
run_cli 'COUNT TIMESERIES root.confidential.**' >"${LOG_DIR}/count-timeseries.log"
grep -Eq '\|[[:space:]]*2[[:space:]]*\|' "${LOG_DIR}/count-timeseries.log"

source_manifest "${LOG_DIR}/source-files-after.tsv"
cmp "${LOG_DIR}/source-files-before.tsv" "${LOG_DIR}/source-files-after.tsv"
cp "${LOG_DIR}/source-files-after.tsv" "${RUNTIME}/source-files.tsv"
cp "${SOURCE_ROOT}/conversion-manifest.tsv" "${RUNTIME}/conversion-manifest.tsv"
cp "${SOURCE_ROOT}/conversion-policy.properties" "${RUNTIME}/conversion-policy.properties"

echo "CODEC_COVERAGE_RUNTIME_READY runtime=${RUNTIME} port=${PORT} source_files=2"
