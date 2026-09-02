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

readonly WORKSPACE=/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace
readonly PLAIN_RUNTIME=${CCDB_PLAIN_RUNTIME:-${WORKSPACE}/current/ccdb-paper-plain-compressed-2.0-runtime-20260826}
readonly SECURE_RUNTIME=${CCDB_SECURE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-paired-runtime-20260825}
readonly SEGMENT_RUNTIME=${CCDB_SEGMENT_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-segmented-runtime-20260827}
readonly KEY_FILE=${CCDB_KEY_FILE:-${WORKSPACE}/secrets/paper-master-key-20260823.hex}
readonly SERVER_CPUSET=${CCDB_SERVER_CPUSET:-0-15}
readonly NUMA_NODE=${CCDB_NUMA_NODE:-0}
readonly CPU_BINDING_MODE=${CCDB_CPU_BINDING_MODE:-CPUSET}
readonly HOST=127.0.0.1

if [[ ${CPU_BINDING_MODE} != CPUSET && ${CPU_BINDING_MODE} != NUMA ]]; then
  echo 'CCDB_CPU_BINDING_MODE must be CPUSET or NUMA.' >&2
  exit 2
fi

usage() {
  echo "Usage: $0 {start-plain|start-plain-production|start-secure|start-segment-all|start-segment-selective|stop|status}" >&2
}

run_cli() {
  local runtime=$1
  local port=$2
  local sql=${3:-'SHOW CLUSTER'}
  bash "${runtime}/sbin/start-cli.sh" \
    -h "${HOST}" -p "${port}" -u root -pw root -e "${sql}"
}

is_ready() {
  local runtime=$1
  local port=$2
  local output
  output=$(run_cli "${runtime}" "${port}" 2>/dev/null) || return 1
  [[ $(grep -c 'Running' <<<"${output}" || true) -ge 2 ]]
}

wait_ready() {
  local label=$1
  local runtime=$2
  local port=$3
  local attempt
  for attempt in $(seq 1 60); do
    if is_ready "${runtime}" "${port}"; then
      echo "READY ${label} port=${port}"
      return 0
    fi
    sleep 2
  done
  echo "Runtime did not become ready: ${label} port=${port}" >&2
  return 1
}

require_start_environment() {
  if [[ -z ${CCDB_QUERY_TELEMETRY_FILE:-} || -z ${CCDB_BENCHMARK_RUN_ID:-} ]]; then
    echo 'CCDB_QUERY_TELEMETRY_FILE and CCDB_BENCHMARK_RUN_ID are required.' >&2
    return 1
  fi
  if [[ -e ${CCDB_QUERY_TELEMETRY_FILE} ]]; then
    echo "Refusing to append to existing telemetry: ${CCDB_QUERY_TELEMETRY_FILE}" >&2
    return 1
  fi
  mkdir -p "$(dirname "${CCDB_QUERY_TELEMETRY_FILE}")"
}

configure_telemetry() {
  local variant=$1
  local layout=$2
  export IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE=${CCDB_QUERY_TELEMETRY_FILE}
  export IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID=${CCDB_BENCHMARK_RUN_ID}
  export IOTDB_CONFIDENTIAL_VARIANT=${variant}
  export IOTDB_CONFIDENTIAL_LAYOUT=${layout}
}

clear_environment() {
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  unset IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT || true
  unset IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE || true
  unset IOTDB_CONFIDENTIAL_CHUNK_CACHE_BYPASS || true
  unset IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE || true
  unset IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID || true
  unset IOTDB_CONFIDENTIAL_VARIANT || true
  unset IOTDB_CONFIDENTIAL_LAYOUT || true
}

start_bound() {
  local label=$1
  local runtime=$2
  local port=$3
  local -a binding=(--membind="${NUMA_NODE}")
  if [[ ${CPU_BINDING_MODE} == NUMA ]]; then
    binding+=(--cpunodebind="${NUMA_NODE}")
  else
    binding+=(--physcpubind="${SERVER_CPUSET}")
  fi
  numactl "${binding[@]}" bash "${runtime}/sbin/start-standalone.sh"
  clear_environment
  wait_ready "${label}" "${runtime}" "${port}"
}

start_plain() {
  require_start_environment
  [[ -x ${PLAIN_RUNTIME}/sbin/start-standalone.sh ]]
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  export IOTDB_CONFIDENTIAL_CHUNK_CACHE_BYPASS=true
  configure_telemetry \
    PLAIN_COMPRESSED_CACHE_BYPASS \
    PAGE_PRESERVING_PLAIN_CACHE_BYPASS
  start_bound PLAIN_COMPRESSED_CACHE_BYPASS "${PLAIN_RUNTIME}" 7369
}

start_plain_production() {
  require_start_environment
  [[ -x ${PLAIN_RUNTIME}/sbin/start-standalone.sh ]]
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  unset IOTDB_CONFIDENTIAL_CHUNK_CACHE_BYPASS || true
  configure_telemetry PLAIN_COMPRESSED PAGE_PRESERVING_PLAIN
  start_bound PLAIN_COMPRESSED "${PLAIN_RUNTIME}" 7369
}

start_secure() {
  require_start_environment
  [[ -x ${SECURE_RUNTIME}/sbin/start-standalone.sh ]]
  [[ -r ${KEY_FILE} ]]
  IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
  export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  unset IOTDB_CONFIDENTIAL_CHUNK_CACHE_BYPASS || true
  configure_telemetry WHOLE_PAGE_AEAD PAGE_PRESERVING_AUTHENTICATED
  start_bound WHOLE_PAGE_AEAD "${SECURE_RUNTIME}" 7269
}

start_segmented() {
  local query_mode=$1
  local variant=$2
  require_start_environment
  [[ -x ${SEGMENT_RUNTIME}/sbin/start-standalone.sh ]]
  [[ -r ${KEY_FILE} ]]
  IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
  export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  export IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT=FORCE_SEGMENTED
  export IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE=${query_mode}
  unset IOTDB_CONFIDENTIAL_CHUNK_CACHE_BYPASS || true
  configure_telemetry "${variant}" SEGMENTED_AUTHENTICATED
  start_bound "${variant}" "${SEGMENT_RUNTIME}" 7469
}

stop_one() {
  local label=$1
  local runtime=$2
  if [[ -x ${runtime}/sbin/stop-standalone.sh ]]; then
    bash "${runtime}/sbin/stop-standalone.sh" -f >/dev/null 2>&1 || true
    echo "STOPPED ${label}"
  fi
}

stop_all() {
  stop_one WHOLE_PAGE_AEAD "${SECURE_RUNTIME}"
  stop_one SEGMENTED_AUTHENTICATED "${SEGMENT_RUNTIME}"
  stop_one PLAIN_COMPRESSED_CACHE_BYPASS "${PLAIN_RUNTIME}"
}

status_all() {
  local running=0
  if is_ready "${PLAIN_RUNTIME}" 7369; then
    echo 'RUNNING PLAIN_COMPRESSED_CACHE_BYPASS port=7369'
    running=$((running + 1))
  fi
  if is_ready "${SECURE_RUNTIME}" 7269; then
    echo 'RUNNING WHOLE_PAGE_AEAD port=7269'
    running=$((running + 1))
  fi
  if is_ready "${SEGMENT_RUNTIME}" 7469; then
    echo 'RUNNING SEGMENTED_AUTHENTICATED port=7469'
    running=$((running + 1))
  fi
  if (( running == 0 )); then
    echo 'DOWN cache-aligned runtimes'
  elif (( running > 1 )); then
    echo 'ERROR more than one cache-aligned runtime is active' >&2
    return 1
  fi
}

if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

case $1 in
  start-plain)
    start_plain
    ;;
  start-plain-production)
    start_plain_production
    ;;
  start-secure)
    start_secure
    ;;
  start-segment-all)
    start_segmented SEGMENT_AEAD_ALL SEGMENT_AEAD_ALL
    ;;
  start-segment-selective)
    start_segmented SEGMENT_AEAD_SELECTIVE SEGMENT_AEAD_SELECTIVE
    ;;
  stop)
    stop_all
    ;;
  status)
    status_all
    ;;
  *)
    usage
    exit 2
    ;;
esac
