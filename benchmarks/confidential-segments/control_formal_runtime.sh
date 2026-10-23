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
readonly FROZEN_COMMIT=${CCDB_FROZEN_COMMIT:?CCDB_FROZEN_COMMIT is required}
readonly FORMAL_ROOT=${CCDB_FORMAL_ROOT:-${WORKSPACE}/formal/${FROZEN_COMMIT}}
readonly UNCOMPRESSED_RUNTIME=${CCDB_UNCOMPRESSED_RUNTIME:-${FORMAL_ROOT}/runtimes/uncompressed}
readonly COMPRESSED_RUNTIME=${CCDB_COMPRESSED_RUNTIME:-${FORMAL_ROOT}/runtimes/compressed}
readonly WHOLE_PAGE_RUNTIME=${CCDB_WHOLE_PAGE_RUNTIME:-${FORMAL_ROOT}/runtimes/whole-page}
readonly SEGMENTED_RUNTIME=${CCDB_SEGMENTED_RUNTIME:-${FORMAL_ROOT}/runtimes/segmented}
readonly KEY_FILE=${CCDB_KEY_FILE:-${WORKSPACE}/secrets/paper-master-key-20260823.hex}
readonly SERVER_CPUSET=${CCDB_SERVER_CPUSET:?CCDB_SERVER_CPUSET is required}
readonly NUMA_NODE=${CCDB_NUMA_NODE:?CCDB_NUMA_NODE is required}
readonly HOST=127.0.0.1

usage() {
  echo "Usage: $0 {start-uncompressed|start-iotdb|start-compress-nolate|start-compress|start-hintindex-disabled|start-whole-page|start-segment-all|start-segment-selective|stop|status}" >&2
}

runtime_port() {
  case $1 in
    "${UNCOMPRESSED_RUNTIME}") echo 6969 ;;
    "${COMPRESSED_RUNTIME}") echo 7369 ;;
    "${WHOLE_PAGE_RUNTIME}") echo 7269 ;;
    "${SEGMENTED_RUNTIME}") echo 7469 ;;
    *) echo "Unknown formal runtime: $1" >&2; return 1 ;;
  esac
}

run_cli() {
  local runtime=$1
  local port
  port=$(runtime_port "${runtime}")
  bash "${runtime}/sbin/start-cli.sh" \
    -h "${HOST}" -p "${port}" -u root -pw root -e 'SHOW CLUSTER'
}

is_ready() {
  local output
  output=$(run_cli "$1" 2>/dev/null) || return 1
  [[ $(grep -c 'Running' <<<"${output}" || true) -ge 2 ]]
}

wait_ready() {
  local runtime=$1
  local attempt
  for attempt in $(seq 1 60); do
    if is_ready "${runtime}"; then
      return 0
    fi
    sleep 2
  done
  echo "Formal runtime did not become ready: ${runtime}" >&2
  return 1
}

stop_runtime() {
  local runtime=$1
  if [[ -x ${runtime}/sbin/stop-standalone.sh ]]; then
    bash "${runtime}/sbin/stop-standalone.sh" -f >/dev/null 2>&1 || true
  fi
}

stop_all() {
  stop_runtime "${UNCOMPRESSED_RUNTIME}"
  stop_runtime "${COMPRESSED_RUNTIME}"
  stop_runtime "${WHOLE_PAGE_RUNTIME}"
  stop_runtime "${SEGMENTED_RUNTIME}"
}

require_measurement_environment() {
  [[ -n ${CCDB_QUERY_TELEMETRY_FILE:-} ]] || {
    echo 'CCDB_QUERY_TELEMETRY_FILE is required.' >&2
    return 1
  }
  [[ -n ${CCDB_BENCHMARK_RUN_ID:-} ]] || {
    echo 'CCDB_BENCHMARK_RUN_ID is required.' >&2
    return 1
  }
  if [[ -e ${CCDB_QUERY_TELEMETRY_FILE} ]]; then
    echo "Refusing to append to existing telemetry: ${CCDB_QUERY_TELEMETRY_FILE}" >&2
    return 1
  fi
  mkdir -p "$(dirname "${CCDB_QUERY_TELEMETRY_FILE}")"
}

configure_execution() {
  local direct=$1
  local late=$2
  local hint=$3
  IOTDB_JVM_OPTS="-Dtsfile.compressed_domain.enabled=${direct} -Dtsfile.late_decompression.enabled=${late} -Dtsfile.hint_index.enabled=${hint}"
  export IOTDB_JVM_OPTS
}

configure_telemetry() {
  export IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE=${CCDB_QUERY_TELEMETRY_FILE}
  export IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID=${CCDB_BENCHMARK_RUN_ID}
  export IOTDB_CONFIDENTIAL_VARIANT=$1
  export IOTDB_CONFIDENTIAL_LAYOUT=$2
}

clear_start_environment() {
  unset IOTDB_JVM_OPTS || true
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  unset IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT || true
  unset IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE || true
  unset IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE || true
  unset IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID || true
  unset IOTDB_CONFIDENTIAL_VARIANT || true
  unset IOTDB_CONFIDENTIAL_LAYOUT || true
}

datanode_pid() {
  local runtime=$1
  local pid
  while IFS= read -r pid; do
    if [[ $(readlink "/proc/${pid}/exe") == */java ]] \
        && tr '\0' ' ' <"/proc/${pid}/cmdline" | grep -F -- "${runtime}" >/dev/null; then
      echo "${pid}"
      return 0
    fi
  done < <(pgrep -f 'org.apache.iotdb.db.service.DataNode')
  return 1
}

verify_process() {
  local runtime=$1
  local direct=$2
  local late=$3
  local hint=$4
  local pid command_line affinity
  pid=$(datanode_pid "${runtime}")
  command_line=$(tr '\0' ' ' <"/proc/${pid}/cmdline")
  for expected in \
    "-Dtsfile.compressed_domain.enabled=${direct}" \
    "-Dtsfile.late_decompression.enabled=${late}" \
    "-Dtsfile.hint_index.enabled=${hint}"; do
    grep -F -- "${expected}" <<<"${command_line}" >/dev/null || {
      echo "Missing DataNode execution flag: ${expected}" >&2
      return 1
    }
  done
  affinity=$(taskset -pc "${pid}" | sed -E 's/^.*: //')
  [[ ${affinity} == "${SERVER_CPUSET}" ]] || {
    echo "Unexpected DataNode CPU affinity: ${affinity}; expected ${SERVER_CPUSET}" >&2
    return 1
  }
  echo "FORMAL_RUNTIME_READY pid=${pid} affinity=${affinity} runtime=${runtime}"
}

start_profile() {
  local variant=$1
  local layout=$2
  local runtime=$3
  local direct=$4
  local late=$5
  local hint=$6
  local authentication=$7
  local segment_mode=${8:-}

  require_measurement_environment
  [[ -x ${runtime}/sbin/start-standalone.sh ]]
  stop_all
  configure_execution "${direct}" "${late}" "${hint}"
  configure_telemetry "${variant}" "${layout}"
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  if [[ ${authentication} == true ]]; then
    [[ -r ${KEY_FILE} ]]
    IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
    export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
  else
    unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  fi
  if [[ -n ${segment_mode} ]]; then
    export IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT=FORCE_SEGMENTED
    export IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE=${segment_mode}
  fi
  numactl --physcpubind="${SERVER_CPUSET}" --membind="${NUMA_NODE}" \
    bash "${runtime}/sbin/start-standalone.sh"
  clear_start_environment
  wait_ready "${runtime}"
  verify_process "${runtime}" "${direct}" "${late}" "${hint}"
}

if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

case $1 in
  start-uncompressed)
    start_profile Uncompressed PLAIN_UNCOMPRESSED "${UNCOMPRESSED_RUNTIME}" false true true false
    ;;
  start-iotdb)
    start_profile IoTDB LIGHTWEIGHT_ENCODED_GENERAL_COMPRESSED "${COMPRESSED_RUNTIME}" false true true false
    ;;
  start-compress-nolate)
    start_profile CompressIoTDB-NoLate LIGHTWEIGHT_ENCODED_GENERAL_COMPRESSED "${COMPRESSED_RUNTIME}" true false true false
    ;;
  start-compress)
    start_profile CompressIoTDB LIGHTWEIGHT_ENCODED_GENERAL_COMPRESSED "${COMPRESSED_RUNTIME}" true true true false
    ;;
  start-hintindex-disabled)
    start_profile HintIndex-disabled LIGHTWEIGHT_ENCODED_GENERAL_COMPRESSED "${COMPRESSED_RUNTIME}" true true false false
    ;;
  start-whole-page)
    start_profile Whole-Page PAGE_PRESERVING_AUTHENTICATED "${WHOLE_PAGE_RUNTIME}" true true true true
    ;;
  start-segment-all)
    start_profile Segment-All SEGMENTED_AUTHENTICATED "${SEGMENTED_RUNTIME}" true true true true SEGMENT_AEAD_ALL
    ;;
  start-segment-selective)
    start_profile Segment-Selective SEGMENTED_AUTHENTICATED "${SEGMENTED_RUNTIME}" true true true true SEGMENT_AEAD_SELECTIVE
    ;;
  stop)
    stop_all
    ;;
  status)
    for runtime in "${UNCOMPRESSED_RUNTIME}" "${COMPRESSED_RUNTIME}" "${WHOLE_PAGE_RUNTIME}" "${SEGMENTED_RUNTIME}"; do
      if is_ready "${runtime}"; then
        echo "RUNNING ${runtime}"
      else
        echo "DOWN ${runtime}"
      fi
    done
    ;;
  *)
    usage
    exit 2
    ;;
esac
