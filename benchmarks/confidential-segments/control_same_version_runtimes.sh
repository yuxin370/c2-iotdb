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
readonly KEY_FILE=${WORKSPACE}/secrets/paper-master-key-20260823.hex
readonly HOST=127.0.0.1
readonly TELEMETRY_DIR=${CCDB_QUERY_TELEMETRY_DIR:-}
readonly BENCHMARK_RUN_ID=${CCDB_BENCHMARK_RUN_ID:-}

usage() {
  echo "Usage: $0 {start|stop|status|foreground}" >&2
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

configure_telemetry() {
  local variant=$1
  local layout=$2
  local filename=$3
  if [[ -z ${TELEMETRY_DIR} ]]; then
    unset IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE || true
    unset IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID || true
    unset IOTDB_CONFIDENTIAL_VARIANT || true
    unset IOTDB_CONFIDENTIAL_LAYOUT || true
    return
  fi
  if [[ -z ${BENCHMARK_RUN_ID} ]]; then
    echo 'CCDB_BENCHMARK_RUN_ID is required when telemetry is enabled.' >&2
    return 1
  fi
  mkdir -p "${TELEMETRY_DIR}"
  local output=${TELEMETRY_DIR}/${filename}
  if [[ -s ${output} ]]; then
    echo "Refusing to append to existing telemetry: ${output}" >&2
    return 1
  fi
  export IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE=${output}
  export IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID=${BENCHMARK_RUN_ID}
  export IOTDB_CONFIDENTIAL_VARIANT=${variant}
  export IOTDB_CONFIDENTIAL_LAYOUT=${layout}
}

clear_telemetry_environment() {
  unset IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE || true
  unset IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID || true
  unset IOTDB_CONFIDENTIAL_VARIANT || true
  unset IOTDB_CONFIDENTIAL_LAYOUT || true
}

start_plain() {
  if is_ready "${PLAIN_RUNTIME}" 7369; then
    if [[ -n ${TELEMETRY_DIR} ]]; then
      echo 'PLAIN_COMPRESSED is already running; restart it to bind the requested telemetry run.' >&2
      return 1
    fi
    echo 'ALREADY_RUNNING PLAIN_COMPRESSED port=7369'
    return
  fi
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  configure_telemetry PLAIN_COMPRESSED PAGE_PRESERVING_PLAIN plain.jsonl
  bash "${PLAIN_RUNTIME}/sbin/start-standalone.sh"
  clear_telemetry_environment
  wait_ready PLAIN_COMPRESSED "${PLAIN_RUNTIME}" 7369
}

start_secure() {
  if is_ready "${SECURE_RUNTIME}" 7269; then
    if [[ -n ${TELEMETRY_DIR} ]]; then
      echo 'WHOLE_PAGE_AEAD is already running; restart it to bind the requested telemetry run.' >&2
      return 1
    fi
    echo 'ALREADY_RUNNING WHOLE_PAGE_AEAD port=7269'
    return
  fi
  IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
  export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
  unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true
  configure_telemetry WHOLE_PAGE_AEAD PAGE_PRESERVING_AUTHENTICATED secure.jsonl
  bash "${SECURE_RUNTIME}/sbin/start-standalone.sh"
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
  clear_telemetry_environment
  wait_ready WHOLE_PAGE_AEAD "${SECURE_RUNTIME}" 7269
}

start_all() {
  for required in \
    "${PLAIN_RUNTIME}/sbin/start-standalone.sh" \
    "${SECURE_RUNTIME}/sbin/start-standalone.sh" \
    "${KEY_FILE}"; do
    if [[ ! -e ${required} ]]; then
      echo "Required path does not exist: ${required}" >&2
      exit 1
    fi
  done
  start_plain
  start_secure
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
  stop_one PLAIN_COMPRESSED "${PLAIN_RUNTIME}"
}

status_all() {
  local failed=0
  if is_ready "${PLAIN_RUNTIME}" 7369; then
    echo 'RUNNING PLAIN_COMPRESSED port=7369'
  else
    echo 'DOWN PLAIN_COMPRESSED port=7369'
    failed=1
  fi
  if is_ready "${SECURE_RUNTIME}" 7269; then
    echo 'RUNNING WHOLE_PAGE_AEAD port=7269'
  else
    echo 'DOWN WHOLE_PAGE_AEAD port=7269'
    failed=1
  fi
  return "${failed}"
}

if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

case $1 in
  start)
    start_all
    ;;
  stop)
    stop_all
    ;;
  status)
    status_all
    ;;
  foreground)
    trap 'trap - EXIT INT TERM; stop_all' EXIT INT TERM
    start_all
    echo 'PAIR_READY; holding runtime lifetime for the benchmark.'
    while true; do
      sleep 30
    done
    ;;
  *)
    usage
    exit 2
    ;;
esac
