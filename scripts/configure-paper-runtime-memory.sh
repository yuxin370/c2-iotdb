#!/usr/bin/env bash

set -euo pipefail

readonly WORKSPACE=/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace
readonly DATANODE_MEMORY_SIZE=${CCDB_DATANODE_MEMORY_SIZE:-24G}
readonly CONFIGNODE_MEMORY_SIZE=${CCDB_CONFIGNODE_MEMORY_SIZE:-2G}
readonly KEY_FILE=${WORKSPACE}/secrets/paper-master-key-20260823.hex

readonly -a RUNTIMES=(
  "CompressIoTDB|${WORKSPACE}/current/ccdb-paper-compressiotdb-runtime-20260825|7169|plain"
  "IoTDB|${WORKSPACE}/current/ccdb-paper-official-compressed-runtime-20260825|7069|plain"
  "Uncompressed|${WORKSPACE}/current/ccdb-paper-uncompressed-runtime-20260825|6969|plain"
  "Secure-Paper|${WORKSPACE}/current/ccdb-paper-secure-paired-runtime-20260825|7269|secure"
)

validate_memory_size() {
  local value=$1
  if [[ ! ${value} =~ ^[1-9][0-9]*[MG]$ ]]; then
    echo "Invalid absolute memory size: ${value}; expected values such as 2048M or 24G." >&2
    exit 2
  fi
}

require_runtime() {
  local runtime=$1
  for required in \
    "${runtime}/conf/datanode-env.sh" \
    "${runtime}/conf/confignode-env.sh" \
    "${runtime}/sbin/start-standalone.sh" \
    "${runtime}/sbin/stop-standalone.sh" \
    "${runtime}/sbin/start-cli.sh"; do
    if [[ ! -e ${required} ]]; then
      echo "Required runtime path does not exist: ${required}" >&2
      exit 1
    fi
  done
}

set_node_memory() {
  local file=$1
  local value=$2
  if ! grep -q '^MEMORY_SIZE=' "${file}"; then
    echo "MEMORY_SIZE assignment is absent: ${file}" >&2
    exit 1
  fi
  sed -i -E "0,/^MEMORY_SIZE=.*/s//MEMORY_SIZE=${value}/" "${file}"
  grep -qx "MEMORY_SIZE=${value}" "${file}"
}

apply_memory_limits() {
  local entry name runtime port security
  for entry in "${RUNTIMES[@]}"; do
    IFS='|' read -r name runtime port security <<<"${entry}"
    require_runtime "${runtime}"
    set_node_memory "${runtime}/conf/datanode-env.sh" "${DATANODE_MEMORY_SIZE}"
    set_node_memory "${runtime}/conf/confignode-env.sh" "${CONFIGNODE_MEMORY_SIZE}"
    echo "CONFIGURED ${name}: DataNode=${DATANODE_MEMORY_SIZE} ConfigNode=${CONFIGNODE_MEMORY_SIZE}"
  done
}

stop_all() {
  local entry name runtime port security
  for entry in "${RUNTIMES[@]}"; do
    IFS='|' read -r name runtime port security <<<"${entry}"
    echo "STOP ${name}"
    bash "${runtime}/sbin/stop-standalone.sh" -f >/dev/null 2>&1 || true
  done
  for entry in "${RUNTIMES[@]}"; do
    IFS='|' read -r name runtime port security <<<"${entry}"
    wait_until_stopped "${name}" "${runtime}"
  done
}

runtime_pids() {
  local runtime=$1
  local pid cwd arguments
  while IFS= read -r pid; do
    [[ -n ${pid} ]] || continue
    cwd=$(readlink -f "/proc/${pid}/cwd" 2>/dev/null || true)
    arguments=$(tr '\0' ' ' <"/proc/${pid}/cmdline" 2>/dev/null || true)
    if [[ ${cwd} == "${runtime}" || ${arguments} == *"${runtime}"* ]]; then
      echo "${pid}"
    fi
  done < <(pgrep -f 'org.apache.iotdb.confignode.service.ConfigNode|org.apache.iotdb.db.service.DataNode' || true)
}

wait_until_stopped() {
  local name=$1
  local runtime=$2
  local attempt pids
  for attempt in $(seq 1 60); do
    pids=$(runtime_pids "${runtime}")
    if [[ -z ${pids} ]]; then
      echo "STOPPED ${name}"
      return 0
    fi
    sleep 1
  done
  echo "Runtime still has live processes after stop: ${name}" >&2
  runtime_pids "${runtime}" >&2
  return 1
}

run_cli() {
  local runtime=$1
  local port=$2
  local sql=$3
  bash "${runtime}/sbin/start-cli.sh" \
    -h 127.0.0.1 -p "${port}" -u root -pw root -e "${sql}"
}

wait_until_ready() {
  local name=$1
  local runtime=$2
  local port=$3
  local attempt output
  output=$(mktemp "/tmp/ccdb-memory-${port}-XXXXXX.log")
  for attempt in $(seq 1 60); do
    if run_cli "${runtime}" "${port}" 'SHOW CLUSTER' >"${output}" 2>&1 \
      && [[ $(grep -c 'Running' "${output}" || true) -ge 2 ]]; then
      rm -f -- "${output}"
      echo "READY ${name} port=${port}"
      return 0
    fi
    sleep 2
  done
  cat "${output}" >&2 || true
  rm -f -- "${output}"
  echo "Runtime did not become ready: ${name} on port ${port}" >&2
  return 1
}

start_all() {
  local entry name runtime port security status_output
  local secure_key=
  for entry in "${RUNTIMES[@]}"; do
    IFS='|' read -r name runtime port security <<<"${entry}"
    if status_output=$(run_cli "${runtime}" "${port}" 'SHOW CLUSTER' 2>&1) \
      && [[ $(grep -c 'Running' <<<"${status_output}" || true) -ge 2 ]]; then
      echo "READY ${name} port=${port} (already running)"
      continue
    fi
    echo "START ${name}"
    if [[ ${security} == secure ]]; then
      if [[ ! -r ${KEY_FILE} ]]; then
        echo "Secure key file is unavailable: ${KEY_FILE}" >&2
        exit 1
      fi
      IFS= read -r secure_key <"${KEY_FILE}"
      IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX=${secure_key} \
        bash "${runtime}/sbin/start-standalone.sh"
      unset secure_key
    else
      bash "${runtime}/sbin/start-standalone.sh"
    fi
    wait_until_ready "${name}" "${runtime}" "${port}"
  done
}

show_status() {
  local entry name runtime port security count output
  for entry in "${RUNTIMES[@]}"; do
    IFS='|' read -r name runtime port security <<<"${entry}"
    if output=$(run_cli "${runtime}" "${port}" 'COUNT TIMESERIES root.**' 2>&1); then
      count=$(grep -E '^\|[[:space:]]*[0-9]+[[:space:]]*\|$' <<<"${output}" \
        | tr -d '|[:space:]')
      echo "STATUS ${name}: port=${port} timeseries=${count} DataNode=${DATANODE_MEMORY_SIZE} ConfigNode=${CONFIGNODE_MEMORY_SIZE}"
    else
      echo "STATUS ${name}: DOWN port=${port} DataNode=${DATANODE_MEMORY_SIZE} ConfigNode=${CONFIGNODE_MEMORY_SIZE}"
    fi
  done
}

validate_memory_size "${DATANODE_MEMORY_SIZE}"
validate_memory_size "${CONFIGNODE_MEMORY_SIZE}"

case "${1:-}" in
  apply)
    apply_memory_limits
    ;;
  restart)
    apply_memory_limits
    stop_all
    start_all
    show_status
    ;;
  start)
    apply_memory_limits
    start_all
    show_status
    ;;
  status)
    show_status
    ;;
  stop)
    stop_all
    ;;
  *)
    echo "Usage: $0 {apply|start|restart|status|stop}" >&2
    echo "Overrides: CCDB_DATANODE_MEMORY_SIZE=24G CCDB_CONFIGNODE_MEMORY_SIZE=2G" >&2
    exit 2
    ;;
esac
