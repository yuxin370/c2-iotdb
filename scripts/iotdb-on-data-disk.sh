#!/usr/bin/env bash

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly DEFAULT_DIST="${REPO_ROOT}/iotdb/distribution/target/apache-iotdb-2.0.11-SNAPSHOT-all-bin/apache-iotdb-2.0.11-SNAPSHOT-all-bin"

readonly DIST="${CCDB_DIST:-${DEFAULT_DIST}}"
readonly DATA_HOME="${CCDB_IOTDB_DATA_HOME:-/mnt/sda/tangyuxin/confidential-compressiotdb-iotdb-data}"
readonly DATANODE_MEMORY_SIZE="${CCDB_IOTDB_MEMORY_SIZE:-24G}"
readonly CONFIGNODE_MEMORY_SIZE="${CCDB_IOTDB_CONFIGNODE_MEMORY_SIZE:-2G}"
readonly MASTER_KEY_FILE="${CCDB_IOTDB_MASTER_KEY_FILE:-/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/secrets/paper-master-key-20260823.hex}"

validate_memory_size() {
  local name=$1
  local value=$2
  if [[ ! ${value} =~ ^[1-9][0-9]*[MG]$ ]]; then
    echo "Invalid ${name}=${value}; use an absolute value such as 24G." >&2
    exit 2
  fi
}

validate_memory_size CCDB_IOTDB_MEMORY_SIZE "${DATANODE_MEMORY_SIZE}"
validate_memory_size CCDB_IOTDB_CONFIGNODE_MEMORY_SIZE "${CONFIGNODE_MEMORY_SIZE}"

if [[ ! -x "${DIST}/sbin/start-standalone.sh" ]]; then
  echo "IoTDB distribution not found: ${DIST}" >&2
  echo "Set CCDB_DIST to the extracted distribution directory." >&2
  exit 1
fi

export IOTDB_DATA_HOME="${DATA_HOME}"
export CONFIGNODE_DATA_HOME="${DATA_HOME}"

case "${1:-}" in
  start)
    if [[ ! -r ${MASTER_KEY_FILE} ]]; then
      echo "Secure TsFile key file is unavailable: ${MASTER_KEY_FILE}" >&2
      exit 1
    fi
    IFS= read -r master_key <"${MASTER_KEY_FILE}"
    MEMORY_SIZE=${CONFIGNODE_MEMORY_SIZE} \
      nohup bash "${DIST}/sbin/start-confignode.sh" >/dev/null 2>&1 &
    sleep 3
    IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX=${master_key} \
      MEMORY_SIZE=${DATANODE_MEMORY_SIZE} \
      nohup bash "${DIST}/sbin/start-datanode.sh" >/dev/null 2>&1 &
    unset master_key
    echo "IoTDB startup submitted: DataNode=${DATANODE_MEMORY_SIZE} ConfigNode=${CONFIGNODE_MEMORY_SIZE}"
    ;;
  stop)
    exec bash "${DIST}/sbin/stop-standalone.sh" -f
    ;;
  status)
    exec bash "${DIST}/sbin/start-cli.sh" \
      -h 127.0.0.1 -p 6667 -u root -pw root -e "SHOW CLUSTER"
    ;;
  paths)
    echo "CCDB_DIST=${DIST}"
    echo "IOTDB_DATA_HOME=${IOTDB_DATA_HOME}"
    echo "CONFIGNODE_DATA_HOME=${CONFIGNODE_DATA_HOME}"
    echo "DATANODE_MEMORY_SIZE=${DATANODE_MEMORY_SIZE}"
    echo "CONFIGNODE_MEMORY_SIZE=${CONFIGNODE_MEMORY_SIZE}"
    echo "MASTER_KEY_FILE=${MASTER_KEY_FILE}"
    ;;
  *)
    echo "Usage: $0 {start|stop|status|paths}" >&2
    exit 2
    ;;
esac
