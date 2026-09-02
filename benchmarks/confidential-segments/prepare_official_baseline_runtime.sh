#!/usr/bin/env bash

set -euo pipefail

if [[ $# -ne 1 || ($1 != compressiotdb && $1 != compressed && $1 != uncompressed) ]]; then
  echo "Usage: $0 {compressiotdb|compressed|uncompressed}" >&2
  exit 2
fi

readonly MODE=$1
readonly REPOSITORY=/home/tangyuxin/iotdb-homo/confidential-compressiotdb
readonly WORKSPACE=/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace
readonly STAGING_ROOT=${WORKSPACE}/scratch
readonly HOST=127.0.0.1
readonly KEEP_RUNNING=${CCDB_KEEP_RUNNING:-0}
readonly DATANODE_MEMORY_SIZE=${CCDB_DATANODE_MEMORY_SIZE:-24G}
readonly CONFIGNODE_MEMORY_SIZE=${CCDB_CONFIGNODE_MEMORY_SIZE:-2G}

if [[ ${MODE} == compressiotdb ]]; then
  readonly SOURCE_DISTRIBUTION=${CCDB_COMPRESSIOTDB_DISTRIBUTION:-/home/tangyuxin/iotdb-homo/compressiotdb/CompressIoTDB/iotdb/distribution/target/ccdb-paper-fixed-20260825-rle-alignment-double-sum/apache-iotdb-1.3.3-SNAPSHOT-all-bin}
  readonly CANONICAL=${WORKSPACE}/datasets/baseline-compressed-paired-v2
  readonly RUNTIME=${CCDB_BASELINE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-compressiotdb-runtime-20260825}
  readonly LOG_DIR=${WORKSPACE}/logs/compressiotdb-import-20260825
  readonly SYSTEM_PROPERTIES=${REPOSITORY}/benchmarks/confidential-segments/runtime/iotdb-system-compressiotdb.properties
  readonly PORT=7169
  readonly SYNTHETIC_DATABASE=root.test_5
elif [[ ${MODE} == compressed ]]; then
  readonly SOURCE_DISTRIBUTION=/home/tangyuxin/iotdb-homo/compressiotdb/baseline/apache-iotdb-1.3.3-SNAPSHOT-all-bin/apache-iotdb-1.3.3-SNAPSHOT-all-bin
  readonly CANONICAL=${WORKSPACE}/datasets/baseline-compressed-paired-v2
  readonly RUNTIME=${CCDB_BASELINE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-official-compressed-runtime-20260825}
  readonly LOG_DIR=${WORKSPACE}/logs/official-compressed-import-20260825
  readonly SYSTEM_PROPERTIES=${REPOSITORY}/benchmarks/confidential-segments/runtime/iotdb-system-official-compressed.properties
  readonly PORT=7069
  readonly SYNTHETIC_DATABASE=root.test_5
else
  readonly SOURCE_DISTRIBUTION=/home/tangyuxin/iotdb-homo/compressiotdb/baseline/apache-iotdb-1.3.3-SNAPSHOT-all-bin/apache-iotdb-1.3.3-SNAPSHOT-all-bin
  readonly CANONICAL=${WORKSPACE}/datasets/baseline-uncompressed
  readonly RUNTIME=${CCDB_BASELINE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-uncompressed-runtime-20260825}
  readonly LOG_DIR=${WORKSPACE}/logs/official-uncompressed-import-20260825
  readonly SYSTEM_PROPERTIES=${REPOSITORY}/benchmarks/confidential-segments/runtime/iotdb-system-official-uncompressed.properties
  readonly PORT=6969
  readonly SYNTHETIC_DATABASE=root.test_p_5
fi

readonly -a DATABASES=(
  root.air.wf
  root.amp
  root.cm
  root.lr
  root.sg
  "${SYNTHETIC_DATABASE}"
)

declare -Ar EXPECTED_TIMESERIES=(
  [root.air.wf]=8
  [root.amp]=11
  [root.cm]=4
  [root.lr]=6
  [root.sg]=5
  [root.test_5]=5
  [root.test_p_5]=5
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

source_snapshot() {
  find "${CANONICAL}" -type f \
    \( -name '*.tsfile' -o -name '*.tsfile.resource' -o -name '*.mods' \) \
    -printf '%P\0%s\0%T@\0' \
    | sort -z \
    | sha256sum \
    | awk '{print $1}'
}

stop_runtime() {
  if [[ -x ${RUNTIME}/sbin/stop-standalone.sh ]]; then
    bash "${RUNTIME}/sbin/stop-standalone.sh" -f >/dev/null 2>&1 || true
  fi
}

cleanup() {
  stop_runtime
  if [[ -n ${STAGING} && ${STAGING} == "${STAGING_ROOT}"/official-${MODE}-import-* ]]; then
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
  for attempt in $(seq 1 45); do
    if run_cli 'SHOW CLUSTER' >"${LOG_DIR}/show-cluster.log" 2>&1 \
      && [[ $(grep -c 'Running' "${LOG_DIR}/show-cluster.log" || true) -ge 2 ]]; then
      cat "${LOG_DIR}/show-cluster.log"
      return 0
    fi
    sleep 2
  done
  cat "${LOG_DIR}/show-cluster.log" >&2 || true
  echo "Official ${MODE} runtime did not become ready on port ${PORT}." >&2
  return 1
}

load_tree() {
  local label=$1
  local source=$2
  local log=${LOG_DIR}/load-${label}.log
  local file_count
  if [[ ! -d ${source} ]]; then
    echo "SKIP ${label}: source directory is absent"
    return 0
  fi
  file_count=$(find "${source}" -type f -name '*.tsfile' | wc -l)
  if [[ ${file_count} -eq 0 ]]; then
    echo "SKIP ${label}: no TsFile under ${source}"
    return 0
  fi
  echo "LOAD ${label}: ${file_count} TsFiles"
  timeout 1800 bash "${RUNTIME}/tools/load-tsfile.sh" \
    -h "${HOST}" -p "${PORT}" -u root -pw root \
    -s "${source}" -os none -of none -tn 1 >"${log}" 2>&1
  if grep -Eq 'Failed to import|Processed fail file|LoadTsFile.*failed|Exception in thread' "${log}"; then
    cat "${log}" >&2
    echo "Import failed for ${label}." >&2
    return 1
  fi
}

for required in \
  "${SOURCE_DISTRIBUTION}/sbin/start-standalone.sh" \
  "${SOURCE_DISTRIBUTION}/tools/load-tsfile.sh" \
  "${CANONICAL}/sequence" \
  "${CANONICAL}/unsequence" \
  "${SYSTEM_PROPERTIES}"; do
  require_path "${required}"
done

if [[ -e ${RUNTIME} ]]; then
  echo "Target runtime already exists; refusing to overwrite: ${RUNTIME}" >&2
  exit 1
fi

mkdir -p "$(dirname "${RUNTIME}")" "${LOG_DIR}" "${STAGING_ROOT}"
readonly SNAPSHOT_BEFORE=$(source_snapshot)
printf '%s\n' "${SNAPSHOT_BEFORE}" >"${LOG_DIR}/source-snapshot-before.sha256"

mkdir -p "${RUNTIME}"
rsync -a --exclude=/data/ --exclude=/logs/ "${SOURCE_DISTRIBUTION}/" "${RUNTIME}/"
mkdir -p "${RUNTIME}/data" "${RUNTIME}/logs"
cp "${SYSTEM_PROPERTIES}" "${RUNTIME}/conf/iotdb-system.properties"
set_node_memory "${RUNTIME}/conf/datanode-env.sh" "${DATANODE_MEMORY_SIZE}"
set_node_memory "${RUNTIME}/conf/confignode-env.sh" "${CONFIGNODE_MEMORY_SIZE}"

STAGING=$(mktemp -d "${STAGING_ROOT}/official-${MODE}-import-20260825-XXXXXX")
rsync -a "${CANONICAL}/" "${STAGING}/"

trap cleanup EXIT INT TERM
stop_runtime
bash "${RUNTIME}/sbin/start-standalone.sh"
wait_until_ready

for database in "${DATABASES[@]}"; do
  load_tree "sequence-${database}" "${STAGING}/sequence/${database}"
  load_tree "unsequence-${database}" "${STAGING}/unsequence/${database}"
done

for database in "${DATABASES[@]}"; do
  schema_log=${LOG_DIR}/schema-${database}.log
  run_cli "COUNT TIMESERIES ${database}.**" >"${schema_log}" 2>&1
  actual=$(grep -E '^\|[[:space:]]*[0-9]+[[:space:]]*\|$' "${schema_log}" | tr -d '|[:space:]')
  expected=${EXPECTED_TIMESERIES[${database}]}
  if [[ ${actual} != "${expected}" ]]; then
    cat "${schema_log}" >&2
    echo "Unexpected timeseries count for ${database}: ${actual}, expected ${expected}." >&2
    exit 1
  fi
  echo "SCHEMA ${database}: ${actual}"
done

readonly SNAPSHOT_AFTER=$(source_snapshot)
printf '%s\n' "${SNAPSHOT_AFTER}" >"${LOG_DIR}/source-snapshot-after.sha256"
if [[ ${SNAPSHOT_BEFORE} != "${SNAPSHOT_AFTER}" ]]; then
  echo 'Canonical source data changed during import.' >&2
  exit 1
fi

echo "IMPORT_READY mode=${MODE} runtime=${RUNTIME} port=${PORT}"
if [[ ${KEEP_RUNNING} == 1 ]]; then
  echo 'KEEP_RUNNING=1; waiting for correctness checks.'
  while true; do
    sleep 60
  done
fi
