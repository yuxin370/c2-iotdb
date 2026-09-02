#!/usr/bin/env bash

set -euo pipefail

readonly REPOSITORY=/home/tangyuxin/iotdb-homo/confidential-compressiotdb
readonly WORKSPACE=/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace
readonly SOURCE_DISTRIBUTION=${REPOSITORY}/iotdb/distribution/target/apache-iotdb-2.0.11-SNAPSHOT-all-bin/apache-iotdb-2.0.11-SNAPSHOT-all-bin
readonly KEY_FILE=${WORKSPACE}/secrets/paper-master-key-20260823.hex
readonly HOST=127.0.0.1
readonly KEEP_RUNNING=${CCDB_KEEP_RUNNING:-0}
readonly DATANODE_MEMORY_SIZE=${CCDB_DATANODE_MEMORY_SIZE:-24G}
readonly CONFIGNODE_MEMORY_SIZE=${CCDB_CONFIGNODE_MEMORY_SIZE:-2G}
readonly -a CURRENT_JARS=(
  ${REPOSITORY}/iotdb/iotdb-core/calc-commons/target/calc-commons-2.0.11-SNAPSHOT.jar
  ${REPOSITORY}/iotdb/iotdb-core/datanode/target/iotdb-server-2.0.11-SNAPSHOT.jar
  ${REPOSITORY}/tsfile/java/tsfile/target/tsfile-2.3.2-SNAPSHOT.jar
)

readonly -a DATABASES=(
  root.air.wf
  root.amp
  root.cm
  root.lr
  root.sg
  root.test_5
)

declare -Ar EXPECTED_TIMESERIES=(
  [root.air.wf]=8
  [root.amp]=11
  [root.cm]=4
  [root.lr]=6
  [root.sg]=5
  [root.test_5]=5
)

usage() {
  echo "Usage: $0 {plain-compressed|secure-paper|secure-segmented}" >&2
}

if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

readonly MODE=$1
case ${MODE} in
  plain-compressed)
    readonly CANONICAL=${WORKSPACE}/datasets/baseline-compressed-paired-v2
    readonly RUNTIME=${CCDB_PLAIN_RUNTIME:-${WORKSPACE}/current/ccdb-paper-plain-compressed-2.0-runtime-20260826}
    readonly LOG_DIR=${WORKSPACE}/logs/plain-compressed-2.0-import-20260826
    readonly SYSTEM_PROPERTIES=${REPOSITORY}/benchmarks/confidential-segments/runtime/iotdb-system-plain-compressed-2.0.properties
    readonly PORT=7369
    readonly STAGING_PREFIX=plain-compressed-2.0-import-20260826
    ;;
  secure-paper)
    readonly CANONICAL=${WORKSPACE}/datasets/secure-page-preserving-paired-v2
    readonly RUNTIME=${CCDB_SECURE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-paired-runtime-20260825}
    readonly LOG_DIR=${WORKSPACE}/logs/secure-paired-import-20260825
    readonly SYSTEM_PROPERTIES=${REPOSITORY}/benchmarks/confidential-segments/runtime/iotdb-system-secure-paired.properties
    readonly PORT=7269
    readonly STAGING_PREFIX=secure-paper-import-20260825
    ;;
  secure-segmented)
    readonly CANONICAL=${CCDB_SEGMENT_CANONICAL:-${WORKSPACE}/datasets/secure-segmented-paired-v3}
    readonly RUNTIME=${CCDB_SEGMENT_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-segmented-runtime-20260827}
    readonly LOG_DIR=${CCDB_SEGMENT_LOG_DIR:-${WORKSPACE}/logs/secure-segmented-import-20260827}
    readonly SYSTEM_PROPERTIES=${REPOSITORY}/benchmarks/confidential-segments/runtime/iotdb-system-secure-segmented.properties
    readonly PORT=7469
    readonly STAGING_PREFIX=${CCDB_SEGMENT_STAGING_PREFIX:-secure-segmented-import-20260827}
    ;;
  *)
    usage
    exit 2
    ;;
esac

readonly STAGING_ROOT=${WORKSPACE}/scratch
STAGING=
SUCCESS=0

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
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  if [[ ${SUCCESS} != 1 || ${KEEP_RUNNING} != 1 ]]; then
    stop_runtime
  fi
  if [[ -n ${STAGING} && ${STAGING} == "${STAGING_ROOT}/${STAGING_PREFIX}-"* ]]; then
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
  echo "${MODE} runtime did not become ready on port ${PORT}." >&2
  return 1
}

required_paths=(
  "${SOURCE_DISTRIBUTION}/sbin/start-standalone.sh"
  "${SOURCE_DISTRIBUTION}/tools/import-data.sh"
  "${CANONICAL}/sequence"
  "${CANONICAL}/unsequence"
  "${SYSTEM_PROPERTIES}"
  "${CURRENT_JARS[@]}"
)
if [[ ${MODE} == secure-paper || ${MODE} == secure-segmented ]]; then
  required_paths+=("${KEY_FILE}")
fi
for required in "${required_paths[@]}"; do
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
for current_jar in "${CURRENT_JARS[@]}"; do
  install -m 0644 "${current_jar}" "${RUNTIME}/lib/$(basename "${current_jar}")"
done
cp "${SYSTEM_PROPERTIES}" "${RUNTIME}/conf/iotdb-system.properties"
set_node_memory "${RUNTIME}/conf/datanode-env.sh" "${DATANODE_MEMORY_SIZE}"
set_node_memory "${RUNTIME}/conf/confignode-env.sh" "${CONFIGNODE_MEMORY_SIZE}"

STAGING=$(mktemp -d "${STAGING_ROOT}/${STAGING_PREFIX}-XXXXXX")
rsync -a "${CANONICAL}/" "${STAGING}/"

trap cleanup EXIT INT TERM
if [[ ${MODE} == secure-paper || ${MODE} == secure-segmented ]]; then
  IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
  export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
else
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
fi
unset IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES || true

stop_runtime
bash "${RUNTIME}/sbin/start-standalone.sh"
wait_until_ready

import_log=${LOG_DIR}/import-${MODE}.log
timeout 1800 bash "${RUNTIME}/tools/import-data.sh" \
  -ft tsfile -h "${HOST}" -p "${PORT}" -u root -pw root \
  -s "${STAGING}" -os none -of none -tn 1 >"${import_log}" 2>&1
if grep -Eq 'Failed to import|Processed fail file|LoadTsFile.*failed|Exception in thread' "${import_log}"; then
  cat "${import_log}" >&2
  echo "${MODE} import failed." >&2
  exit 1
fi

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
  echo "Canonical ${MODE} source data changed during import." >&2
  exit 1
fi

SUCCESS=1
unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
echo "IMPORT_READY mode=${MODE} runtime=${RUNTIME} port=${PORT} source_snapshot=${SNAPSHOT_AFTER}"
if [[ ${KEEP_RUNNING} == 1 ]]; then
  echo 'KEEP_RUNNING=1; runtime will remain active after this script exits.'
fi
