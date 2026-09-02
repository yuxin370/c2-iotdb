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
readonly PLAIN_RUNTIME=${CCDB_PLAIN_RUNTIME:-${WORKSPACE}/current/ccdb-paper-plain-compressed-2.0-runtime-20260826}
readonly SECURE_RUNTIME=${CCDB_SECURE_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-paired-runtime-20260825}
readonly SEGMENT_RUNTIME=${CCDB_SEGMENT_RUNTIME:-${WORKSPACE}/current/ccdb-paper-secure-segmented-runtime-20260827}
readonly DEPLOY_TARGETS=${1:-${CCDB_DEPLOY_TARGETS:-all}}

if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [all|segment|plain-secure]" >&2
  exit 2
fi
readonly JAR_SOURCES=(
  ${REPOSITORY}/iotdb/iotdb-core/calc-commons/target/calc-commons-2.0.11-SNAPSHOT.jar
  ${REPOSITORY}/iotdb/iotdb-core/datanode/target/iotdb-server-2.0.11-SNAPSHOT.jar
  ${REPOSITORY}/tsfile/java/tsfile/target/tsfile-2.3.2-SNAPSHOT.jar
)

case ${DEPLOY_TARGETS} in
  all)
    readonly -a RUNTIMES=("${PLAIN_RUNTIME}" "${SECURE_RUNTIME}" "${SEGMENT_RUNTIME}")
    ;;
  segment)
    readonly -a RUNTIMES=("${SEGMENT_RUNTIME}")
    ;;
  plain-secure)
    readonly -a RUNTIMES=("${PLAIN_RUNTIME}" "${SECURE_RUNTIME}")
    ;;
  *)
    echo 'CCDB_DEPLOY_TARGETS must be all, segment, or plain-secure.' >&2
    exit 2
    ;;
esac

runtime_is_running() {
  local runtime=$1
  pgrep -af 'org.apache.iotdb.db.service.DataNode|org.apache.iotdb.confignode.service.ConfigNode' \
    | grep -F -- "${runtime}" >/dev/null
}

for runtime in "${RUNTIMES[@]}"; do
  if runtime_is_running "${runtime}"; then
    echo "Refusing to replace jars while the target runtime is running: ${runtime}" >&2
    exit 1
  fi
done

for runtime in "${RUNTIMES[@]}"; do
  test -d "${runtime}/lib"
  for source in "${JAR_SOURCES[@]}"; do
    test -f "${source}"
    install -m 0644 "${source}" "${runtime}/lib/$(basename "${source}")"
  done
done

for source in "${JAR_SOURCES[@]}"; do
  jar=$(basename "${source}")
  source_hash=$(sha256sum "${source}" | awk '{print $1}')
  for runtime in "${RUNTIMES[@]}"; do
    runtime_hash=$(sha256sum "${runtime}/lib/${jar}" | awk '{print $1}')
    if [[ ${source_hash} != "${runtime_hash}" ]]; then
      echo "Binary deployment hash mismatch: ${runtime}/lib/${jar}" >&2
      exit 1
    fi
  done
done

echo "SAME_VERSION_TELEMETRY_BINARY_DEPLOY_PASS jars=${#JAR_SOURCES[@]} runtimes=${#RUNTIMES[@]}"
