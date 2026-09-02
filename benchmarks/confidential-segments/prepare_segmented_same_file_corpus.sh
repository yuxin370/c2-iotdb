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
readonly SOURCE=${CCDB_SEGMENT_SOURCE:-${WORKSPACE}/datasets/baseline-compressed-paired-v2}
readonly TARGET=${CCDB_SEGMENT_TARGET:-${WORKSPACE}/datasets/secure-segmented-paired-v3}
readonly MANIFEST=${CCDB_SEGMENT_MANIFEST:-${WORKSPACE}/datasets/secure-segmented-paired-v3.manifest.json}
readonly KEY_FILE=${CCDB_KEY_FILE:-${WORKSPACE}/secrets/paper-master-key-20260823.hex}
readonly TOOLS_HOME=${REPOSITORY}/tsfile/java/tools/target/tools-2.3.2-SNAPSHOT/tools-2.3.2-SNAPSHOT
readonly THREADS=${CCDB_SEGMENT_CONVERT_THREADS:-4}
readonly LOGICAL_POSITIONS=${CCDB_SEGMENT_LOGICAL_POSITIONS:-0}

for required in "${SOURCE}" "${KEY_FILE}" "${TOOLS_HOME}/tools/authenticated-tsfile-convert.sh"; do
  if [[ ! -e ${required} ]]; then
    echo "Required path does not exist: ${required}" >&2
    exit 1
  fi
done
if [[ -e ${TARGET} || -e ${MANIFEST} ]]; then
  echo "Refusing to overwrite segmented corpus or manifest: ${TARGET} ${MANIFEST}" >&2
  exit 1
fi
if [[ ! ${THREADS} =~ ^[1-9][0-9]*$ ]] || (( THREADS > 64 )); then
  echo 'CCDB_SEGMENT_CONVERT_THREADS must be in [1,64].' >&2
  exit 2
fi
if [[ ! ${LOGICAL_POSITIONS} =~ ^[0-9]+$ ]] || (( LOGICAL_POSITIONS > 16777216 )); then
  echo 'CCDB_SEGMENT_LOGICAL_POSITIONS must be in [0,16777216].' >&2
  exit 2
fi

IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
trap 'unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX' EXIT INT TERM

convert=(
  bash "${TOOLS_HOME}/tools/authenticated-tsfile-convert.sh"
  --input "${SOURCE}"
  --output "${TARGET}"
  --layout SELECTIVE
  --threads "${THREADS}"
  --master-key-env IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
  --ignore-empty-files
  --leakage-mode STRICT
)
if (( LOGICAL_POSITIONS > 0 )); then
  convert+=(--segment-logical-positions "${LOGICAL_POSITIONS}")
fi
"${convert[@]}"

unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
python3 "${REPOSITORY}/benchmarks/confidential-segments/build_segmented_pairing_manifest.py" \
  --source "${SOURCE}" \
  --target "${TARGET}" \
  --output "${MANIFEST}" \
  --segment-logical-positions "${LOGICAL_POSITIONS}"

echo "SEGMENTED_CORPUS_READY target=${TARGET} manifest=${MANIFEST}"
