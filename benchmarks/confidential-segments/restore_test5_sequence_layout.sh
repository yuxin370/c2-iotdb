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
readonly EXPECTED_TSFILES=170
readonly DATASET=root.test_5
readonly PLAIN_RUNTIME=${WORKSPACE}/current/ccdb-paper-plain-compressed-2.0-runtime-20260826
readonly SECURE_RUNTIME=${WORKSPACE}/current/ccdb-paper-secure-paired-runtime-20260825
readonly PLAIN_CANONICAL=${WORKSPACE}/datasets/baseline-compressed-paired-v2
readonly SECURE_CANONICAL=${WORKSPACE}/datasets/secure-page-preserving-paired-v2

usage() {
  echo "Usage: $0 {status|apply|rollback}" >&2
}

count_files() {
  local directory=$1
  local suffix=$2
  if [[ ! -d ${directory} ]]; then
    echo 0
    return
  fi
  find "${directory}" -type f -name "*.${suffix}" -printf x | wc -c
}

assert_canonical_layout() {
  local canonical=$1
  local label=$2
  local sequence_count
  local unsequence_count
  sequence_count=$(count_files "${canonical}/sequence/${DATASET}" tsfile)
  unsequence_count=$(count_files "${canonical}/unsequence/${DATASET}" tsfile)
  if [[ ${sequence_count} -ne ${EXPECTED_TSFILES} || ${unsequence_count} -ne 0 ]]; then
    echo "${label}: canonical ${DATASET} is not sequence-only: " \
      "sequence=${sequence_count} unsequence=${unsequence_count}" >&2
    return 1
  fi
}

layout_status() {
  local runtime=$1
  local label=$2
  local data=${runtime}/data/datanode/data
  local sequence_count
  local unsequence_count
  local sequence_resources
  local unsequence_resources
  sequence_count=$(count_files "${data}/sequence/${DATASET}" tsfile)
  unsequence_count=$(count_files "${data}/unsequence/${DATASET}" tsfile)
  sequence_resources=$(count_files "${data}/sequence/${DATASET}" resource)
  unsequence_resources=$(count_files "${data}/unsequence/${DATASET}" resource)
  echo "${label} sequence_tsfiles=${sequence_count} sequence_resources=${sequence_resources} " \
    "unsequence_tsfiles=${unsequence_count} unsequence_resources=${unsequence_resources}"
}

assert_stopped() {
  local port
  for port in 7269 7369; do
    if lsof -nP -iTCP:"${port}" -sTCP:LISTEN -t 2>/dev/null | grep -q .; then
      echo "DataNode RPC port ${port} is active; stop both runtimes before changing layout." >&2
      return 1
    fi
  done
}

move_layout() {
  local runtime=$1
  local label=$2
  local from_space=$3
  local to_space=$4
  local data=${runtime}/data/datanode/data
  local source=${data}/${from_space}/${DATASET}
  local target=${data}/${to_space}/${DATASET}
  local tsfile_count
  local resource_count

  tsfile_count=$(count_files "${source}" tsfile)
  resource_count=$(count_files "${source}" resource)
  if [[ ${tsfile_count} -ne ${EXPECTED_TSFILES} || ${resource_count} -ne ${EXPECTED_TSFILES} ]]; then
    echo "${label}: refusing layout move; ${source} contains " \
      "tsfiles=${tsfile_count} resources=${resource_count}" >&2
    return 1
  fi
  if [[ -e ${target} ]]; then
    echo "${label}: refusing layout move; target already exists: ${target}" >&2
    return 1
  fi
  mkdir -p "${data}/${to_space}"
  mv "${source}" "${target}"
  echo "${label}: moved ${EXPECTED_TSFILES} immutable TsFiles ${from_space} -> ${to_space}"
}

if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

assert_canonical_layout "${PLAIN_CANONICAL}" plain
assert_canonical_layout "${SECURE_CANONICAL}" secure

case $1 in
  status)
    layout_status "${PLAIN_RUNTIME}" plain
    layout_status "${SECURE_RUNTIME}" secure
    ;;
  apply)
    assert_stopped
    move_layout "${PLAIN_RUNTIME}" plain unsequence sequence
    if ! move_layout "${SECURE_RUNTIME}" secure unsequence sequence; then
      move_layout "${PLAIN_RUNTIME}" plain sequence unsequence
      exit 1
    fi
    layout_status "${PLAIN_RUNTIME}" plain
    layout_status "${SECURE_RUNTIME}" secure
    ;;
  rollback)
    assert_stopped
    move_layout "${PLAIN_RUNTIME}" plain sequence unsequence
    if ! move_layout "${SECURE_RUNTIME}" secure sequence unsequence; then
      move_layout "${PLAIN_RUNTIME}" plain unsequence sequence
      exit 1
    fi
    layout_status "${PLAIN_RUNTIME}" plain
    layout_status "${SECURE_RUNTIME}" secure
    ;;
  *)
    usage
    exit 2
    ;;
esac
