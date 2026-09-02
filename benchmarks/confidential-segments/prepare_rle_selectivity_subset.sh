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
readonly SOURCE_WHOLE=${WORKSPACE}/current/ccdb-paper-secure-paired-formal-20260827
readonly SOURCE_SEGMENT=${WORKSPACE}/current/ccdb-paper-secure-segmented-logical1024-runtime-20260827
readonly TARGET_WHOLE=${WORKSPACE}/current/ccdb-paper-secure-paired-rle-subset20-runtime-20260827
readonly TARGET_SEGMENT=${WORKSPACE}/current/ccdb-paper-secure-segmented-logical1024-rle-subset20-runtime-20260827
readonly EVIDENCE=${WORKSPACE}/datasets/rle-selectivity-subset-1653-1672-20260827
readonly FIRST_PARTITION=1653
readonly LAST_PARTITION=1672
readonly EXPECTED_PARTITIONS=$((LAST_PARTITION - FIRST_PARTITION + 1))

assert_safe_target() {
  local target=$1
  [[ ${target} == "${WORKSPACE}/current/"* ]]
  [[ ${target} != "${SOURCE_WHOLE}" && ${target} != "${SOURCE_SEGMENT}" ]]
  [[ ! -e ${target} ]]
}

clone_runtime() {
  local source=$1
  local target=$2
  assert_safe_target "${target}"
  cp -a --reflink=auto "${source}" "${target}"
}

cleanup_incomplete_targets() {
  local target
  for target in "${TARGET_WHOLE}" "${TARGET_SEGMENT}" "${EVIDENCE}"; do
    if [[ ${target} == "${WORKSPACE}/current/"* || ${target} == "${WORKSPACE}/datasets/"* ]]; then
      rm -rf -- "${target}"
    fi
  done
}

prune_test5_partitions() {
  local runtime=$1
  local layout
  local database_root
  local partition_dir
  local partition
  for layout in sequence unsequence; do
    database_root=${runtime}/data/datanode/data/${layout}/root.test_5
    [[ -d ${database_root} ]] || continue
    while IFS= read -r -d '' partition_dir; do
      partition=$(basename "${partition_dir}")
      [[ ${partition} =~ ^[0-9]+$ ]]
      if (( partition < FIRST_PARTITION || partition > LAST_PARTITION )); then
        rm -rf -- "${partition_dir}"
      fi
    done < <(find "${database_root}" -mindepth 2 -maxdepth 2 -type d -print0)
  done
}

verify_runtime() {
  local runtime=$1
  local partition_count
  local tsfile_count
  partition_count=$(
    find "${runtime}/data/datanode/data" -path '*/root.test_5/*/*' -type d \
      -printf '%f\n' | LC_ALL=C sort -u | wc -l
  )
  tsfile_count=$(
    find "${runtime}/data/datanode/data" -path '*/root.test_5/*/*/*.tsfile' \
      -type f | wc -l
  )
  [[ ${partition_count} -eq ${EXPECTED_PARTITIONS} ]]
  [[ ${tsfile_count} -eq ${EXPECTED_PARTITIONS} ]]
}

for source in "${SOURCE_WHOLE}" "${SOURCE_SEGMENT}"; do
  [[ -x ${source}/sbin/start-standalone.sh ]]
done
[[ ! -e ${EVIDENCE} ]]

trap cleanup_incomplete_targets ERR
clone_runtime "${SOURCE_WHOLE}" "${TARGET_WHOLE}"
clone_runtime "${SOURCE_SEGMENT}" "${TARGET_SEGMENT}"
prune_test5_partitions "${TARGET_WHOLE}"
prune_test5_partitions "${TARGET_SEGMENT}"
verify_runtime "${TARGET_WHOLE}"
verify_runtime "${TARGET_SEGMENT}"

mkdir -p "${EVIDENCE}"
{
  echo 'schema_version=CCDB-RLE-SELECTIVITY-FILE-SUBSET-1'
  echo 'transformation=FILE_SUBSET_ONLY_NO_DECOMPRESSION_NO_REENCODING'
  echo "first_partition=${FIRST_PARTITION}"
  echo "last_partition=${LAST_PARTITION}"
  echo "partition_count=${EXPECTED_PARTITIONS}"
  echo "source_whole=${SOURCE_WHOLE}"
  echo "source_segment=${SOURCE_SEGMENT}"
  echo "target_whole=${TARGET_WHOLE}"
  echo "target_segment=${TARGET_SEGMENT}"
} >"${EVIDENCE}/subset-contract.properties"

for specification in "whole:${TARGET_WHOLE}" "segment:${TARGET_SEGMENT}"; do
  label=${specification%%:*}
  runtime=${specification#*:}
  while IFS= read -r -d '' file; do
    relative=${file#"${runtime}/"}
    printf '%s\t%s\t%s\t' "${label}" "${relative}" "$(stat -c '%s' "${file}")"
    sha256sum "${file}" | awk '{print $1}'
  done < <(
    find "${runtime}/data/datanode/data" -path '*/root.test_5/*/*/*.tsfile' \
      -type f -print0 | LC_ALL=C sort -z
  )
done >"${EVIDENCE}/selected-tsfiles.tsv"

trap - ERR
echo "RLE_SELECTIVITY_SUBSET_PASS evidence=${EVIDENCE}"
