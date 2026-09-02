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
readonly SOURCE_ROOT=${REPOSITORY}/benchmarks/confidential-segments/artifacts/m8_full_ba70399_20260810_clean1/data
readonly TARGET=${WORKSPACE}/datasets/codec-coverage-selective-v2
readonly KEY_FILE=${WORKSPACE}/secrets/m8-reproducible-master-key.hex
readonly CONVERTER=${REPOSITORY}/tsfile/java/tools/target/tools-2.3.2-SNAPSHOT/tools-2.3.2-SNAPSHOT/tools/authenticated-tsfile-convert.sh
readonly LOGICAL_POSITIONS=1024
readonly -a SOURCE_FILES=(
  ${SOURCE_ROOT}/b0-dictionary-text-cardinality_4-nonaligned-snappy-131072.tsfile
  ${SOURCE_ROOT}/b0-ts_2diff-int32-stable-nonaligned-snappy-131072.tsfile
)
readonly -a TARGET_NAMES=(
  selective-dictionary-text-cardinality_4-nonaligned-snappy-131072.tsfile
  selective-ts_2diff-int32-stable-nonaligned-snappy-131072.tsfile
)

STAGING=

cleanup() {
  unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX || true
  if [[ -n ${STAGING} && ${STAGING} == "$(dirname "${TARGET}")/.codec-coverage-selective-v2-"* ]]; then
    rm -rf -- "${STAGING}"
  fi
}

for required in "${CONVERTER}" "${SOURCE_FILES[@]}"; do
  if [[ ! -e ${required} ]]; then
    echo "Required path does not exist: ${required}" >&2
    exit 1
  fi
done
if [[ -e ${TARGET} ]]; then
  echo "Target corpus already exists; refusing to overwrite: ${TARGET}" >&2
  exit 1
fi

mkdir -p "$(dirname "${TARGET}")" "$(dirname "${KEY_FILE}")"
umask 077
printf '%s' 'm8-reproducible-authenticated-key' | od -An -v -tx1 | tr -d ' \n' >"${KEY_FILE}"
printf '\n' >>"${KEY_FILE}"
IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX

STAGING=$(mktemp -d "$(dirname "${TARGET}")/.codec-coverage-selective-v2-XXXXXX")
trap cleanup EXIT INT TERM
printf 'source_name\tsource_bytes\tsource_sha256\ttarget_name\ttarget_bytes\ttarget_sha256\n' \
  >"${STAGING}/conversion-manifest.tsv"

for index in "${!SOURCE_FILES[@]}"; do
  source=${SOURCE_FILES[${index}]}
  target=${STAGING}/${TARGET_NAMES[${index}]}
  source_hash_before=$(sha256sum "${source}" | awk '{print $1}')
  bash "${CONVERTER}" \
    --input "${source}" \
    --output "${target}" \
    --layout SELECTIVE \
    --threads 1 \
    --master-key-env IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX \
    --leakage-mode STRICT \
    --segment-logical-positions "${LOGICAL_POSITIONS}"
  source_hash_after=$(sha256sum "${source}" | awk '{print $1}')
  if [[ ${source_hash_before} != "${source_hash_after}" ]]; then
    echo "Source file changed during conversion: ${source}" >&2
    exit 1
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "${source}")" \
    "$(stat -c '%s' "${source}")" \
    "${source_hash_before}" \
    "$(basename "${target}")" \
    "$(stat -c '%s' "${target}")" \
    "$(sha256sum "${target}" | awk '{print $1}')" \
    >>"${STAGING}/conversion-manifest.tsv"
done

{
  echo 'schema_version=CCDB-CODEC-COVERAGE-CONVERSION-1'
  echo 'source_policy=EXISTING_B0_TSFILES'
  echo 'layout=SEGMENTED_SELECTIVE'
  echo "segment_logical_positions=${LOGICAL_POSITIONS}"
  echo 'logical_value_decoding=false'
  echo 'column_encoding_change=false'
  echo 'logical_value_reencoding=false'
  echo 'outer_compressor_may_be_removed_and_reapplied=true'
  echo 'publication=ATOMIC_DIRECTORY_RENAME'
} >"${STAGING}/conversion-policy.properties"

mv "${STAGING}" "${TARGET}"
STAGING=
unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
trap - EXIT INT TERM
echo "CODEC_COVERAGE_CORPUS_READY target=${TARGET} files=2 segment_logical_positions=${LOGICAL_POSITIONS}"
