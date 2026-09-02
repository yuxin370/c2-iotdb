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
readonly CURRENT=${WORKSPACE}/current
readonly PLAIN_SOURCE=${CURRENT}/ccdb-paper-plain-compressed-2.0-runtime-20260826
readonly WHOLE_SOURCE=${CURRENT}/ccdb-paper-secure-paired-formal-20260827
readonly SEGMENT_SOURCE=${CURRENT}/ccdb-paper-secure-segmented-logical1024-runtime-20260827
readonly PLAIN_TARGET=${CURRENT}/ccdb-paper-plain-production-runtime-20260827
readonly WHOLE_TARGET=${CURRENT}/ccdb-paper-whole-production-runtime-20260827
readonly SEGMENT_TARGET=${CURRENT}/ccdb-paper-segment-production-runtime-20260827
readonly TSFILE_JAR=${REPOSITORY}/tsfile/java/tsfile/target/tsfile-2.3.2-SNAPSHOT.jar
readonly CALC_JAR=${REPOSITORY}/iotdb/iotdb-core/calc-commons/target/calc-commons-2.0.11-SNAPSHOT.jar
readonly SERVER_JAR=${REPOSITORY}/iotdb/iotdb-core/datanode/target/iotdb-server-2.0.11-SNAPSHOT.jar

for required in \
  "${PLAIN_SOURCE}" "${WHOLE_SOURCE}" "${SEGMENT_SOURCE}" \
  "${TSFILE_JAR}" "${CALC_JAR}" "${SERVER_JAR}"; do
  [[ -e ${required} ]] || { echo "Required path does not exist: ${required}" >&2; exit 1; }
done
for target in "${PLAIN_TARGET}" "${WHOLE_TARGET}" "${SEGMENT_TARGET}"; do
  [[ ! -e ${target} ]] || { echo "Refusing to overwrite runtime: ${target}" >&2; exit 1; }
done

cp -a --reflink=auto "${PLAIN_SOURCE}" "${PLAIN_TARGET}"
cp -a --reflink=auto "${WHOLE_SOURCE}" "${WHOLE_TARGET}"
cp -a --reflink=auto "${SEGMENT_SOURCE}" "${SEGMENT_TARGET}"

for runtime in "${PLAIN_TARGET}" "${WHOLE_TARGET}" "${SEGMENT_TARGET}"; do
  install -m 0644 "${TSFILE_JAR}" "${runtime}/lib/tsfile-2.3.2-SNAPSHOT.jar"
  install -m 0644 "${CALC_JAR}" "${runtime}/lib/calc-commons-2.0.11-SNAPSHOT.jar"
  install -m 0644 "${SERVER_JAR}" "${runtime}/lib/iotdb-server-2.0.11-SNAPSHOT.jar"
done

{
  echo 'schema_version=CCDB-PRODUCTION-POLICY-RUNTIME-PROVENANCE-1'
  echo "plain_source=${PLAIN_SOURCE}"
  echo "whole_source=${WHOLE_SOURCE}"
  echo "segment_source=${SEGMENT_SOURCE}"
  sha256sum "${TSFILE_JAR}" "${CALC_JAR}" "${SERVER_JAR}"
} >"${CURRENT}/ccdb-production-policy-runtime-provenance-20260827.txt"

echo "PRODUCTION_POLICY_RUNTIMES_READY root=${CURRENT}"
