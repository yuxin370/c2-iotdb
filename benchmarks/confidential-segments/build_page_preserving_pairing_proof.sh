#!/usr/bin/env bash
#
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

readonly REPOSITORY=/home/tangyuxin/iotdb-homo/confidential-compressiotdb
readonly WORKSPACE=/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace
readonly DISTRIBUTION=${REPOSITORY}/iotdb/distribution/target/apache-iotdb-2.0.11-SNAPSHOT-all-bin/apache-iotdb-2.0.11-SNAPSHOT-all-bin
readonly SOURCE=${REPOSITORY}/benchmarks/confidential-segments/persistent-jdbc/src/org/apache/iotdb/benchmark/confidential/PagePreservingPairingProof.java
readonly PLAIN_ROOT=${WORKSPACE}/datasets/baseline-compressed-paired-v2
readonly SECURE_ROOT=${WORKSPACE}/datasets/secure-page-preserving-paired-v2
readonly KEY_FILE=${WORKSPACE}/secrets/paper-master-key-20260823.hex

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 OUTPUT_JSON" >&2
  exit 2
fi

readonly OUTPUT=$1
readonly CLASS_DIR=$(dirname "${OUTPUT}")/pairing-proof-classes
readonly CLASSPATH=${DISTRIBUTION}/lib/*
mkdir -p "${CLASS_DIR}"
javac -encoding UTF-8 -cp "${CLASSPATH}" -d "${CLASS_DIR}" "${SOURCE}"

IFS= read -r IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX <"${KEY_FILE}"
export IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX
trap 'unset IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX' EXIT INT TERM
java \
  -Xms512m \
  -Xmx4g \
  -Duser.timezone=Asia/Shanghai \
  -cp "${CLASS_DIR}:${CLASSPATH}" \
  org.apache.iotdb.benchmark.confidential.PagePreservingPairingProof \
  --plain-root "${PLAIN_ROOT}" \
  --secure-root "${SECURE_ROOT}" \
  --output "${OUTPUT}"
