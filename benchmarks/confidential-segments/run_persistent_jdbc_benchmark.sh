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
readonly DISTRIBUTION=${REPOSITORY}/iotdb/distribution/target/apache-iotdb-2.0.11-SNAPSHOT-all-bin/apache-iotdb-2.0.11-SNAPSHOT-all-bin
readonly SOURCE=${REPOSITORY}/benchmarks/confidential-segments/persistent-jdbc/src/org/apache/iotdb/benchmark/confidential/PersistentJdbcBenchmark.java
readonly CONFIG=${CCDB_BENCHMARK_CONFIG:-${REPOSITORY}/benchmarks/confidential-segments/same_version_variants.json}

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 OUTPUT_DIR [PersistentJdbcBenchmark options]" >&2
  echo "Example: $0 /mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/same-version-smoke-20260826 --queries Q1,Q2 --warmups 2 --measurements 5" >&2
  exit 2
fi

readonly OUTPUT_DIR=$1
shift
readonly CLASS_DIR=${OUTPUT_DIR}/client-classes
readonly CLASSPATH=${DISTRIBUTION}/lib/*

CLIENT_COMMAND=(java)
if [[ -n ${CCDB_CLIENT_BIND_COMMAND:-} ]]; then
  read -r -a CLIENT_BIND <<<"${CCDB_CLIENT_BIND_COMMAND}"
  CLIENT_COMMAND=("${CLIENT_BIND[@]}" java)
fi

mkdir -p "${CLASS_DIR}"
javac -encoding UTF-8 -cp "${CLASSPATH}" -d "${CLASS_DIR}" "${SOURCE}"
"${CLIENT_COMMAND[@]}" \
  -Xms512m \
  -Xmx2g \
  -Duser.timezone=Asia/Shanghai \
  -cp "${CLASS_DIR}:${CLASSPATH}" \
  org.apache.iotdb.benchmark.confidential.PersistentJdbcBenchmark \
  --config "${CONFIG}" \
  --output-dir "${OUTPUT_DIR}" \
  "$@"
