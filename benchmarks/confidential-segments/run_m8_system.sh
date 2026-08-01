#!/usr/bin/env bash
#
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

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPOSITORY_ROOT=$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)
TSFILE_ROOT="$REPOSITORY_ROOT/tsfile"
B0_COMMIT=${M8_B0_COMMIT:-7894a9a484148a7678db86776efa661add3fbdc1}
PROFILE=${M8_PROFILE:-full}
REPETITIONS=${M8_REPETITIONS:-10}
VALUE_COUNT=${M8_VALUE_COUNT:-131072}
RANDOM_SEED=${M8_RANDOM_SEED:-84396816}
BOOTSTRAP_SAMPLES=${M8_BOOTSTRAP_SAMPLES:-2000}
QUERIES_PER_WORKER=${M8_QUERIES_PER_WORKER:-}
WARMUP_QUERIES_PER_WORKER=${M8_WARMUP_QUERIES_PER_WORKER:-}
REAL_SENSOR_EXPECTED_SHA256=92bf5b87fc7f9bba8ca0b7ec63ccaac8cb4a1371a258e8c29a10ae9c018d82a4
TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUTPUT_DIRECTORY=${M8_OUTPUT_DIR:-$SCRIPT_DIR/artifacts/m8-$TIMESTAMP}
SYSTEM_CSV="$OUTPUT_DIRECTORY/raw/system.csv"
PAYLOAD_B0_CSV="$OUTPUT_DIRECTORY/raw/payload-b0.csv"
PAYLOAD_SECURE_CSV="$OUTPUT_DIRECTORY/raw/payload-secure.csv"
DATA_DIRECTORY="$OUTPUT_DIRECTORY/data"
CACHE_EVICTOR="$OUTPUT_DIRECTORY/bin/drop-file-cache"
SCHEDULE="$OUTPUT_DIRECTORY/run-schedule.csv"

if [[ "$PROFILE" != "smoke" && "$PROFILE" != "full" ]]; then
  echo "M8_PROFILE must be smoke or full" >&2
  exit 2
fi
if [[ -z "$QUERIES_PER_WORKER" ]]; then
  QUERIES_PER_WORKER=$([[ "$PROFILE" == "full" ]] && echo 10 || echo 1)
fi
if [[ -z "$WARMUP_QUERIES_PER_WORKER" ]]; then
  WARMUP_QUERIES_PER_WORKER=$([[ "$PROFILE" == "full" ]] && echo 3 || echo 1)
fi
if (( REPETITIONS < 10 )) && [[ "$PROFILE" == "full" ]]; then
  echo "full profile requires at least 10 repetitions" >&2
  exit 2
fi
if [[ -e "$SYSTEM_CSV" ]]; then
  echo "refusing to append to existing evidence: $SYSTEM_CSV" >&2
  exit 2
fi

PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s "$SCRIPT_DIR" -p 'test_*.py'

CURRENT_HEAD=$(git -C "$REPOSITORY_ROOT" rev-parse HEAD)
DIRTY_HASH=$(
  {
    # This repository may be configured to hide untracked files unless an explicit pathspec is
    # supplied.  Always scope the inventory to the whole worktree so the artifact identity cannot
    # silently omit new implementation or evidence files.
    git -C "$REPOSITORY_ROOT" status --porcelain=v1 --untracked-files=all -- .
    git -C "$REPOSITORY_ROOT" diff --binary HEAD -- .
    while IFS= read -r untracked; do
      sha256sum "$REPOSITORY_ROOT/$untracked"
    done < <(
      git -C "$REPOSITORY_ROOT" ls-files --others --exclude-standard -- . | LC_ALL=C sort
    )
  } | sha256sum | awk '{print $1}'
)
FINAL_ID="${CURRENT_HEAD}-tree-${DIRTY_HASH}"

mkdir -p "$OUTPUT_DIRECTORY/raw" "$OUTPUT_DIRECTORY/data" "$OUTPUT_DIRECTORY/bin"
cc -O2 -Wall -Wextra -o "$CACHE_EVICTOR" "$SCRIPT_DIR/drop_file_cache.c"

REAL_SENSOR_CSV=""
REAL_SENSOR_ARGUMENTS=()
if [[ "$PROFILE" == "full" ]]; then
  if [[ -n "${M8_REAL_SENSOR_CSV:-}" ]]; then
    REAL_SENSOR_CSV=$(realpath "$M8_REAL_SENSOR_CSV")
    REAL_SENSOR_ACTUAL_SHA256=$(sha256sum "$REAL_SENSOR_CSV" | awk '{print $1}')
    if [[ "$REAL_SENSOR_ACTUAL_SHA256" != "$REAL_SENSOR_EXPECTED_SHA256" ]]; then
      echo "M8_REAL_SENSOR_CSV has an unexpected SHA-256: $REAL_SENSOR_ACTUAL_SHA256" >&2
      exit 2
    fi
  else
    echo "full profile requires pre-provisioned M8_REAL_SENSOR_CSV; network fetch is disabled" >&2
    exit 2
  fi
  REAL_SENSOR_ARGUMENTS=("-Dconfidential.m8.sensorCsv=$REAL_SENSOR_CSV")
fi

B0_PARENT=$(mktemp -d /tmp/ccdb-m8-b0.XXXXXX)
B0_WORKTREE="$B0_PARENT/worktree"
B0_ADDED=false
cleanup() {
  if [[ "$B0_ADDED" == "true" ]]; then
    git -C "$REPOSITORY_ROOT" worktree remove --force "$B0_WORKTREE" >/dev/null 2>&1 || true
  fi
  rmdir "$B0_PARENT" >/dev/null 2>&1 || true
}
trap cleanup EXIT

git -C "$REPOSITORY_ROOT" worktree add --detach "$B0_WORKTREE" "$B0_COMMIT"
B0_ADDED=true
BENCHMARK_RELATIVE=tsfile/java/tsfile/src/test/java/org/apache/tsfile/benchmark/confidential
mkdir -p "$B0_WORKTREE/$BENCHMARK_RELATIVE"
cp "$TSFILE_ROOT/java/tsfile/src/test/java/org/apache/tsfile/benchmark/confidential/M8SystemBenchmarkTest.java" \
  "$B0_WORKTREE/$BENCHMARK_RELATIVE/M8SystemBenchmarkTest.java"
cp "$TSFILE_ROOT/java/tsfile/src/test/java/org/apache/tsfile/benchmark/confidential/B0EncodingBaselineTest.java" \
  "$B0_WORKTREE/$BENCHMARK_RELATIVE/B0EncodingBaselineTest.java"

{
  echo "timestamp_utc=$TIMESTAMP"
  echo "b0_commit=$B0_COMMIT"
  echo "current_head=$CURRENT_HEAD"
  echo "dirty_tree_sha256=$DIRTY_HASH"
  echo "final_identity=$FINAL_ID"
  echo "profile=$PROFILE"
  echo "repetitions=$REPETITIONS"
  echo "value_count=$VALUE_COUNT"
  echo "random_seed=$RANDOM_SEED"
  echo "bootstrap_samples=$BOOTSTRAP_SAMPLES"
  echo "queries_per_worker=$QUERIES_PER_WORKER"
  echo "warmup_queries_per_worker=$WARMUP_QUERIES_PER_WORKER"
  echo "real_sensor_csv=${REAL_SENSOR_CSV:-not_used}"
  if [[ -n "$REAL_SENSOR_CSV" ]]; then
    echo "real_sensor_sha256=$(sha256sum "$REAL_SENSOR_CSV" | awk '{print $1}')"
  fi
  echo "maven_opts=${MAVEN_OPTS:-}"
  echo "java_tool_options=${JAVA_TOOL_OPTIONS:-}"
  echo "cpu_affinity=$(taskset -pc $$ 2>&1)"
  echo "numa_policy=$(numactl --show 2>&1 | tr '\n' ';')"
  echo "kernel=$(uname -a)"
  echo "filesystem=$(findmnt -T "$OUTPUT_DIRECTORY" -o SOURCE,FSTYPE,OPTIONS -n)"
  echo "compiler=$(cc --version | head -n 1)"
  echo "maven=$(mvn -version 2>&1 | tr '\n' ';')"
  echo "java=$(java -version 2>&1 | tr '\n' ';')"
  echo "jce_providers_begin"
  java -XshowSettings:security -version 2>&1 | sed -n '/security provider static configuration:/,/Security TLS configuration/p'
  echo "jce_providers_end"
  echo "cpu_begin"
  lscpu
  echo "cpu_end"
  echo "memory_begin"
  sed -n '1,30p' /proc/meminfo
  echo "memory_end"
  echo "git_status_begin"
  git -C "$REPOSITORY_ROOT" status --short --untracked-files=all -- .
  echo "git_status_end"
} > "$OUTPUT_DIRECTORY/environment.txt"

maven_test() {
  local source_root=$1
  local test_class=$2
  shift 2
  (
    cd "$source_root/tsfile"
    mvn -Pwith-java -pl java/tsfile -am \
      -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true \
      -Dsurefire.failIfNoSpecifiedTests=false \
      -DfailIfNoTests=false \
      "-Dtest=$test_class" \
      "$@" \
      test-compile surefire:test
  )
}

generate_variant() {
  local variant=$1
  local source_root=$2
  local commit_id=$3
  maven_test "$source_root" M8SystemBenchmarkTest \
    -Dconfidential.m8.benchmark.enabled=true \
    "-Dconfidential.m8.variant=$variant" \
    -Dconfidential.m8.phase=generate \
    "-Dconfidential.m8.profile=$PROFILE" \
    "-Dconfidential.m8.values=$VALUE_COUNT" \
    "-Dconfidential.m8.commit=$commit_id" \
    "-Dconfidential.m8.b0Identity=$B0_COMMIT" \
    "-Dconfidential.m8.dataDir=$DATA_DIRECTORY" \
    "${REAL_SENSOR_ARGUMENTS[@]}"
}

measure_variant() {
  local variant=$1
  local repetition=$2
  local cache_mode=$3
  local source_root=$REPOSITORY_ROOT
  local commit_id=$FINAL_ID
  if [[ "$variant" == "B0" || "$variant" == "B0_REPEAT" ]]; then
    source_root=$B0_WORKTREE
    commit_id=$B0_COMMIT
  fi
  maven_test "$source_root" M8SystemBenchmarkTest \
    -Dconfidential.m8.benchmark.enabled=true \
    "-Dconfidential.m8.variant=$variant" \
    -Dconfidential.m8.phase=measure \
    "-Dconfidential.m8.profile=$PROFILE" \
    "-Dconfidential.m8.cacheMode=$cache_mode" \
    "-Dconfidential.m8.cacheEvictExecutable=$CACHE_EVICTOR" \
    "-Dconfidential.m8.values=$VALUE_COUNT" \
    "-Dconfidential.m8.queriesPerWorker=$QUERIES_PER_WORKER" \
    "-Dconfidential.m8.warmupQueriesPerWorker=$WARMUP_QUERIES_PER_WORKER" \
    "-Dconfidential.m8.repetition=$repetition" \
    "-Dconfidential.m8.commit=$commit_id" \
    "-Dconfidential.m8.b0Identity=$B0_COMMIT" \
    "-Dconfidential.m8.dataDir=$DATA_DIRECTORY" \
    "-Dconfidential.m8.output=$SYSTEM_CSV" \
    "${REAL_SENSOR_ARGUMENTS[@]}"
}

# Correctness/security tests run before any performance result is admitted. This is automated
# evidence only; the analyzer still requires the separate G4 review/fuzz manifest.
maven_test "$REPOSITORY_ROOT" \
  AesGcmTest,AuthenticatedSegmentCodecTest,AuthenticatedSegmentContainerCodecTest,AuthenticatedFormatFuzzTest,CryptoHeaderCodecTest,EpochReservationCodecTest,FileManifestCodecTest,AuthenticatedPageQueryExecutorTest,AuthenticatedSegmentCostModelTest,DictionarySegmentAdapterTest,RleSegmentAdapterTest,Ts2DiffSegmentAdapterTest,AuthenticatedTsFileReadWriteTest,EncryptedTsFileReadWriteTest

# G2 compares a frozen B0 encoder hash with the authenticated adapter's exact pre-encryption bytes.
maven_test "$B0_WORKTREE" B0EncodingBaselineTest \
  -Dconfidential.baseline.enabled=true \
  "-Dconfidential.baseline.commit=$B0_COMMIT" \
  "-Dconfidential.baseline.output=$PAYLOAD_B0_CSV" \
  "${REAL_SENSOR_ARGUMENTS[@]}"
maven_test "$REPOSITORY_ROOT" M2AuthenticatedSegmentBenchmarkTest \
  -Dconfidential.m2.benchmark.enabled=true \
  -Dconfidential.m2.benchmark.values=131072 \
  -Dconfidential.m2.benchmark.warmups=3 \
  -Dconfidential.m2.benchmark.repetitions=10 \
  "-Dconfidential.m2.benchmark.output=$PAYLOAD_SECURE_CSV" \
  "${REAL_SENSOR_ARGUMENTS[@]}"

generate_variant B0 "$B0_WORKTREE" "$B0_COMMIT"
generate_variant BOFF "$REPOSITORY_ROOT" "$FINAL_ID"
generate_variant BPAGE "$REPOSITORY_ROOT" "$FINAL_ID"
generate_variant BSEG_ALL "$REPOSITORY_ROOT" "$FINAL_ID"
generate_variant SECURE "$REPOSITORY_ROOT" "$FINAL_ID"
find "$DATA_DIRECTORY" -type f -name '*.tsfile' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
  > "$OUTPUT_DIRECTORY/dataset-sha256.txt"
if [[ -n "$REAL_SENSOR_CSV" ]]; then
  sha256sum "$REAL_SENSOR_CSV" >> "$OUTPUT_DIRECTORY/dataset-sha256.txt"
fi

SCHEDULE_SOURCE="$OUTPUT_DIRECTORY/run-schedule-source.csv"
: > "$SCHEDULE_SOURCE"
for ((repetition = 0; repetition < REPETITIONS; repetition++)); do
  for variant in B0 B0_REPEAT BOFF BPAGE BSEG_ALL BSEG_SELECT_MATERIALIZE SECURE; do
    for cache_mode in cold_cache warm_cache; do
      echo "$variant,$repetition,$cache_mode" >> "$SCHEDULE_SOURCE"
    done
  done
done
{
  echo "variant,repetition,cache_mode"
  awk -v seed="$RANDOM_SEED" 'BEGIN{srand(seed)} {printf "%.17f,%s\n", rand(), $0}' \
    "$SCHEDULE_SOURCE" | LC_ALL=C sort -t, -k1,1n | cut -d, -f2-
} > "$SCHEDULE"

tail -n +2 "$SCHEDULE" | while IFS=, read -r variant repetition cache_mode; do
  echo "M8 measure variant=$variant repetition=$repetition cache=$cache_mode"
  measure_variant "$variant" "$repetition" "$cache_mode"
done

G4_ARGUMENTS=()
if [[ -n "${M8_G4_EVIDENCE:-}" ]]; then
  G4_ARGUMENTS=(--g4-json "$M8_G4_EVIDENCE")
fi
if (( REPETITIONS < 10 )); then
  {
    echo "# CCDB M8 smoke run"
    echo
    echo "Overall: **NOT EVALUATED**"
    echo
    echo "Only $REPETITIONS repetition(s) were requested. Raw evidence is retained, but the frozen"
    echo "minimum is ten, so G1--G4 analysis was intentionally not run."
  } > "$OUTPUT_DIRECTORY/dashboard.md"
  exit 0
fi
python3 "$SCRIPT_DIR/analyze_m8.py" \
  --system-csv "$SYSTEM_CSV" \
  --payload-b0 "$PAYLOAD_B0_CSV" \
  --payload-secure "$PAYLOAD_SECURE_CSV" \
  "${G4_ARGUMENTS[@]}" \
  --output-csv "$OUTPUT_DIRECTORY/dashboard.csv" \
  --output-md "$OUTPUT_DIRECTORY/dashboard.md" \
  --min-repetitions 10 \
  --bootstrap-samples "$BOOTSTRAP_SAMPLES" \
  --seed "$RANDOM_SEED"
