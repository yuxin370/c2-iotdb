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
PROFILE=${M8_PROFILE:-core}
REPETITIONS=${M8_REPETITIONS:-}
VALUE_COUNT=${M8_VALUE_COUNT:-}
RANDOM_SEED=${M8_RANDOM_SEED:-84396816}
BOOTSTRAP_SAMPLES=${M8_BOOTSTRAP_SAMPLES:-2000}
QUERIES_PER_WORKER=${M8_QUERIES_PER_WORKER:-}
WARMUP_QUERIES_PER_WORKER=${M8_WARMUP_QUERIES_PER_WORKER:-}
NOISE_PREFLIGHT_REPETITIONS=${M8_NOISE_PREFLIGHT_REPETITIONS:-}
NOISE_PREFLIGHT_QUERIES_PER_WORKER=${M8_NOISE_PREFLIGHT_QUERIES_PER_WORKER:-}
NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER=${M8_NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER:-}
NOISE_PREFLIGHT_MAX_WORKLOAD_DEVIATION=${M8_NOISE_PREFLIGHT_MAX_WORKLOAD_DEVIATION:-}
NOISE_PREFLIGHT_MAX_P95_DEVIATION=${M8_NOISE_PREFLIGHT_MAX_P95_DEVIATION:-}
HOST_PREFLIGHT_MAX_CPU_UTILIZATION=${M8_HOST_PREFLIGHT_MAX_CPU_UTILIZATION:-}
HOST_PREFLIGHT_SAMPLE_SECONDS=${M8_HOST_PREFLIGHT_SAMPLE_SECONDS:-1}
RUN_NOISE_PREFLIGHT=${M8_RUN_NOISE_PREFLIGHT:-true}
SKIP_VALIDATION=${M8_SKIP_VALIDATION:-false}
REAL_SENSOR_EXPECTED_SHA256=92bf5b87fc7f9bba8ca0b7ec63ccaac8cb4a1371a258e8c29a10ae9c018d82a4
TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUTPUT_DIRECTORY=${M8_OUTPUT_DIR:-$SCRIPT_DIR/artifacts/m8-$TIMESTAMP}
SYSTEM_CSV="$OUTPUT_DIRECTORY/raw/system.csv"
PAYLOAD_B0_CSV="$OUTPUT_DIRECTORY/raw/payload-b0.csv"
PAYLOAD_SECURE_CSV="$OUTPUT_DIRECTORY/raw/payload-secure.csv"
DATA_DIRECTORY="$OUTPUT_DIRECTORY/data"
CACHE_EVICTOR="$OUTPUT_DIRECTORY/bin/drop-file-cache"
SCHEDULE="$OUTPUT_DIRECTORY/run-schedule.csv"
NOISE_PREFLIGHT_CSV="$OUTPUT_DIRECTORY/raw/noise-preflight.csv"
NOISE_PREFLIGHT_JSON="$OUTPUT_DIRECTORY/noise-preflight.json"
HOST_PREFLIGHT_JSON="$OUTPUT_DIRECTORY/host-load-preflight.json"
CORE_COMPRESSION_CSV="$OUTPUT_DIRECTORY/compression.csv"
CORE_THROUGHPUT_CSV="$OUTPUT_DIRECTORY/query-throughput.csv"
CORE_STORAGE_MD="$OUTPUT_DIRECTORY/storage.md"

if [[ "$PROFILE" != "core" && "$PROFILE" != "smoke" && "$PROFILE" != "full" ]]; then
  echo "M8_PROFILE must be core, smoke, or full" >&2
  exit 2
fi
if [[ -z "$REPETITIONS" ]]; then
  if [[ "$PROFILE" == "full" ]]; then
    REPETITIONS=10
  elif [[ "$PROFILE" == "core" ]]; then
    REPETITIONS=3
  else
    REPETITIONS=1
  fi
fi
if [[ -z "$VALUE_COUNT" ]]; then
  VALUE_COUNT=$([[ "$PROFILE" == "smoke" ]] && echo 16384 || echo 131072)
fi
if [[ -z "$QUERIES_PER_WORKER" ]]; then
  if [[ "$PROFILE" == "full" ]]; then
    QUERIES_PER_WORKER=10
  elif [[ "$PROFILE" == "core" ]]; then
    QUERIES_PER_WORKER=10
  else
    QUERIES_PER_WORKER=1
  fi
fi
if [[ -z "$WARMUP_QUERIES_PER_WORKER" ]]; then
  if [[ "$PROFILE" == "full" ]]; then
    WARMUP_QUERIES_PER_WORKER=3
  elif [[ "$PROFILE" == "core" ]]; then
    WARMUP_QUERIES_PER_WORKER=3
  else
    WARMUP_QUERIES_PER_WORKER=1
  fi
fi
if [[ -z "$NOISE_PREFLIGHT_REPETITIONS" ]]; then
  NOISE_PREFLIGHT_REPETITIONS=$([[ "$PROFILE" == "full" ]] && echo 3 || echo 2)
fi
if [[ -z "$NOISE_PREFLIGHT_QUERIES_PER_WORKER" ]]; then
  if [[ "$PROFILE" == "full" ]]; then
    NOISE_PREFLIGHT_QUERIES_PER_WORKER=20
  elif [[ "$PROFILE" == "core" ]]; then
    NOISE_PREFLIGHT_QUERIES_PER_WORKER=10
  else
    NOISE_PREFLIGHT_QUERIES_PER_WORKER=3
  fi
fi
if [[ -z "$NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER" ]]; then
  if [[ "$PROFILE" == "full" ]]; then
    NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER=5
  elif [[ "$PROFILE" == "core" ]]; then
    NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER=3
  else
    NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER=1
  fi
fi
if [[ -z "$NOISE_PREFLIGHT_MAX_WORKLOAD_DEVIATION" ]]; then
  NOISE_PREFLIGHT_MAX_WORKLOAD_DEVIATION=$([[ "$PROFILE" == "full" ]] && echo 0.05 || echo 0.20)
fi
if [[ -z "$NOISE_PREFLIGHT_MAX_P95_DEVIATION" ]]; then
  NOISE_PREFLIGHT_MAX_P95_DEVIATION=$([[ "$PROFILE" == "full" ]] && echo 0.10 || echo 0.35)
fi
if [[ -z "$HOST_PREFLIGHT_MAX_CPU_UTILIZATION" ]]; then
  HOST_PREFLIGHT_MAX_CPU_UTILIZATION=$([[ "$PROFILE" == "full" ]] && echo 0.50 || echo 0.75)
fi
if (( REPETITIONS < 10 )) && [[ "$PROFILE" == "full" ]]; then
  echo "full profile requires at least 10 repetitions" >&2
  exit 2
fi
if (( NOISE_PREFLIGHT_REPETITIONS < 2 \
  || NOISE_PREFLIGHT_QUERIES_PER_WORKER < 1 \
  || NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER < 1 )); then
  echo "M8 noise preflight requires at least 2 repetitions, 1 query and 1 warm-up per worker" >&2
  exit 2
fi
if [[ "$RUN_NOISE_PREFLIGHT" != "true" && "$RUN_NOISE_PREFLIGHT" != "false" ]]; then
  echo "M8_RUN_NOISE_PREFLIGHT must be true or false" >&2
  exit 2
fi
if [[ "$SKIP_VALIDATION" != "true" && "$SKIP_VALIDATION" != "false" ]]; then
  echo "M8_SKIP_VALIDATION must be true or false" >&2
  exit 2
fi
if [[ "$PROFILE" == "full" && "$SKIP_VALIDATION" == "true" ]]; then
  echo "full M8 profile cannot skip validation evidence" >&2
  exit 2
fi
if [[ -e "$SYSTEM_CSV" ]]; then
  echo "refusing to append to existing evidence: $SYSTEM_CSV" >&2
  exit 2
fi

mkdir -p "$OUTPUT_DIRECTORY/raw" "$OUTPUT_DIRECTORY/data" "$OUTPUT_DIRECTORY/bin"
if [[ "$RUN_NOISE_PREFLIGHT" == "true" ]]; then
  python3 "$SCRIPT_DIR/check_m8_host_load.py" \
    --output "$HOST_PREFLIGHT_JSON" \
    --max-utilization "$HOST_PREFLIGHT_MAX_CPU_UTILIZATION" \
    --sample-seconds "$HOST_PREFLIGHT_SAMPLE_SECONDS"
fi

if [[ "$SKIP_VALIDATION" == "false" ]]; then
  PYTHONDONTWRITEBYTECODE=1 \
    python3 -m unittest discover -s "$SCRIPT_DIR" -p 'test_*.py'
fi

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
  echo "noise_preflight_repetitions=$NOISE_PREFLIGHT_REPETITIONS"
  echo "noise_preflight_queries_per_worker=$NOISE_PREFLIGHT_QUERIES_PER_WORKER"
  echo "noise_preflight_warmup_queries_per_worker=$NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER"
  echo "noise_preflight_max_workload_deviation=$NOISE_PREFLIGHT_MAX_WORKLOAD_DEVIATION"
  echo "noise_preflight_max_p95_deviation=$NOISE_PREFLIGHT_MAX_P95_DEVIATION"
  echo "host_preflight_max_cpu_utilization=$HOST_PREFLIGHT_MAX_CPU_UTILIZATION"
  echo "host_preflight_sample_seconds=$HOST_PREFLIGHT_SAMPLE_SECONDS"
  echo "run_noise_preflight=$RUN_NOISE_PREFLIGHT"
  echo "skip_validation=$SKIP_VALIDATION"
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
    mvn -o -Pwith-java -pl java/tsfile -am \
      -Denforcer.skip -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true \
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

measure_noise_preflight() {
  local variant=$1
  local repetition=$2
  maven_test "$B0_WORKTREE" M8SystemBenchmarkTest \
    -Dconfidential.m8.benchmark.enabled=true \
    "-Dconfidential.m8.variant=$variant" \
    -Dconfidential.m8.phase=measure \
    -Dconfidential.m8.profile=smoke \
    -Dconfidential.m8.cacheMode=warm_cache \
    "-Dconfidential.m8.values=$VALUE_COUNT" \
    "-Dconfidential.m8.queriesPerWorker=$NOISE_PREFLIGHT_QUERIES_PER_WORKER" \
    "-Dconfidential.m8.warmupQueriesPerWorker=$NOISE_PREFLIGHT_WARMUP_QUERIES_PER_WORKER" \
    "-Dconfidential.m8.repetition=$repetition" \
    "-Dconfidential.m8.commit=$B0_COMMIT" \
    "-Dconfidential.m8.b0Identity=$B0_COMMIT" \
    "-Dconfidential.m8.dataDir=$DATA_DIRECTORY" \
    "-Dconfidential.m8.output=$NOISE_PREFLIGHT_CSV"
}

# Correctness is checked once before measuring. The full profile retains the exhaustive security
# suite; core/smoke use the query, page, container, pagination, and end-to-end read/write coverage
# that guards the measured paths without repeating unrelated gates.
if [[ "$SKIP_VALIDATION" == "true" ]]; then
  echo "M8 validation skipped because M8_SKIP_VALIDATION=true"
elif [[ "$PROFILE" == "full" ]]; then
  maven_test "$REPOSITORY_ROOT" \
    AesGcmTest,AuthenticatedSegmentCodecTest,AuthenticatedSegmentContainerCodecTest,AuthenticatedFormatFuzzTest,CryptoHeaderCodecTest,EpochReservationCodecTest,FileManifestCodecTest,AuthenticatedPageQueryExecutorTest,AuthenticatedSegmentCostModelTest,DictionarySegmentAdapterTest,RleSegmentAdapterTest,Ts2DiffSegmentAdapterTest,PlainSegmentAdapterTest,AuthenticatedExpressionAnalyzerTest,AuthenticatedQueryWindowTest,AuthenticatedMergedQueryDataSetTest,PaginatedQueryDataSetTest,AuthenticatedTsFileReadWriteTest,EncryptedTsFileReadWriteTest

  # The frozen encoded-payload comparison is publication evidence, not a throughput prerequisite.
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
else
  maven_test "$REPOSITORY_ROOT" \
    AuthenticatedPageQueryExecutorTest,AuthenticatedSegmentCostModelTest,AuthenticatedSegmentCodecTest,AuthenticatedSegmentContainerCodecTest,DictionarySegmentAdapterTest,RleSegmentAdapterTest,Ts2DiffSegmentAdapterTest,PlainSegmentAdapterTest,AuthenticatedExpressionAnalyzerTest,AuthenticatedTsFileReadWriteTest,AuthenticatedQueryWindowTest,AuthenticatedMergedQueryDataSetTest,PaginatedQueryDataSetTest
fi

generate_variant B0 "$B0_WORKTREE" "$B0_COMMIT"
if [[ "$PROFILE" == "core" ]]; then
  generate_variant SECURE "$REPOSITORY_ROOT" "$FINAL_ID"
  python3 "$SCRIPT_DIR/summarize_m8_storage.py" \
    --data-dir "$DATA_DIRECTORY" \
    --output-csv "$CORE_COMPRESSION_CSV" \
    --output-md "$CORE_STORAGE_MD"
  find "$DATA_DIRECTORY" -type f -name '*.tsfile' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
    > "$OUTPUT_DIRECTORY/dataset-sha256.txt"
fi

# Fail quickly on a noisy host before generating the remaining variants. This diagnostic preflight
# never produces a frozen G1/G2/G3 decision; only the explicitly requested full profile invokes the
# publication analyzer.
if [[ "$RUN_NOISE_PREFLIGHT" == "true" ]]; then
  for ((repetition = 0; repetition < NOISE_PREFLIGHT_REPETITIONS; repetition++)); do
    if (( repetition % 2 == 0 )); then
      PREFLIGHT_VARIANTS=(B0 B0_REPEAT)
    else
      PREFLIGHT_VARIANTS=(B0_REPEAT B0)
    fi
    for variant in "${PREFLIGHT_VARIANTS[@]}"; do
      echo "M8 noise preflight repetition=$repetition variant=$variant"
      measure_noise_preflight "$variant" "$repetition"
    done
  done
  if ! python3 "$SCRIPT_DIR/check_m8_noise_preflight.py" \
      --system-csv "$NOISE_PREFLIGHT_CSV" \
      --output "$NOISE_PREFLIGHT_JSON" \
      --min-repetitions "$NOISE_PREFLIGHT_REPETITIONS" \
      --max-workload-median-deviation "$NOISE_PREFLIGHT_MAX_WORKLOAD_DEVIATION" \
      --max-p95-pair-deviation "$NOISE_PREFLIGHT_MAX_P95_DEVIATION"; then
    if [[ "$PROFILE" == "core" ]]; then
      echo "M8 query timing stopped; deterministic storage evidence is retained at $CORE_COMPRESSION_CSV" >&2
    fi
    exit 2
  fi
fi

if [[ "$PROFILE" == "core" ]]; then
  GENERATE_VARIANTS=()
  MEASURE_VARIANTS=(B0 SECURE)
  CACHE_MODES=(warm_cache)
else
  GENERATE_VARIANTS=(BOFF BPAGE BSEG_ALL SECURE)
  MEASURE_VARIANTS=(B0 B0_REPEAT BOFF BPAGE BSEG_ALL BSEG_SELECT_MATERIALIZE SECURE)
  CACHE_MODES=(cold_cache warm_cache)
fi
for variant in "${GENERATE_VARIANTS[@]}"; do
  generate_variant "$variant" "$REPOSITORY_ROOT" "$FINAL_ID"
done
find "$DATA_DIRECTORY" -type f -name '*.tsfile' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
  > "$OUTPUT_DIRECTORY/dataset-sha256.txt"
if [[ -n "$REAL_SENSOR_CSV" ]]; then
  sha256sum "$REAL_SENSOR_CSV" >> "$OUTPUT_DIRECTORY/dataset-sha256.txt"
fi

SCHEDULE_SOURCE="$OUTPUT_DIRECTORY/run-schedule-source.csv"
: > "$SCHEDULE_SOURCE"
for ((repetition = 0; repetition < REPETITIONS; repetition++)); do
  for variant in "${MEASURE_VARIANTS[@]}"; do
    for cache_mode in "${CACHE_MODES[@]}"; do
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

if [[ "$PROFILE" == "core" ]]; then
  python3 "$SCRIPT_DIR/summarize_m8_core.py" \
    --system-csv "$SYSTEM_CSV" \
    --compression-csv "$CORE_COMPRESSION_CSV" \
    --throughput-csv "$CORE_THROUGHPUT_CSV" \
    --output-md "$OUTPUT_DIRECTORY/dashboard.md" \
    --min-repetitions "$REPETITIONS"
  exit 0
fi

if [[ "$PROFILE" == "smoke" ]]; then
  {
    echo "# CCDB M8 smoke run"
    echo
    echo "Overall: **NOT EVALUATED**"
    echo
    echo "Smoke profile was requested with $REPETITIONS repetition(s). Raw evidence is retained,"
    echo "but smoke never produces a G1/G2/G3 decision."
  } > "$OUTPUT_DIRECTORY/dashboard.md"
  exit 0
fi
python3 "$SCRIPT_DIR/analyze_m8.py" \
  --system-csv "$SYSTEM_CSV" \
  --payload-b0 "$PAYLOAD_B0_CSV" \
  --payload-secure "$PAYLOAD_SECURE_CSV" \
  --output-csv "$OUTPUT_DIRECTORY/dashboard.csv" \
  --output-md "$OUTPUT_DIRECTORY/dashboard.md" \
  --min-repetitions 10 \
  --bootstrap-samples "$BOOTSTRAP_SAMPLES" \
  --seed "$RANDOM_SEED"
