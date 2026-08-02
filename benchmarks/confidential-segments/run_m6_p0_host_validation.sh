#!/usr/bin/env bash
# Execute one offline shard of the frozen 8,352-key M6 P0 public-entry matrix. Reusing the same
# output directory with --resume accumulates independently auditable shards and never rewrites a
# previously successful per-key row.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPOSITORY_ROOT=$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel)
TSFILE_ROOT="$REPOSITORY_ROOT/tsfile"
TSFILE_MODULE="$TSFILE_ROOT/java/tsfile"
IOTDB_ROOT="$REPOSITORY_ROOT/iotdb"
IDENTITY_ANALYZER="$SCRIPT_DIR/analyze_m7_host_validation.py"
ANALYZER="$SCRIPT_DIR/analyze_m6_p0_host_validation.py"
MATRIX="$REPOSITORY_ROOT/docs/confidential-segments/M6_P0_MATRIX.csv"
EXECUTOR_RELATIVE=iotdb/iotdb-core/datanode/src/test/java/org/apache/tsfile/benchmark/confidential/M6P0PublicExecutorTest.java
EXECUTOR_SOURCE="$REPOSITORY_ROOT/$EXECUTOR_RELATIVE"
B0_COMMIT=7894a9a484148a7678db86776efa661add3fbdc1
TEST_CLASS=org.apache.tsfile.benchmark.confidential.M6P0PublicExecutorTest
OUTPUT_DIRECTORY=""
SHARD_COUNT=""
SHARD_INDEX=""
RESUME=false

usage() {
  echo "usage: $0 --output ABSOLUTE_DIRECTORY --shard-count N --shard-index I [--resume]" >&2
}

while (($# > 0)); do
  case "$1" in
    --output)
      if (($# < 2)); then usage; exit 2; fi
      OUTPUT_DIRECTORY=$2
      shift 2
      ;;
    --shard-count)
      if (($# < 2)); then usage; exit 2; fi
      SHARD_COUNT=$2
      shift 2
      ;;
    --shard-index)
      if (($# < 2)); then usage; exit 2; fi
      SHARD_INDEX=$2
      shift 2
      ;;
    --resume)
      RESUME=true
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      usage
      exit 2
      ;;
  esac
done

if [[ -z "$OUTPUT_DIRECTORY" || "$OUTPUT_DIRECTORY" != /* ]]; then
  echo "--output must be an absolute path" >&2
  exit 2
fi
if [[ ! "$SHARD_COUNT" =~ ^[1-9][0-9]*$ || ! "$SHARD_INDEX" =~ ^[0-9]+$ ]]; then
  echo "--shard-count must be positive and --shard-index must be nonnegative" >&2
  exit 2
fi
if ((SHARD_INDEX >= SHARD_COUNT)); then
  echo "--shard-index must be less than --shard-count" >&2
  exit 2
fi
if [[ ! -s "$MATRIX" || ! -s "$EXECUTOR_SOURCE" ]]; then
  echo "frozen matrix or public executor source is missing" >&2
  exit 2
fi
if ! git -C "$REPOSITORY_ROOT" cat-file -e "$B0_COMMIT^{commit}"; then
  echo "frozen B0 commit is unavailable locally: $B0_COMMIT" >&2
  exit 2
fi
for required in bash cp df find findmnt git java lscpu mkdir mv mvn python3 rmdir sed sha256sum sort tee tr uname xargs; do
  if ! command -v "$required" >/dev/null 2>&1; then
    echo "required local command is unavailable: $required" >&2
    exit 2
  fi
done

if [[ -e "$OUTPUT_DIRECTORY" && "$RESUME" != true ]]; then
  echo "evidence directory exists; use --resume to continue it" >&2
  exit 2
fi
if [[ ! -e "$OUTPUT_DIRECTORY" && "$RESUME" == true ]]; then
  echo "--resume requires an existing evidence directory" >&2
  exit 2
fi

NEW_RUN=false
if [[ ! -e "$OUTPUT_DIRECTORY" ]]; then
  NEW_RUN=true
  mkdir -p "$OUTPUT_DIRECTORY"
fi
if ! mkdir "$OUTPUT_DIRECTORY/.m6-runner-lock" 2>/dev/null; then
  echo "another M6 runner owns this evidence directory" >&2
  exit 2
fi

B0_PARENT=""
B0_WORKTREE=""
B0_ADDED=false
cleanup() {
  if [[ "$B0_ADDED" == true && -n "$B0_WORKTREE" ]]; then
    git -C "$REPOSITORY_ROOT" worktree remove --force "$B0_WORKTREE" >/dev/null 2>&1 || true
  fi
  if [[ -n "$B0_PARENT" ]]; then
    rmdir "$B0_PARENT" >/dev/null 2>&1 || true
  fi
  rmdir "$OUTPUT_DIRECTORY/.m6-runner-lock" >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p \
  "$OUTPUT_DIRECTORY/maven-exit-status" \
  "$OUTPUT_DIRECTORY/surefire-reports" \
  "$OUTPUT_DIRECTORY/b0-runtime" \
  "$OUTPUT_DIRECTORY/b0-worktree-cleanup"
COMMANDS_LOG="$OUTPUT_DIRECTORY/commands.log"
touch "$COMMANDS_LOG"

log_command() {
  local argument
  printf '[%s]' "$(date -u +%FT%TZ)" >> "$COMMANDS_LOG"
  for argument in "$@"; do printf ' %q' "$argument" >> "$COMMANDS_LOG"; done
  printf '\n' >> "$COMMANDS_LOG"
}

capture_command() {
  local output=$1
  shift
  log_command "$@"
  "$@" > "$output" 2>&1
}

CAPTURE_MAVEN_EXIT=255
CAPTURE_TEE_EXIT=255
run_maven_capture() {
  local name=$1
  local working_directory=$2
  shift 2
  local -a command=("$@")
  log_command bash -c "cd $(printf '%q' "$working_directory") && $(printf '%q ' "${command[@]}")"
  set +e
  (cd "$working_directory" && "${command[@]}") 2>&1 | tee "$OUTPUT_DIRECTORY/$name-maven.log"
  local -a statuses=("${PIPESTATUS[@]}")
  set -e
  CAPTURE_MAVEN_EXIT=${statuses[0]}
  CAPTURE_TEE_EXIT=${statuses[1]}
  printf '%d\n' "$CAPTURE_MAVEN_EXIT" > "$OUTPUT_DIRECTORY/maven-exit-status/$name.txt"
  if ((CAPTURE_TEE_EXIT != 0)); then return "$CAPTURE_TEE_EXIT"; fi
  return "$CAPTURE_MAVEN_EXIT"
}

copy_report() {
  local report_root=$1
  local name=$2
  cp "$report_root/TEST-$TEST_CLASS.xml" "$OUTPUT_DIRECTORY/surefire-reports/$name.xml"
  cp "$report_root/$TEST_CLASS.txt" "$OUTPUT_DIRECTORY/surefire-reports/$name.txt"
}

verify_source() {
  local output=$1
  local -a command=(
    python3 "$IDENTITY_ANALYZER" verify-source
    --repository-root "$REPOSITORY_ROOT"
    --manifest "$OUTPUT_DIRECTORY/source-identity/source-manifest.json"
    --exclude-output-dir "$OUTPUT_DIRECTORY"
  )
  log_command "${command[@]}"
  PYTHONDONTWRITEBYTECODE=1 "${command[@]}" > "$output"
  if [[ "$(tr -d '\r\n' < "$output")" != "$SOURCE_IDENTITY" ]]; then
    echo "source identity changed during M6 execution" >&2
    exit 1
  fi
}

MATRIX_SHA256=$(sha256sum "$MATRIX" | sed 's/[[:space:]].*//')
if [[ "$NEW_RUN" == true ]]; then
  # Source identity v2 excludes this run directory during enumeration without hashing its path.
  IDENTITY_TEMP=$(mktemp -d /tmp/ccdb-m6-source-identity.XXXXXX)
  SOURCE_IDENTITY=$(
    PYTHONDONTWRITEBYTECODE=1 python3 "$IDENTITY_ANALYZER" collect-source \
      --repository-root "$REPOSITORY_ROOT" \
      --output "$IDENTITY_TEMP" \
      --exclude-output-dir "$OUTPUT_DIRECTORY"
  )
  mv "$IDENTITY_TEMP" "$OUTPUT_DIRECTORY/source-identity"
  cp "$MATRIX" "$OUTPUT_DIRECTORY/M6_P0_MATRIX.csv"
  printf '%s\n' "$SOURCE_IDENTITY" > "$OUTPUT_DIRECTORY/final-tree-identity.txt"
  printf '%s\n' "$B0_COMMIT" > "$OUTPUT_DIRECTORY/b0-identity.txt"
  printf '{\n  "schema": "ccdb-m6-p0-run-config-v2",\n  "shard_count": %d,\n  "source_identity": "%s",\n  "b0_identity": "%s",\n  "matrix_sha256": "%s",\n  "network_policy": "offline-maven-o"\n}\n' \
    "$SHARD_COUNT" "$SOURCE_IDENTITY" "$B0_COMMIT" "$MATRIX_SHA256" \
    > "$OUTPUT_DIRECTORY/run-config.json"
  capture_command "$OUTPUT_DIRECTORY/java-version.txt" java -version
  capture_command "$OUTPUT_DIRECTORY/maven-version.txt" mvn -version
  capture_command "$OUTPUT_DIRECTORY/uname.txt" uname -a
  capture_command "$OUTPUT_DIRECTORY/lscpu.txt" lscpu
  capture_command "$OUTPUT_DIRECTORY/numa.txt" lscpu -e=CPU,NODE,SOCKET,CORE
  capture_command "$OUTPUT_DIRECTORY/memory.txt" sed -n 1,80p /proc/meminfo
  capture_command "$OUTPUT_DIRECTORY/filesystem.txt" df -PT "$OUTPUT_DIRECTORY"
  capture_command "$OUTPUT_DIRECTORY/mounts.txt" findmnt -T "$OUTPUT_DIRECTORY" -o SOURCE,TARGET,FSTYPE,OPTIONS
else
  readarray -t CONFIG_VALUES < <(
    python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c.get("shard_count", "")); print(c.get("source_identity", "")); print(c.get("b0_identity", "")); print(c.get("matrix_sha256", ""))' \
      "$OUTPUT_DIRECTORY/run-config.json"
  )
  if [[ "${CONFIG_VALUES[0]}" != "$SHARD_COUNT" || "${CONFIG_VALUES[2]}" != "$B0_COMMIT" || "${CONFIG_VALUES[3]}" != "$MATRIX_SHA256" ]]; then
    echo "resume configuration does not match the frozen run" >&2
    exit 2
  fi
  SOURCE_IDENTITY=${CONFIG_VALUES[1]}
  if [[ "$(sha256sum "$OUTPUT_DIRECTORY/M6_P0_MATRIX.csv" | sed 's/[[:space:]].*//')" != "$MATRIX_SHA256" ]]; then
    echo "evidence matrix changed" >&2
    exit 2
  fi
fi

if [[ -s "$OUTPUT_DIRECTORY/m6-p0-results-shard-$SHARD_INDEX-of-$SHARD_COUNT.csv" && "$RESUME" != true ]]; then
  echo "shard already exists; use --resume" >&2
  exit 2
fi

verify_source "$OUTPUT_DIRECTORY/source-identity-before-shard-$SHARD_INDEX.txt"

PACKAGE_NAME=tsfile-package-shard-$SHARD_INDEX
run_maven_capture "$PACKAGE_NAME" "$TSFILE_ROOT" \
  mvn -o -Pwith-java -pl java/tsfile -am \
  -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true \
  -DskipTests package

INSTALL_NAME=tsfile-install-shard-$SHARD_INDEX
run_maven_capture "$INSTALL_NAME" "$TSFILE_MODULE" \
  mvn -o org.apache.maven.plugins:maven-install-plugin:3.1.2:install-file \
  -Dfile=target/tsfile-2.3.2-SNAPSHOT.jar \
  -DpomFile=pom.xml \
  -Dsources=target/tsfile-2.3.2-SNAPSHOT-sources.jar
sha256sum "$TSFILE_MODULE/target/tsfile-2.3.2-SNAPSHOT.jar" \
  | sed 's/[[:space:]].*//' > "$OUTPUT_DIRECTORY/final-tsfile-runtime-shard-$SHARD_INDEX.sha256"

B0_PARENT=$(mktemp -d /tmp/ccdb-m6-b0-worktree.XXXXXX)
B0_WORKTREE="$B0_PARENT/worktree"
log_command git -C "$REPOSITORY_ROOT" worktree add --detach "$B0_WORKTREE" "$B0_COMMIT"
git -C "$REPOSITORY_ROOT" worktree add --detach "$B0_WORKTREE" "$B0_COMMIT"
B0_ADDED=true
B0_EXECUTOR="$B0_WORKTREE/tsfile/java/tsfile/src/test/java/org/apache/tsfile/benchmark/confidential/M6P0PublicExecutorTest.java"
mkdir -p "$(dirname "$B0_EXECUTOR")"
log_command cp "$EXECUTOR_SOURCE" "$B0_EXECUTOR"
cp "$EXECUTOR_SOURCE" "$B0_EXECUTOR"

B0_NAME=b0-shard-$SHARD_INDEX
run_maven_capture "$B0_NAME" "$B0_WORKTREE/tsfile" \
  mvn -o -Pwith-java -pl java/tsfile -am \
  -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true \
  -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false \
  -Dtest=M6P0PublicExecutorTest \
  -Dconfidential.m6.executor.enabled=true \
  -Dconfidential.m6.action=b0_fixtures \
  "-Dconfidential.m6.matrix=$OUTPUT_DIRECTORY/M6_P0_MATRIX.csv" \
  "-Dconfidential.m6.evidenceDir=$OUTPUT_DIRECTORY" \
  "-Dconfidential.m6.shardCount=$SHARD_COUNT" \
  "-Dconfidential.m6.shardIndex=$SHARD_INDEX" \
  "-Dconfidential.m6.resume=$RESUME" \
  "-Dconfidential.m6.b0Identity=$B0_COMMIT" \
  test-compile surefire:test
copy_report "$B0_WORKTREE/tsfile/java/tsfile/target/surefire-reports" "$B0_NAME"

B0_HEAD=$(git -C "$B0_WORKTREE" rev-parse HEAD)
EXECUTOR_SHA256=$(sha256sum "$B0_EXECUTOR" | sed 's/[[:space:]].*//')
COMPILED_TEST="$B0_WORKTREE/tsfile/java/tsfile/target/test-classes/org/apache/tsfile/benchmark/confidential/M6P0PublicExecutorTest.class"
COMPILED_SHA256=$(sha256sum "$COMPILED_TEST" | sed 's/[[:space:]].*//')
B0_CLASSPATH_ROOT="$B0_WORKTREE/tsfile/java/tsfile/target/classes"
B0_READER_SHA256=$(sha256sum "$B0_CLASSPATH_ROOT/org/apache/tsfile/read/TsFileReader.class" | sed 's/[[:space:]].*//')
B0_WRITER_SHA256=$(sha256sum "$B0_CLASSPATH_ROOT/org/apache/tsfile/write/TsFileWriter.class" | sed 's/[[:space:]].*//')
printf '{\n  "b0_commit": "%s",\n  "worktree": "%s",\n  "classpath_root": "%s",\n  "executor_source_sha256": "%s",\n  "compiled_test_sha256": "%s",\n  "b0_reader_class_sha256": "%s",\n  "b0_writer_class_sha256": "%s"\n}\n' \
  "$B0_HEAD" "$B0_WORKTREE" "$B0_CLASSPATH_ROOT" "$EXECUTOR_SHA256" "$COMPILED_SHA256" \
  "$B0_READER_SHA256" "$B0_WRITER_SHA256" \
  > "$OUTPUT_DIRECTORY/b0-runtime/shard-$SHARD_INDEX.json"
log_command git -C "$REPOSITORY_ROOT" worktree remove --force "$B0_WORKTREE"
git -C "$REPOSITORY_ROOT" worktree remove --force "$B0_WORKTREE"
B0_ADDED=false
printf 'removed=true\nworktree=%s\n' "$B0_WORKTREE" \
  > "$OUTPUT_DIRECTORY/b0-worktree-cleanup/shard-$SHARD_INDEX.txt"
rmdir "$B0_PARENT"
B0_PARENT=""

EXECUTOR_NAME=executor-shard-$SHARD_INDEX
run_maven_capture "$EXECUTOR_NAME" "$IOTDB_ROOT" \
  mvn -o -Dtsfile.version=2.3.2-SNAPSHOT -pl iotdb-core/datanode -am \
  -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true \
  -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false \
  -Dtest=M6P0PublicExecutorTest \
  -Dconfidential.m6.executor.enabled=true \
  -Dconfidential.m6.action=execute \
  "-Dconfidential.m6.matrix=$OUTPUT_DIRECTORY/M6_P0_MATRIX.csv" \
  "-Dconfidential.m6.evidenceDir=$OUTPUT_DIRECTORY" \
  "-Dconfidential.m6.shardCount=$SHARD_COUNT" \
  "-Dconfidential.m6.shardIndex=$SHARD_INDEX" \
  "-Dconfidential.m6.resume=$RESUME" \
  "-Dconfidential.m6.sourceIdentity=$SOURCE_IDENTITY" \
  "-Dconfidential.m6.b0Identity=$B0_COMMIT" \
  test-compile surefire:test
copy_report "$IOTDB_ROOT/iotdb-core/datanode/target/surefire-reports" "$EXECUTOR_NAME"

verify_source "$OUTPUT_DIRECTORY/source-identity-after-shard-$SHARD_INDEX.txt"

MISSING_KEYS="$OUTPUT_DIRECTORY/M6_P0_MISSING_KEYS.csv"
log_command python3 "$ANALYZER" merge-shards --evidence-dir "$OUTPUT_DIRECTORY" \
  --matrix "$OUTPUT_DIRECTORY/M6_P0_MATRIX.csv" --shard-count "$SHARD_COUNT" \
  --missing-keys "$MISSING_KEYS"
set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$ANALYZER" merge-shards \
  --evidence-dir "$OUTPUT_DIRECTORY" \
  --matrix "$OUTPUT_DIRECTORY/M6_P0_MATRIX.csv" \
  --shard-count "$SHARD_COUNT" \
  --missing-keys "$MISSING_KEYS" > "$OUTPUT_DIRECTORY/merge.log" 2>&1
MERGE_EXIT=$?
set -e
if ((MERGE_EXIT != 0 && MERGE_EXIT != 4)); then
  sed -n '1,120p' "$OUTPUT_DIRECTORY/merge.log" >&2
  exit "$MERGE_EXIT"
fi

log_command python3 "$ANALYZER" build-run-manifest --evidence-dir "$OUTPUT_DIRECTORY"
log_command python3 "$ANALYZER" analyze --evidence-dir "$OUTPUT_DIRECTORY" --skip-checksums
log_command bash -c "cd $(printf '%q' "$OUTPUT_DIRECTORY") && checksum all evidence files"
log_command python3 "$ANALYZER" analyze --evidence-dir "$OUTPUT_DIRECTORY"
PYTHONDONTWRITEBYTECODE=1 python3 "$ANALYZER" build-run-manifest \
  --evidence-dir "$OUTPUT_DIRECTORY" > /dev/null

set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$ANALYZER" analyze \
  --evidence-dir "$OUTPUT_DIRECTORY" \
  --missing-keys "$MISSING_KEYS" \
  --output-md "$OUTPUT_DIRECTORY/M6_P0_HOST_VALIDATION_SUMMARY.md" \
  --skip-checksums > "$OUTPUT_DIRECTORY/analysis.log" 2>&1
ANALYSIS_EXIT=$?
set -e

(
  cd "$OUTPUT_DIRECTORY"
  find . -type f ! -path './checksums.sha256' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum > checksums.sha256
)

if ((MERGE_EXIT == 4)); then
  echo "M6 P0 SHARD $SHARD_INDEX/$SHARD_COUNT COMPLETE — MORE SHARDS REQUIRED"
  exit 0
fi
if ((ANALYSIS_EXIT != 0)); then
  sed -n '1,160p' "$OUTPUT_DIRECTORY/analysis.log" >&2
  exit "$ANALYSIS_EXIT"
fi
PYTHONDONTWRITEBYTECODE=1 python3 "$ANALYZER" analyze --evidence-dir "$OUTPUT_DIRECTORY"
echo "M6 P0 HOST VALIDATION: PASS"
