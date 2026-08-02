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
ANALYZER="$SCRIPT_DIR/analyze_m7_host_validation.py"
CYCLES=1000
SEED=20260729
OUTPUT_DIRECTORY=""

usage() {
  echo "usage: $0 --cycles 1000 --seed 20260729 --output ABSOLUTE_DIRECTORY" >&2
}

while (($# > 0)); do
  case "$1" in
    --cycles)
      if (($# < 2)); then
        usage
        exit 2
      fi
      CYCLES=$2
      shift 2
      ;;
    --seed)
      if (($# < 2)); then
        usage
        exit 2
      fi
      SEED=$2
      shift 2
      ;;
    --output)
      if (($# < 2)); then
        usage
        exit 2
      fi
      OUTPUT_DIRECTORY=$2
      shift 2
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

if [[ "$CYCLES" != "1000" ]]; then
  echo "M7 host evidence requires --cycles 1000" >&2
  exit 2
fi
if [[ ! "$SEED" =~ ^[0-9]+$ ]]; then
  echo "--seed must be a non-negative integer" >&2
  exit 2
fi
if [[ -z "$OUTPUT_DIRECTORY" || "$OUTPUT_DIRECTORY" != /* ]]; then
  echo "--output must be a new absolute directory" >&2
  exit 2
fi
if [[ -e "$OUTPUT_DIRECTORY" ]]; then
  echo "refusing to overwrite existing evidence: $OUTPUT_DIRECTORY" >&2
  exit 2
fi
for required in bash cp df find findmnt git java lscpu mvn mv rm python3 sed sha256sum sort tee tr wc xargs; do
  if ! command -v "$required" >/dev/null 2>&1; then
    echo "required local command is unavailable: $required" >&2
    exit 2
  fi
done

# The identity is captured before the evidence directory exists. Source identity v2 uses this path
# only to exclude caller-owned evidence during enumeration; the concrete location is metadata and
# is not part of the identity hash, so a later equivalent evidence location can verify the tree.
SOURCE_IDENTITY_TEMP=$(mktemp -d /tmp/ccdb-m7-source-identity.XXXXXX)
SOURCE_IDENTITY=$(
  PYTHONDONTWRITEBYTECODE=1 python3 "$ANALYZER" collect-source \
    --repository-root "$REPOSITORY_ROOT" \
    --output "$SOURCE_IDENTITY_TEMP" \
    --exclude-output-dir "$OUTPUT_DIRECTORY"
)

mkdir -p \
  "$OUTPUT_DIRECTORY/maven-exit-status" \
  "$OUTPUT_DIRECTORY/surefire-reports/failpoint" \
  "$OUTPUT_DIRECTORY/surefire-reports/lifecycle"
mv "$SOURCE_IDENTITY_TEMP" "$OUTPUT_DIRECTORY/source-identity"
COMMANDS_LOG="$OUTPUT_DIRECTORY/commands.log"
SOURCE_MANIFEST="$OUTPUT_DIRECTORY/source-identity/source-manifest.json"
REPORT_ROOT="$TSFILE_ROOT/java/tsfile/target/surefire-reports"

log_command() {
  local argument
  printf '[%s]' "$(date -u +%FT%TZ)" >> "$COMMANDS_LOG"
  for argument in "$@"; do
    printf ' %q' "$argument" >> "$COMMANDS_LOG"
  done
  printf '\n' >> "$COMMANDS_LOG"
}

capture_command() {
  local output=$1
  shift
  log_command "$@"
  "$@" > "$output" 2>&1
}

verify_source() {
  local output=$1
  local -a command=(
    python3 "$ANALYZER" verify-source
    --repository-root "$REPOSITORY_ROOT"
    --manifest "$SOURCE_MANIFEST"
    --exclude-output-dir "$OUTPUT_DIRECTORY"
  )
  log_command "${command[@]}"
  PYTHONDONTWRITEBYTECODE=1 "${command[@]}" > "$output"
  if [[ "$(tr -d '\r\n' < "$output")" != "$SOURCE_IDENTITY" ]]; then
    echo "source identity verification returned an unexpected identity" >&2
    exit 1
  fi
}

CAPTURE_MAVEN_EXIT=255
CAPTURE_TEE_EXIT=255
run_maven_capture() {
  local log=$1
  local exit_status_file=$2
  shift 2
  local -a command=("$@")
  log_command bash -c "cd $(printf '%q' "$TSFILE_ROOT") && $(printf '%q ' "${command[@]}")"
  set +e
  (
    cd "$TSFILE_ROOT"
    "${command[@]}"
  ) 2>&1 | tee "$log"
  local -a pipeline_status=("${PIPESTATUS[@]}")
  set -e
  CAPTURE_MAVEN_EXIT=${pipeline_status[0]}
  CAPTURE_TEE_EXIT=${pipeline_status[1]}
  printf '%d\n' "$CAPTURE_MAVEN_EXIT" > "$exit_status_file"
}

copy_report() {
  local destination=$1
  local class_name=$2
  local xml="$REPORT_ROOT/TEST-$class_name.xml"
  local txt="$REPORT_ROOT/$class_name.txt"
  if [[ ! -s "$xml" || ! -s "$txt" ]]; then
    echo "missing Surefire report for $class_name" >&2
    exit 1
  fi
  cp "$xml" "$destination/"
  cp "$txt" "$destination/"
}

log_command python3 "$ANALYZER" collect-source \
  --repository-root "$REPOSITORY_ROOT" \
  --output "$SOURCE_IDENTITY_TEMP" \
  --exclude-output-dir "$OUTPUT_DIRECTORY"
printf '%s\n' "$SOURCE_IDENTITY" > "$OUTPUT_DIRECTORY/source-identity.txt"
capture_command "$OUTPUT_DIRECTORY/java-version.txt" java -version
capture_command "$OUTPUT_DIRECTORY/maven-version.txt" mvn -version
capture_command "$OUTPUT_DIRECTORY/uname.txt" uname -a
capture_command "$OUTPUT_DIRECTORY/lscpu.txt" lscpu
capture_command "$OUTPUT_DIRECTORY/memory.txt" sed -n 1,80p /proc/meminfo
capture_command "$OUTPUT_DIRECTORY/filesystem.txt" df -PT "$OUTPUT_DIRECTORY"
capture_command "$OUTPUT_DIRECTORY/mounts.txt" \
  findmnt -T "$OUTPUT_DIRECTORY" -o SOURCE,TARGET,FSTYPE,OPTIONS

verify_source "$OUTPUT_DIRECTORY/source-identity-before-failpoint.txt"

FAILPOINT_CLASS=org.apache.tsfile.write.writer.AuthenticatedLifecycleFailpointTest
rm -f "$REPORT_ROOT/TEST-$FAILPOINT_CLASS.xml" "$REPORT_ROOT/$FAILPOINT_CLASS.txt"
FAILPOINT_COMMAND=(
  mvn -o -Pwith-java -pl java/tsfile -am
  -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true
  -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false
  -Dtest=AuthenticatedLifecycleFailpointTest
  "-Dconfidential.lifecycle.failpoints.output=$OUTPUT_DIRECTORY/failpoints.csv"
  test-compile surefire:test
)
run_maven_capture \
  "$OUTPUT_DIRECTORY/failpoint-maven.log" \
  "$OUTPUT_DIRECTORY/maven-exit-status/failpoint.txt" \
  "${FAILPOINT_COMMAND[@]}"
if ((CAPTURE_TEE_EXIT != 0)); then
  echo "tee failed while recording failpoint Maven output: $CAPTURE_TEE_EXIT" >&2
  exit "$CAPTURE_TEE_EXIT"
fi
if ((CAPTURE_MAVEN_EXIT != 0)); then
  echo "failpoint Maven invocation failed: $CAPTURE_MAVEN_EXIT" >&2
  exit "$CAPTURE_MAVEN_EXIT"
fi
copy_report "$OUTPUT_DIRECTORY/surefire-reports/failpoint" "$FAILPOINT_CLASS"
if [[ $(wc -l < "$OUTPUT_DIRECTORY/failpoints.csv") -ne 12 ]]; then
  echo "failpoints.csv does not contain exactly 12 rows" >&2
  exit 1
fi

verify_source "$OUTPUT_DIRECTORY/source-identity-before-lifecycle.txt"

LIFECYCLE_CLASS=org.apache.tsfile.write.AuthenticatedTsFileReadWriteTest
rm -f "$REPORT_ROOT/TEST-$LIFECYCLE_CLASS.xml" "$REPORT_ROOT/$LIFECYCLE_CLASS.txt"
LIFECYCLE_COMMAND=(
  mvn -o -Pwith-java -pl java/tsfile -am
  -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true
  -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false
  '-Dtest=AuthenticatedTsFileReadWriteTest#testRepeatedAppendAndRewrapPreservesNonceUniqueness'
  "-Dconfidential.lifecycle.stress.cycles=$CYCLES"
  "-Dconfidential.lifecycle.stress.seed=$SEED"
  "-Dconfidential.lifecycle.stress.output=$OUTPUT_DIRECTORY/lifecycle.csv"
  test-compile surefire:test
)
run_maven_capture \
  "$OUTPUT_DIRECTORY/lifecycle-maven.log" \
  "$OUTPUT_DIRECTORY/maven-exit-status/lifecycle.txt" \
  "${LIFECYCLE_COMMAND[@]}"
if ((CAPTURE_TEE_EXIT != 0)); then
  echo "tee failed while recording lifecycle Maven output: $CAPTURE_TEE_EXIT" >&2
  exit "$CAPTURE_TEE_EXIT"
fi
if ((CAPTURE_MAVEN_EXIT != 0)); then
  echo "lifecycle Maven invocation failed: $CAPTURE_MAVEN_EXIT" >&2
  exit "$CAPTURE_MAVEN_EXIT"
fi
copy_report "$OUTPUT_DIRECTORY/surefire-reports/lifecycle" "$LIFECYCLE_CLASS"

verify_source "$OUTPUT_DIRECTORY/source-identity-after-lifecycle.txt"

# commands.log is now final. Its digest is included in run-manifest.json, so no command may append
# to it below this point.
PYTHONDONTWRITEBYTECODE=1 python3 "$ANALYZER" build-run-manifest \
  --evidence-dir "$OUTPUT_DIRECTORY" \
  --cycles "$CYCLES" \
  --seed "$SEED"
PYTHONDONTWRITEBYTECODE=1 python3 "$ANALYZER" analyze \
  --evidence-dir "$OUTPUT_DIRECTORY" \
  --output-md "$OUTPUT_DIRECTORY/summary.md"

(
  cd "$OUTPUT_DIRECTORY"
  find . -type f ! -path './checksums.sha256' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum > checksums.sha256
)

echo "M7 host validation evidence: $OUTPUT_DIRECTORY"
