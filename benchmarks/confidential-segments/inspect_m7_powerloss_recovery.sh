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
SOURCE_ANALYZER="$SCRIPT_DIR/analyze_m7_host_validation.py"
POWERLOSS_ANALYZER="$SCRIPT_DIR/analyze_m7_powerloss_evidence.py"
CASE_DIRECTORY=""
HOST_ATTESTATION=""
HOST_CONSOLE=""

usage() {
  echo "usage: $0 --case-dir ABSOLUTE_DIRECTORY --host-attestation ABSOLUTE_JSON --host-console ABSOLUTE_LOG" >&2
}

while (($# > 0)); do
  case "$1" in
    --case-dir)
      CASE_DIRECTORY=${2:-}
      shift 2
      ;;
    --host-attestation)
      HOST_ATTESTATION=${2:-}
      shift 2
      ;;
    --host-console)
      HOST_CONSOLE=${2:-}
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

if [[ -z "$CASE_DIRECTORY" || "$CASE_DIRECTORY" != /* || ! -d "$CASE_DIRECTORY" ]]; then
  echo "--case-dir must be an existing absolute case directory" >&2
  exit 2
fi
if [[ -z "$HOST_ATTESTATION" || "$HOST_ATTESTATION" != /* || ! -s "$HOST_ATTESTATION" ]]; then
  echo "--host-attestation must be an existing nonempty absolute JSON file" >&2
  exit 2
fi
if [[ -z "$HOST_CONSOLE" || "$HOST_CONSOLE" != /* || ! -s "$HOST_CONSOLE" ]]; then
  echo "--host-console must be an existing nonempty absolute log file" >&2
  exit 2
fi
CASE_DIRECTORY=$(realpath "$CASE_DIRECTORY")
HOST_ATTESTATION=$(realpath "$HOST_ATTESTATION")
HOST_CONSOLE=$(realpath "$HOST_CONSOLE")
for required in cp df findmnt git java lsblk lscpu mvn python3 realpath sed sha256sum tee uname; do
  if ! command -v "$required" >/dev/null 2>&1; then
    echo "required local command is unavailable: $required" >&2
    exit 2
  fi
done
for required_file in \
  "$CASE_DIRECTORY/boundary-reached.json" \
  "$CASE_DIRECTORY/case-plan.properties" \
  "$CASE_DIRECTORY/environment-before.txt" \
  "$CASE_DIRECTORY/guest-workload-state.log" \
  "$CASE_DIRECTORY/source-identity.txt" \
  "$CASE_DIRECTORY/source-identity/source-manifest.json" \
  "$CASE_DIRECTORY/target.tsfile" \
  "$CASE_DIRECTORY/workload-maven.log"; do
  if [[ ! -s "$required_file" ]]; then
    echo "required pre-interruption evidence is missing: $required_file" >&2
    exit 2
  fi
done
for forbidden in \
  "$CASE_DIRECTORY/workload-exit-status.txt" \
  "$CASE_DIRECTORY/recovery.csv" \
  "$CASE_DIRECTORY/case-manifest.json"; do
  if [[ -e "$forbidden" ]]; then
    echo "refusing an already completed or non-interrupted case: $forbidden" >&2
    exit 2
  fi
done

SOURCE_IDENTITY=$(tr -d '\r\n' < "$CASE_DIRECTORY/source-identity.txt")
# v2 verification may use this recovery location even if collection used another evidence path.
PYTHONDONTWRITEBYTECODE=1 python3 "$SOURCE_ANALYZER" verify-source \
  --repository-root "$REPOSITORY_ROOT" \
  --manifest "$CASE_DIRECTORY/source-identity/source-manifest.json" \
  --exclude-output-dir "$CASE_DIRECTORY" \
  > "$CASE_DIRECTORY/source-identity-after-recovery.txt"
if [[ "$(tr -d '\r\n' < "$CASE_DIRECTORY/source-identity-after-recovery.txt")" != "$SOURCE_IDENTITY" ]]; then
  echo "source identity changed between workload and recovery" >&2
  exit 1
fi

ATTESTATION_DESTINATION="$CASE_DIRECTORY/host-interruption-attestation.json"
CONSOLE_DESTINATION="$CASE_DIRECTORY/host-console.log"
if [[ -e "$ATTESTATION_DESTINATION" || -e "$CONSOLE_DESTINATION" ]]; then
  echo "refusing to overwrite host interruption attestation or console log" >&2
  exit 2
fi
cp "$HOST_ATTESTATION" "$ATTESTATION_DESTINATION"
cp "$HOST_CONSOLE" "$CONSOLE_DESTINATION"

CASE_ID=$(sed -n 's/^case_id=//p' "$CASE_DIRECTORY/case-plan.properties")
BOUNDARY=$(sed -n 's/^force_boundary=//p' "$CASE_DIRECTORY/case-plan.properties")
if [[ -z "$CASE_ID" || -z "$BOUNDARY" ]]; then
  echo "case plan is missing case identity" >&2
  exit 2
fi

force_file() {
  python3 -c 'import os,sys; descriptor=os.open(sys.argv[1],os.O_RDONLY); os.fsync(descriptor); os.close(descriptor)' "$1"
}

capture_environment() {
  local output=$1
  {
    echo "schema=ccdb-m7-powerloss-environment-v1"
    echo "phase=after-recovery"
    echo "case_id=$CASE_ID"
    echo "force_boundary=$BOUNDARY"
    echo "source_identity=$SOURCE_IDENTITY"
    echo "kernel_begin"
    uname -a
    echo "kernel_end"
    echo "filesystem_begin"
    df -PT "$CASE_DIRECTORY"
    echo "filesystem_end"
    echo "mount_begin"
    findmnt -T "$CASE_DIRECTORY" -o SOURCE,TARGET,FSTYPE,OPTIONS
    echo "mount_end"
    echo "storage_begin"
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,MODEL,SERIAL,ROTA,TRAN
    echo "storage_end"
    echo "cpu_begin"
    lscpu
    echo "cpu_end"
    echo "memory_begin"
    sed -n 1,80p /proc/meminfo
    echo "memory_end"
    echo "java_begin"
    java -version 2>&1
    echo "java_end"
    echo "maven_begin"
    mvn -version 2>&1
    echo "maven_end"
  } > "$output"
  force_file "$output"
}

capture_environment "$CASE_DIRECTORY/environment-after.txt"
ENVIRONMENT_AFTER_SHA256=$(sha256sum "$CASE_DIRECTORY/environment-after.txt" | awk '{print $1}')
COMMANDS_LOG="$CASE_DIRECTORY/commands.log"
log_command() {
  local argument
  printf '[%s]' "$(date -u +%FT%TZ)" >> "$COMMANDS_LOG"
  for argument in "$@"; do
    printf ' %q' "$argument" >> "$COMMANDS_LOG"
  done
  printf '\n' >> "$COMMANDS_LOG"
  force_file "$COMMANDS_LOG"
}

REPORT_ROOT="$TSFILE_ROOT/java/tsfile/target/surefire-reports"
REPORT_CLASS=org.apache.tsfile.write.writer.M7PowerLossGuestHarnessTest
rm -f "$REPORT_ROOT/TEST-$REPORT_CLASS.xml" "$REPORT_ROOT/$REPORT_CLASS.txt"
MAVEN_COMMAND=(
  mvn -o -Pwith-java -pl java/tsfile -am
  -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true
  -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false
  '-Dtest=M7PowerLossGuestHarnessTest#testConfiguredGuestAction'
  -Dconfidential.powerloss.harness.enabled=true
  -Dconfidential.powerloss.harness.action=inspect
  "-Dconfidential.powerloss.harness.caseDir=$CASE_DIRECTORY"
  "-Dconfidential.powerloss.harness.sourceIdentity=$SOURCE_IDENTITY"
  "-Dconfidential.powerloss.harness.environmentAfterSha256=$ENVIRONMENT_AFTER_SHA256"
  test-compile surefire:test
)
log_command bash -c "cd $(printf '%q' "$TSFILE_ROOT") && $(printf '%q ' "${MAVEN_COMMAND[@]}")"
mkdir "$CASE_DIRECTORY/maven-exit-status" "$CASE_DIRECTORY/surefire-reports"
set +e
(
  cd "$TSFILE_ROOT"
  "${MAVEN_COMMAND[@]}"
) 2>&1 | tee "$CASE_DIRECTORY/recovery-maven.log"
PIPELINE_STATUS=("${PIPESTATUS[@]}")
set -e
printf '%s\n' "${PIPELINE_STATUS[0]}" > "$CASE_DIRECTORY/maven-exit-status/recovery.txt"
if ((PIPELINE_STATUS[1] != 0)); then
  echo "tee failed while capturing recovery Maven output: ${PIPELINE_STATUS[1]}" >&2
  exit "${PIPELINE_STATUS[1]}"
fi
if ((PIPELINE_STATUS[0] != 0)); then
  echo "recovery Maven invocation failed: ${PIPELINE_STATUS[0]}" >&2
  exit "${PIPELINE_STATUS[0]}"
fi
if [[ ! -s "$REPORT_ROOT/TEST-$REPORT_CLASS.xml" || ! -s "$REPORT_ROOT/$REPORT_CLASS.txt" ]]; then
  echo "recovery Surefire report is missing" >&2
  exit 1
fi
cp "$REPORT_ROOT/TEST-$REPORT_CLASS.xml" \
  "$CASE_DIRECTORY/surefire-reports/TEST-M7PowerLossGuestHarnessTest.xml"
cp "$REPORT_ROOT/$REPORT_CLASS.txt" \
  "$CASE_DIRECTORY/surefire-reports/M7PowerLossGuestHarnessTest.txt"

PYTHONDONTWRITEBYTECODE=1 python3 "$POWERLOSS_ANALYZER" build-case-manifest \
  --case-dir "$CASE_DIRECTORY"
echo "M7 power-loss recovery case recorded: $CASE_ID"
echo "This single case is not OS/power-loss PASS; assemble all twelve independently interrupted cases and run the strict analyzer."
