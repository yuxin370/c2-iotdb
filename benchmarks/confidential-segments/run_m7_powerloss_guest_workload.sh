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
CASE_DIRECTORY=""
BOUNDARY=""
ACKNOWLEDGED=false

usage() {
  echo "usage: $0 --case-dir ABSOLUTE_NEW_DIRECTORY --boundary FORCE_BOUNDARY --acknowledge-disposable" >&2
}

while (($# > 0)); do
  case "$1" in
    --case-dir)
      CASE_DIRECTORY=${2:-}
      shift 2
      ;;
    --boundary)
      BOUNDARY=${2:-}
      shift 2
      ;;
    --acknowledge-disposable)
      ACKNOWLEDGED=true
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

case "$BOUNDARY" in
  BEFORE_CRYPTO_HEADER_FORCE|AFTER_CRYPTO_HEADER_FORCE|\
  BEFORE_EPOCH_RESERVATION_FORCE|AFTER_EPOCH_RESERVATION_FORCE|\
  BEFORE_PAGE_CONTAINER_FORCE|AFTER_PAGE_CONTAINER_FORCE|\
  BEFORE_STANDARD_METADATA_FORCE|AFTER_STANDARD_METADATA_FORCE|\
  BEFORE_MANIFEST_FORCE|AFTER_MANIFEST_FORCE|\
  BEFORE_ATOMIC_REPLACEMENT|AFTER_ATOMIC_REPLACEMENT)
    ;;
  *)
    echo "--boundary must be one of the twelve frozen lifecycle force boundaries" >&2
    exit 2
    ;;
esac
if [[ "$ACKNOWLEDGED" != "true" ]]; then
  echo "--acknowledge-disposable is required" >&2
  exit 2
fi
if [[ -z "$CASE_DIRECTORY" || "$CASE_DIRECTORY" != /* ]]; then
  echo "--case-dir must be a new absolute directory" >&2
  exit 2
fi
CASE_DIRECTORY=$(realpath -m "$CASE_DIRECTORY")
REPOSITORY_ROOT=$(realpath "$REPOSITORY_ROOT")
if [[ "$CASE_DIRECTORY" == "$REPOSITORY_ROOT" || "$CASE_DIRECTORY" == "$REPOSITORY_ROOT/"* ]]; then
  echo "--case-dir must be outside the source repository" >&2
  exit 2
fi
if [[ -e "$CASE_DIRECTORY" ]]; then
  echo "refusing to overwrite existing experiment path: $CASE_DIRECTORY" >&2
  exit 2
fi
CASE_PARENT=$(dirname "$CASE_DIRECTORY")
if [[ ! -d "$CASE_PARENT" ]]; then
  echo "parent directory must already exist: $CASE_PARENT" >&2
  exit 2
fi
for required in df findmnt git java lsblk lscpu mvn python3 realpath sed sha256sum tee uname; do
  if ! command -v "$required" >/dev/null 2>&1; then
    echo "required local command is unavailable: $required" >&2
    exit 2
  fi
done

CASE_ID="pl-${BOUNDARY,,}"
CASE_ID=${CASE_ID//_/-}
SOURCE_TEMP=$(mktemp -d /tmp/ccdb-m7-powerloss-source.XXXXXX)
cleanup_source_temp() {
  if [[ -d "$SOURCE_TEMP" ]]; then
    find "$SOURCE_TEMP" -type f -delete
    rmdir "$SOURCE_TEMP"
  fi
}
trap cleanup_source_temp EXIT
# Source identity v2 uses CASE_DIRECTORY only as an enumeration exclusion, not as hashed content.
SOURCE_IDENTITY=$(
  PYTHONDONTWRITEBYTECODE=1 python3 "$SOURCE_ANALYZER" collect-source \
    --repository-root "$REPOSITORY_ROOT" \
    --output "$SOURCE_TEMP" \
    --exclude-output-dir "$CASE_DIRECTORY"
)

mkdir "$CASE_DIRECTORY"
mv "$SOURCE_TEMP" "$CASE_DIRECTORY/source-identity"
SOURCE_TEMP="$CASE_DIRECTORY/.source-identity-moved"
printf '%s\n' "$SOURCE_IDENTITY" > "$CASE_DIRECTORY/source-identity.txt"
COMMANDS_LOG="$CASE_DIRECTORY/commands.log"

force_file() {
  python3 -c 'import os,sys; descriptor=os.open(sys.argv[1],os.O_RDONLY); os.fsync(descriptor); os.close(descriptor)' "$1"
}

log_command() {
  local argument
  printf '[%s]' "$(date -u +%FT%TZ)" >> "$COMMANDS_LOG"
  for argument in "$@"; do
    printf ' %q' "$argument" >> "$COMMANDS_LOG"
  done
  printf '\n' >> "$COMMANDS_LOG"
  force_file "$COMMANDS_LOG"
}

capture_environment() {
  local output=$1
  local phase=$2
  {
    echo "schema=ccdb-m7-powerloss-environment-v1"
    echo "phase=$phase"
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

capture_environment "$CASE_DIRECTORY/environment-before.txt" before-interruption
ENVIRONMENT_BEFORE_SHA256=$(sha256sum "$CASE_DIRECTORY/environment-before.txt" | awk '{print $1}')

REPORT_ROOT="$TSFILE_ROOT/java/tsfile/target/surefire-reports"
REPORT_CLASS=org.apache.tsfile.write.writer.M7PowerLossGuestHarnessTest
rm -f "$REPORT_ROOT/TEST-$REPORT_CLASS.xml" "$REPORT_ROOT/$REPORT_CLASS.txt"

MAVEN_COMMAND=(
  mvn -o -Pwith-java -pl java/tsfile -am
  -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true
  -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false
  '-Dtest=M7PowerLossGuestHarnessTest#testConfiguredGuestAction'
  -Dconfidential.powerloss.harness.enabled=true
  -Dconfidential.powerloss.harness.action=workload
  "-Dconfidential.powerloss.harness.caseDir=$CASE_DIRECTORY"
  "-Dconfidential.powerloss.harness.boundary=$BOUNDARY"
  "-Dconfidential.powerloss.harness.caseId=$CASE_ID"
  "-Dconfidential.powerloss.harness.sourceIdentity=$SOURCE_IDENTITY"
  "-Dconfidential.powerloss.harness.environmentBeforeSha256=$ENVIRONMENT_BEFORE_SHA256"
  -Dconfidential.tsfile.test.failpoints.enabled=true
  "-Dconfidential.tsfile.test.failpoint=$BOUNDARY"
  -Dconfidential.tsfile.test.failpoint.mode=WAIT_EXTERNAL
  "-Dconfidential.tsfile.test.failpoint.reachedMarker=$CASE_DIRECTORY/boundary-reached.json"
  "-Dconfidential.tsfile.test.failpoint.continueMarker=$CASE_DIRECTORY/DO_NOT_CREATE-continue.marker"
  "-Dconfidential.tsfile.test.failpoint.stateLog=$CASE_DIRECTORY/guest-workload-state.log"
  "-Dconfidential.tsfile.test.failpoint.caseId=$CASE_ID"
  "-Dconfidential.tsfile.test.failpoint.sourceIdentity=$SOURCE_IDENTITY"
  test-compile surefire:test
)
log_command bash -c "cd $(printf '%q' "$TSFILE_ROOT") && $(printf '%q ' "${MAVEN_COMMAND[@]}")"

echo "Guest workload starting for $CASE_ID"
echo "WAIT until both boundary-reached.json exists and the guest console prints:"
echo "CCDB_POWERLOSS_BOUNDARY_REACHED=$BOUNDARY"
echo "Then use only the separately approved host-side interruption placeholder from the procedure."
echo "This guest script does not shut down, reboot, or issue administrative device operations."

set +e
(
  cd "$TSFILE_ROOT"
  "${MAVEN_COMMAND[@]}"
) 2>&1 | tee "$CASE_DIRECTORY/workload-maven.log"
PIPELINE_STATUS=("${PIPESTATUS[@]}")
set -e
printf '%s\n' "${PIPELINE_STATUS[0]}" > "$CASE_DIRECTORY/workload-exit-status.txt"
force_file "$CASE_DIRECTORY/workload-exit-status.txt"
echo "ERROR: guest workload returned without an external interruption; this case is not valid evidence" >&2
exit 1
