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
B0_COMMIT=7894a9a484148a7678db86776efa661add3fbdc1
TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUTPUT_DIRECTORY=${B0_COMPAT_OUTPUT_DIR:-/tmp/ccdb-b0-compatibility-$TIMESTAMP}
ALLOW_DIRTY=false

usage() {
  echo "usage: $0 [--output ABSOLUTE_DIRECTORY] [--allow-dirty]" >&2
}

while (($# > 0)); do
  case "$1" in
    --output)
      if (($# < 2)); then
        usage
        exit 2
      fi
      OUTPUT_DIRECTORY=$2
      shift 2
      ;;
    --allow-dirty)
      ALLOW_DIRTY=true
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

if [[ "$OUTPUT_DIRECTORY" != /* ]]; then
  echo "--output must be an absolute path" >&2
  exit 2
fi
if [[ -e "$OUTPUT_DIRECTORY" ]]; then
  echo "refusing to overwrite existing evidence: $OUTPUT_DIRECTORY" >&2
  exit 2
fi
if ! git -C "$REPOSITORY_ROOT" cat-file -e "$B0_COMMIT^{commit}"; then
  echo "frozen B0 commit is not available locally: $B0_COMMIT" >&2
  exit 2
fi

CURRENT_HEAD=$(git -C "$REPOSITORY_ROOT" rev-parse HEAD)
GIT_STATUS=$(git -C "$REPOSITORY_ROOT" status --porcelain=v1 --untracked-files=all -- .)
if [[ -n "$GIT_STATUS" && "$ALLOW_DIRTY" != "true" ]]; then
  echo "final tree is dirty; commit/stash unrelated changes or explicitly use --allow-dirty" >&2
  exit 2
fi

# Bind the evidence identity to tracked content, untracked content and names.  This is computed
# before the evidence directory is created, so an output directory under the repository cannot
# make the identity self-referential.
DIRTY_HASH=$(
  {
    git -C "$REPOSITORY_ROOT" status --porcelain=v1 --untracked-files=all -- .
    git -C "$REPOSITORY_ROOT" diff --binary HEAD -- .
    while IFS= read -r -d '' untracked; do
      printf '%s\0' "$untracked"
      sha256sum "$REPOSITORY_ROOT/$untracked"
    done < <(
      git -C "$REPOSITORY_ROOT" ls-files --others --exclude-standard -z -- . \
        | LC_ALL=C sort -z
    )
  } | sha256sum | awk '{print $1}'
)
FINAL_ID="${CURRENT_HEAD}-tree-${DIRTY_HASH}"

mkdir -p "$OUTPUT_DIRECTORY/fixtures" "$OUTPUT_DIRECTORY/surefire-reports"
COMPATIBILITY_CSV="$OUTPUT_DIRECTORY/compatibility.csv"
COMMANDS_LOG="$OUTPUT_DIRECTORY/commands.log"
FIXTURES_DIRECTORY="$OUTPUT_DIRECTORY/fixtures"
printf '%s\n' "$B0_COMMIT" > "$OUTPUT_DIRECTORY/b0-identity.txt"
printf '%s\n' "$FINAL_ID" > "$OUTPUT_DIRECTORY/final-tree-identity.txt"
printf '%s\n' "$GIT_STATUS" > "$OUTPUT_DIRECTORY/git-status.txt"

B0_PARENT=$(mktemp -d /tmp/ccdb-b0-compat-worktree.XXXXXX)
B0_WORKTREE="$B0_PARENT/worktree"
B0_ADDED=false
cleanup() {
  if [[ "$B0_ADDED" == "true" ]]; then
    git -C "$REPOSITORY_ROOT" worktree remove --force "$B0_WORKTREE" >/dev/null 2>&1 || true
  fi
  rmdir "$B0_PARENT" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log_command() {
  local argument
  printf '[%s]' "$(date -u +%FT%TZ)" >> "$COMMANDS_LOG"
  for argument in "$@"; do
    printf ' %q' "$argument" >> "$COMMANDS_LOG"
  done
  printf '\n' >> "$COMMANDS_LOG"
}

run_logged() {
  log_command "$@"
  "$@" 2>&1 | tee -a "$COMMANDS_LOG"
}

run_maven_case() {
  local case_id=$1
  local source_root=$2
  shift 2
  local report_root="$source_root/tsfile/java/tsfile/target/surefire-reports"
  local test_name=org.apache.tsfile.benchmark.confidential.B0CompatibilityHarnessTest
  local -a command=(
    mvn -o -Pwith-java -pl java/tsfile -am
    -Denforcer.skip=true -Dcheckstyle.skip -Drat.skip -Dspotless.check.skip=true
    -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false
    -Dtest=B0CompatibilityHarnessTest
    -Dconfidential.b0.compatibility.enabled=true
    -Dtsfile.confidential.prototype.migration.enabled=false
    "-Dconfidential.b0.caseId=$case_id"
    "-Dconfidential.b0.output=$COMPATIBILITY_CSV"
    "$@"
    test-compile surefire:test
  )

  (
    cd "$source_root/tsfile"
    run_logged "${command[@]}"
  )
  cp "$report_root/TEST-$test_name.xml" \
    "$OUTPUT_DIRECTORY/surefire-reports/TEST-$case_id.xml"
  cp "$report_root/$test_name.txt" \
    "$OUTPUT_DIRECTORY/surefire-reports/$case_id.txt"
}

run_logged git -C "$REPOSITORY_ROOT" worktree add --detach "$B0_WORKTREE" "$B0_COMMIT"
B0_ADDED=true
HARNESS_RELATIVE=tsfile/java/tsfile/src/test/java/org/apache/tsfile/benchmark/confidential/B0CompatibilityHarnessTest.java
mkdir -p "$(dirname "$B0_WORKTREE/$HARNESS_RELATIVE")"
run_logged cp "$REPOSITORY_ROOT/$HARNESS_RELATIVE" "$B0_WORKTREE/$HARNESS_RELATIVE"

B0_V4="$FIXTURES_DIRECTORY/b0-v4.tsfile"
FINAL_V4="$FIXTURES_DIRECTORY/final-v4.tsfile"
FINAL_V5="$FIXTURES_DIRECTORY/final-v5.tsfile"

run_maven_case b0_write_read_v4 "$B0_WORKTREE" \
  -Dconfidential.b0.action=write_v4 \
  "-Dconfidential.b0.fixture=$B0_V4" \
  "-Dconfidential.b0.writerIdentity=$B0_COMMIT" \
  "-Dconfidential.b0.readerIdentity=$B0_COMMIT"
run_maven_case final_reads_b0_v4 "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=read_v4 \
  "-Dconfidential.b0.fixture=$B0_V4" \
  "-Dconfidential.b0.writerIdentity=$B0_COMMIT" \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID"
run_maven_case final_write_read_v4 "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=write_v4 \
  "-Dconfidential.b0.fixture=$FINAL_V4" \
  "-Dconfidential.b0.writerIdentity=$FINAL_ID" \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID"
run_maven_case b0_reads_final_v4 "$B0_WORKTREE" \
  -Dconfidential.b0.action=read_v4 \
  "-Dconfidential.b0.fixture=$FINAL_V4" \
  "-Dconfidential.b0.writerIdentity=$FINAL_ID" \
  "-Dconfidential.b0.readerIdentity=$B0_COMMIT"
run_maven_case final_write_read_v5 "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=write_v5 \
  "-Dconfidential.b0.fixture=$FINAL_V5" \
  "-Dconfidential.b0.writerIdentity=$FINAL_ID" \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID"
run_maven_case b0_rejects_v5 "$B0_WORKTREE" \
  -Dconfidential.b0.action=reject \
  "-Dconfidential.b0.fixture=$FINAL_V5" \
  "-Dconfidential.b0.writerIdentity=$FINAL_ID" \
  "-Dconfidential.b0.readerIdentity=$B0_COMMIT" \
  -Dconfidential.b0.readerMode=legacy \
  -Dconfidential.b0.expectedFailure=UNSUPPORTED_FILE_VERSION
run_maven_case final_v5_missing_key "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=reject \
  "-Dconfidential.b0.fixture=$FINAL_V5" \
  "-Dconfidential.b0.writerIdentity=$FINAL_ID" \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID" \
  -Dconfidential.b0.readerMode=missing \
  -Dconfidential.b0.expectedFailure=KEY_UNAVAILABLE
run_maven_case final_v5_wrong_key "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=reject \
  "-Dconfidential.b0.fixture=$FINAL_V5" \
  "-Dconfidential.b0.writerIdentity=$FINAL_ID" \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID" \
  -Dconfidential.b0.readerMode=wrong \
  -Dconfidential.b0.expectedFailure=AUTHENTICATION_FAILED
run_maven_case final_unknown_secure_version "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=mutate_reject \
  "-Dconfidential.b0.source=$FINAL_V5" \
  "-Dconfidential.b0.fixture=$FIXTURES_DIRECTORY/unknown-secure-version-v5.tsfile" \
  "-Dconfidential.b0.writerIdentity=$FINAL_ID" \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID" \
  -Dconfidential.b0.mutation=unknown_secure_version \
  -Dconfidential.b0.expectedFailure=UNSUPPORTED_SECURE_VERSION
run_maven_case final_rejects_agcm_prototype "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=mutate_reject \
  "-Dconfidential.b0.source=$FINAL_V5" \
  "-Dconfidential.b0.fixture=$FIXTURES_DIRECTORY/agcm-prototype-v5.tsfile" \
  -Dconfidential.b0.writerIdentity=PROTOTYPE \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID" \
  -Dconfidential.b0.mutation=AGCM \
  -Dconfidential.b0.expectedFailure=PROTOTYPE_FORMAT_UNSUPPORTED
run_maven_case final_rejects_pgcm_prototype "$REPOSITORY_ROOT" \
  -Dconfidential.b0.action=mutate_reject \
  "-Dconfidential.b0.source=$FINAL_V5" \
  "-Dconfidential.b0.fixture=$FIXTURES_DIRECTORY/pgcm-prototype-v5.tsfile" \
  -Dconfidential.b0.writerIdentity=PROTOTYPE \
  "-Dconfidential.b0.readerIdentity=$FINAL_ID" \
  -Dconfidential.b0.mutation=PGCM \
  -Dconfidential.b0.expectedFailure=PROTOTYPE_FORMAT_UNSUPPORTED

(
  cd "$FIXTURES_DIRECTORY"
  find . -type f -name '*.tsfile' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum > checksums.sha256
)

export B0_COMPAT_TIMESTAMP=$TIMESTAMP
export B0_COMPAT_B0_ID=$B0_COMMIT
export B0_COMPAT_FINAL_ID=$FINAL_ID
export B0_COMPAT_DIRTY=$([[ -n "$GIT_STATUS" ]] && echo true || echo false)
export B0_COMPAT_OUTPUT=$OUTPUT_DIRECTORY
python3 -c '
import json
import os
import platform
import subprocess

def capture(*command):
    return subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT).stdout.strip()

document = {
    "timestamp_utc": os.environ["B0_COMPAT_TIMESTAMP"],
    "b0_identity": os.environ["B0_COMPAT_B0_ID"],
    "final_tree_identity": os.environ["B0_COMPAT_FINAL_ID"],
    "final_tree_dirty": os.environ["B0_COMPAT_DIRTY"] == "true",
    "network_policy": "offline; Maven invoked with -o",
    "java_version": capture("java", "-version"),
    "maven_version": capture("mvn", "-version"),
    "uname": platform.uname()._asdict(),
    "filesystem": capture("findmnt", "-T", os.environ["B0_COMPAT_OUTPUT"],
                          "-o", "SOURCE,FSTYPE,OPTIONS", "-n"),
}
with open(os.path.join(os.environ["B0_COMPAT_OUTPUT"], "environment.json"),
          "w", encoding="utf-8") as output:
    json.dump(document, output, indent=2, sort_keys=True)
    output.write("\n")
'

run_logged python3 "$SCRIPT_DIR/analyze_b0_compatibility.py" \
  --compatibility-csv "$COMPATIBILITY_CSV" \
  --fixtures-dir "$FIXTURES_DIRECTORY" \
  --b0-identity-file "$OUTPUT_DIRECTORY/b0-identity.txt" \
  --final-identity-file "$OUTPUT_DIRECTORY/final-tree-identity.txt" \
  --output-md "$OUTPUT_DIRECTORY/summary.md"

(
  cd "$OUTPUT_DIRECTORY"
  find . -type f ! -path './checksums.sha256' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum > checksums.sha256
)

echo "Frozen B0 compatibility evidence: $OUTPUT_DIRECTORY"
