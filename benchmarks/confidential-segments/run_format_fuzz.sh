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
TSFILE_MODULE="$TSFILE_ROOT/java/tsfile"
JAZZER_VERSION=0.30.0
TARGET_CLASS=org.apache.tsfile.encrypt.segment.AuthenticatedFormatFuzzTarget
RUNS=${CCDB_JAZZER_RUNS:-${1:-1000}}
CORPUS=${CCDB_JAZZER_CORPUS:-${2:-/tmp/ccdb-jazzer-smoke-corpus}}
DEPENDENCY_CLASSPATH="$TSFILE_MODULE/target/jazzer-dependency-classpath.txt"
FULL_CLASSPATH="$TSFILE_MODULE/target/jazzer-test-classpath.txt"

if [[ ! "$RUNS" =~ ^[1-9][0-9]*$ ]]; then
  echo "Jazzer run count must be a positive integer: $RUNS" >&2
  exit 2
fi

mkdir -p "$CORPUS"

mvn -f "$TSFILE_ROOT/pom.xml" -Pwith-java -pl java/tsfile -am \
  -DskipTests -Dxml-format.skip=true test-compile
mvn -f "$TSFILE_MODULE/pom.xml" -q dependency:build-classpath \
  -DincludeScope=test \
  "-Dmdep.outputFile=$DEPENDENCY_CLASSPATH"

mapfile -t CCDB_DEPENDENCY_LINES < "$DEPENDENCY_CLASSPATH"
if (( ${#CCDB_DEPENDENCY_LINES[@]} != 1 )) || [[ -z "${CCDB_DEPENDENCY_LINES[0]}" ]]; then
  echo "Expected exactly one non-empty Maven dependency classpath line" >&2
  exit 2
fi

CCDB_CLASSPATH_ENTRIES=(
  "$TSFILE_MODULE/target/test-classes"
  "$TSFILE_MODULE/target/classes"
  "$TSFILE_ROOT/java/common/target/classes"
)
IFS=: read -r -a CCDB_MAVEN_ENTRIES <<< "${CCDB_DEPENDENCY_LINES[0]}"
for entry in "${CCDB_MAVEN_ENTRIES[@]}"; do
  case "$entry" in
    */org/apache/tsfile/common/2.3.2-SNAPSHOT/common-2.3.2-SNAPSHOT.jar)
      # The reactor's current common/target/classes is already first on the classpath.
      ;;
    *)
      CCDB_CLASSPATH_ENTRIES+=("$entry")
      ;;
  esac
done

declare -A CCDB_SEEN_ENTRIES=()
CCDB_JAZZER_JARS=0
CCDB_JAZZER_API_JARS=0
for entry in "${CCDB_CLASSPATH_ENTRIES[@]}"; do
  if [[ ! -e "$entry" ]]; then
    echo "Missing classpath entry: $entry" >&2
    exit 2
  fi
  if [[ -n "${CCDB_SEEN_ENTRIES[$entry]:-}" ]]; then
    echo "Duplicate classpath entry: $entry" >&2
    exit 2
  fi
  CCDB_SEEN_ENTRIES[$entry]=1
  case "$entry" in
    */com/code-intelligence/jazzer/"$JAZZER_VERSION"/jazzer-"$JAZZER_VERSION".jar)
      CCDB_JAZZER_JARS=$((CCDB_JAZZER_JARS + 1))
      ;;
    */com/code-intelligence/jazzer-api/"$JAZZER_VERSION"/jazzer-api-"$JAZZER_VERSION".jar)
      CCDB_JAZZER_API_JARS=$((CCDB_JAZZER_API_JARS + 1))
      ;;
    */com/code-intelligence/jazzer/*/jazzer-*.jar|*/com/code-intelligence/jazzer-api/*/jazzer-api-*.jar)
      echo "Conflicting Jazzer version in classpath: $entry" >&2
      exit 2
      ;;
  esac
done
if (( CCDB_JAZZER_JARS != 1 || CCDB_JAZZER_API_JARS != 1 )); then
  echo "Expected one Jazzer and one Jazzer API $JAZZER_VERSION JAR" >&2
  exit 2
fi

CCDB_FUZZ_CP=$(IFS=:; echo "${CCDB_CLASSPATH_ENTRIES[*]}")
printf '%s\n' "$CCDB_FUZZ_CP" > "$FULL_CLASSPATH"

for class_name in \
  com.code_intelligence.jazzer.api.AutofuzzConstructionException \
  com.code_intelligence.jazzer.Jazzer \
  "$TARGET_CLASS"; do
  javap -classpath "$CCDB_FUZZ_CP" "$class_name" >/dev/null
  echo "CLASSPATH_OK $class_name"
done

echo "JAZZER_VERSION $JAZZER_VERSION"
echo "JAZZER_RUNS $RUNS"
echo "JAZZER_CORPUS $CORPUS"
echo "JAZZER_CLASSPATH_FILE $FULL_CLASSPATH"

java \
  --add-modules=jdk.attach \
  -XX:+EnableDynamicAgentLoading \
  -Djdk.attach.allowAttachSelf=true \
  -cp "$CCDB_FUZZ_CP" \
  com.code_intelligence.jazzer.Jazzer \
  "--target_class=$TARGET_CLASS" \
  '--instrumentation_includes=org.apache.tsfile.encrypt.segment.**' \
  "-runs=$RUNS" \
  -max_len=1048576 \
  -timeout=5 \
  "$CORPUS"
