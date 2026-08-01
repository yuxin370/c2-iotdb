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

NAB_COMMIT=ea702d75cc2258d9d7dd35ca8e5e2539d71f3140
EXPECTED_SHA256=92bf5b87fc7f9bba8ca0b7ec63ccaac8cb4a1371a258e8c29a10ae9c018d82a4
SOURCE_URL="https://raw.githubusercontent.com/numenta/NAB/$NAB_COMMIT/data/realKnownCause/machine_temperature_system_failure.csv"

if (( $# != 1 )); then
  echo "usage: $0 OUTPUT_CSV" >&2
  exit 2
fi

OUTPUT_CSV=$1
OUTPUT_PARENT=$(dirname "$OUTPUT_CSV")
mkdir -p "$OUTPUT_PARENT"

verify() {
  local candidate=$1
  local actual
  actual=$(sha256sum "$candidate" | awk '{print $1}')
  if [[ "$actual" != "$EXPECTED_SHA256" ]]; then
    echo "real sensor dataset SHA-256 mismatch: expected $EXPECTED_SHA256, got $actual" >&2
    return 1
  fi
  if [[ $(sed -n '1p' "$candidate") != "timestamp,value" ]]; then
    echo "real sensor dataset has an unexpected CSV header" >&2
    return 1
  fi
  if [[ $(wc -l < "$candidate") -ne 22696 ]]; then
    echo "real sensor dataset has an unexpected row count" >&2
    return 1
  fi
}

if [[ -f "$OUTPUT_CSV" ]]; then
  verify "$OUTPUT_CSV"
  exit 0
fi

TEMPORARY=$(mktemp "$OUTPUT_PARENT/.nab-machine-temperature.XXXXXX")
cleanup() {
  rm -f "$TEMPORARY"
}
trap cleanup EXIT

curl -fsSL --retry 3 "$SOURCE_URL" -o "$TEMPORARY"
verify "$TEMPORARY"
mv "$TEMPORARY" "$OUTPUT_CSV"
trap - EXIT
