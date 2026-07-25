#!/usr/bin/env bash

set -euo pipefail

readonly EXPECTED_BASELINE="62a8a75e5635689959e40aa9d3ffd827fb170acf"
readonly EXPECTED_IOTDB_TREE="8557d537ccbd1db3030943dab7e26ace0a75d4b7"
readonly EXPECTED_TSFILE_TREE="e586038c8b25e8d7b9e3b3fe2f0dc5961d4e6dae"

repo_root="$(git rev-parse --show-toplevel)"
cd "${repo_root}"

check_equal() {
  local label="$1"
  local expected="$2"
  local actual="$3"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "FAIL: ${label}: expected ${expected}, got ${actual}" >&2
    exit 1
  fi
  echo "OK: ${label}: ${actual}"
}

baseline_commit="$(git rev-parse upstream-baseline^{commit})"
check_equal "upstream-baseline commit" "${EXPECTED_BASELINE}" "${baseline_commit}"

baseline_with_parents="$(git rev-list --parents --max-count=1 "${EXPECTED_BASELINE}")"
check_equal "baseline is a root commit" "${EXPECTED_BASELINE}" "${baseline_with_parents}"

iotdb_tree="$(git rev-parse upstream-baseline:iotdb)"
check_equal "IoTDB baseline tree" "${EXPECTED_IOTDB_TREE}" "${iotdb_tree}"

tsfile_tree="$(git rev-parse upstream-baseline:tsfile)"
check_equal "TsFile baseline tree" "${EXPECTED_TSFILE_TREE}" "${tsfile_tree}"

git merge-base --is-ancestor "${EXPECTED_BASELINE}" HEAD
echo "OK: HEAD descends from upstream-baseline"

nested_git="$(find iotdb tsfile -name .git -print -quit)"
if [[ -n "${nested_git}" ]]; then
  echo "FAIL: nested Git repository found at ${nested_git}" >&2
  exit 1
fi
echo "OK: no nested Git repositories"

git diff --check upstream-baseline..HEAD
echo "OK: optimization diff has no whitespace errors"

git diff --check
echo "OK: working-tree diff has no whitespace errors"

git fsck --strict --no-dangling
echo "OK: Git object database is valid"
