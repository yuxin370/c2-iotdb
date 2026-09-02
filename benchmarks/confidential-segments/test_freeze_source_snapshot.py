# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import importlib.util
from pathlib import Path, PurePosixPath


MODULE_PATH = Path(__file__).with_name("freeze_source_snapshot.py")
SPEC = importlib.util.spec_from_file_location("freeze_source_snapshot", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def test_untracked_source_is_included():
    assert MODULE.exclusion_reason(
        PurePosixPath("benchmarks/new_runner.py"), tracked=False
    ) is None


def test_generated_and_secret_paths_are_excluded():
    assert (
        MODULE.exclusion_reason(PurePosixPath("iotdb/target/classes/X.class"), tracked=True)
        == "generated_or_runtime_directory"
    )
    assert (
        MODULE.exclusion_reason(PurePosixPath("workspace/secrets/master.hex"), tracked=False)
        == "secret_directory"
    )


def test_tracked_source_is_not_filtered_by_suffix():
    assert MODULE.exclusion_reason(PurePosixPath("NOTICE.bin"), tracked=True) is None


def test_gitlink_record_uses_object_id_without_hashing_directory():
    assert MODULE.file_record(
        PurePosixPath("iotdb/iotdb-client/client-go"), "tracked", "012345"
    ) == {
        "path": "iotdb/iotdb-client/client-go",
        "category": "gitlink",
        "gitlink_object_id": "012345",
    }
