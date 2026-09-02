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
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("verify_same_version_config.py")
SPEC = importlib.util.spec_from_file_location("verify_same_version_config", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def test_parse_properties_ignores_comments(tmp_path):
    properties = tmp_path / "iotdb-system.properties"
    properties.write_text("# comment\na = 1\nb: two\n", encoding="utf-8")
    assert MODULE.parse_properties(properties) == {"a": "1", "b": "two"}


def test_parse_properties_rejects_duplicate(tmp_path):
    properties = tmp_path / "iotdb-system.properties"
    properties.write_text("a=1\na=2\n", encoding="utf-8")
    try:
        MODULE.parse_properties(properties)
    except ValueError as error:
        assert "Duplicate property" in str(error)
    else:
        raise AssertionError("duplicate property was accepted")


def test_ports_and_identity_are_the_only_allowed_differences():
    assert "dn_rpc_port" in MODULE.ALLOWED_PROPERTY_DIFFERENCES
    assert "cluster_name" in MODULE.ALLOWED_PROPERTY_DIFFERENCES
    assert "query_thread_count" not in MODULE.ALLOWED_PROPERTY_DIFFERENCES
    assert "sort_buffer_size_in_bytes" not in MODULE.ALLOWED_PROPERTY_DIFFERENCES
