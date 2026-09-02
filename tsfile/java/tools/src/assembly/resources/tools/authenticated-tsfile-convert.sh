#!/bin/bash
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

if [ -z "${TSFILE_HOME}" ]; then
    TSFILE_HOME="$(cd "$(dirname "$0")/.."; pwd)"
    export TSFILE_HOME
fi

if [ -n "${JAVA_HOME}" ]; then
    JAVA="${JAVA_HOME}/bin/java"
else
    JAVA=java
fi

if [ ! -x "$(command -v "${JAVA}" 2>/dev/null)" ]; then
    echo "Unable to find java executable. Check JAVA_HOME and PATH." >&2
    exit 1
fi

exec "${JAVA}" \
    -DTSFILE_HOME="${TSFILE_HOME}" \
    -Dlogback.configurationFile="${TSFILE_HOME}/conf/logback-cvs2tsfile.xml" \
    -cp "${TSFILE_HOME}/lib/*" \
    org.apache.tsfile.tools.AuthenticatedTsFileConvertTool \
    "$@"
