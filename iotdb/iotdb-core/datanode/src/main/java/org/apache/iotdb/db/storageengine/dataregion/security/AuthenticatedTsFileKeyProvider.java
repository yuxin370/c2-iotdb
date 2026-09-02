/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.iotdb.db.storageengine.dataregion.security;

import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Optional;

/** Resolves process-owned authenticated TsFile key material without exposing it to query code. */
public interface AuthenticatedTsFileKeyProvider {

  enum Access {
    READ,
    WRITE_NEW
  }

  /** Returns empty when this provider deliberately leaves the file on the normal TsFile path. */
  Optional<AuthenticatedTsFileConfig> resolve(Path file, Access access) throws IOException;
}
