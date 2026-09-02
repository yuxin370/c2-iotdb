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

/** Central policy for excluding confidential experiment reads from the shared chunk cache. */
public final class ConfidentialChunkCachePolicy {

  public static final String BYPASS_ENV = "IOTDB_CONFIDENTIAL_CHUNK_CACHE_BYPASS";

  private static final boolean CONFIGURED_BYPASS = Boolean.parseBoolean(System.getenv(BYPASS_ENV));

  private ConfidentialChunkCachePolicy() {}

  /** Authenticated chunks and explicitly aligned plain diagnostics must not enter the cache. */
  public static boolean shouldBypass(boolean authenticatedFile) {
    return shouldBypass(authenticatedFile, CONFIGURED_BYPASS);
  }

  static boolean shouldBypass(boolean authenticatedFile, boolean configuredBypass) {
    return authenticatedFile || configuredBypass;
  }

  public static boolean isConfiguredBypass() {
    return CONFIGURED_BYPASS;
  }
}
