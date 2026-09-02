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

package org.apache.tsfile.read;

/** Frozen read-path controls used by the paper's same-binary ablations. */
public final class CompressedDomainReadConfig {

  public static final String COMPRESSED_DOMAIN_ENABLED_PROPERTY =
      "tsfile.compressed_domain.enabled";
  public static final String LATE_DECOMPRESSION_ENABLED_PROPERTY =
      "tsfile.late_decompression.enabled";
  public static final String HINT_INDEX_ENABLED_PROPERTY = "tsfile.hint_index.enabled";

  private CompressedDomainReadConfig() {}

  public static boolean isCompressedDomainEnabled() {
    return booleanProperty(COMPRESSED_DOMAIN_ENABLED_PROPERTY, true);
  }

  public static boolean isLateDecompressionEnabled() {
    return booleanProperty(LATE_DECOMPRESSION_ENABLED_PROPERTY, true);
  }

  public static boolean isHintIndexEnabled() {
    return booleanProperty(HINT_INDEX_ENABLED_PROPERTY, true);
  }

  private static boolean booleanProperty(String name, boolean defaultValue) {
    String value = System.getProperty(name);
    if (value == null || value.isEmpty()) {
      return defaultValue;
    }
    if ("true".equalsIgnoreCase(value)) {
      return true;
    }
    if ("false".equalsIgnoreCase(value)) {
      return false;
    }
    throw new IllegalArgumentException(name + " must be true or false, actual: " + value);
  }
}
