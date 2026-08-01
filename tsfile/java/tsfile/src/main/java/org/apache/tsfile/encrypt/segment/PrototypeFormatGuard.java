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

package org.apache.tsfile.encrypt.segment;

import java.nio.ByteBuffer;

/** Production dispatch guard for the superseded AGCM/PGCM prototype byte layouts. */
public final class PrototypeFormatGuard {

  public static final String MIGRATION_PROPERTY = "tsfile.confidential.prototype.migration.enabled";
  private static final int AGCM_MAGIC = 0x4147434D;
  private static final int PGCM_MAGIC = 0x5047434D;

  private PrototypeFormatGuard() {}

  public static boolean isMigrationEnabled() {
    return Boolean.getBoolean(MIGRATION_PROPERTY);
  }

  public static void requireMigrationMode() {
    if (!isMigrationEnabled()) {
      throw new SecureFormatException(SecureFormatError.PROTOTYPE_FORMAT_UNSUPPORTED);
    }
  }

  public static void rejectProductionPrototype(ByteBuffer source) {
    if (source != null && source.remaining() >= Integer.BYTES) {
      int magic = source.getInt(source.position());
      if (magic == PGCM_MAGIC || (magic == AGCM_MAGIC && !isMigrationEnabled())) {
        throw new SecureFormatException(SecureFormatError.PROTOTYPE_FORMAT_UNSUPPORTED);
      }
    }
  }
}
