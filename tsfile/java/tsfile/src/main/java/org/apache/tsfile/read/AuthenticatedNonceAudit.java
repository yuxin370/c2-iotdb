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

import java.util.Collections;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Secret-free audit of every persisted nonce use visible in a completed authenticated file. */
public final class AuthenticatedNonceAudit {

  public enum Purpose {
    HEADER,
    RESERVATION,
    SEGMENT,
    DIRECTORY,
    MANIFEST
  }

  private final Map<Purpose, Long> useCounts;
  private final int keyEpochCount;
  private final long duplicateCount;

  private AuthenticatedNonceAudit(
      Map<Purpose, Long> useCounts, int keyEpochCount, long duplicateCount) {
    this.useCounts = Collections.unmodifiableMap(new EnumMap<>(useCounts));
    this.keyEpochCount = keyEpochCount;
    this.duplicateCount = duplicateCount;
  }

  public long getUseCount(Purpose purpose) {
    return useCounts.getOrDefault(purpose, 0L);
  }

  public long getTotalUseCount() {
    long total = 0;
    for (long count : useCounts.values()) {
      total = Math.addExact(total, count);
    }
    return total;
  }

  public int getKeyEpochCount() {
    return keyEpochCount;
  }

  public long getDuplicateCount() {
    return duplicateCount;
  }

  public boolean isUnique() {
    return duplicateCount == 0;
  }

  static final class Builder {
    private final Map<Purpose, Long> useCounts = new EnumMap<>(Purpose.class);
    private final Set<Integer> keyEpochs = new HashSet<>();
    private final Set<NonceUse> uses = new HashSet<>();
    private long duplicateCount;

    void record(Purpose purpose, int keyEpoch, long nonceCounter) {
      if (purpose == null || keyEpoch <= 0 || nonceCounter < 0) {
        throw new IllegalArgumentException();
      }
      useCounts.merge(purpose, 1L, Math::addExact);
      keyEpochs.add(keyEpoch);
      if (!uses.add(new NonceUse(purpose, keyEpoch, nonceCounter))) {
        duplicateCount = Math.addExact(duplicateCount, 1);
      }
    }

    AuthenticatedNonceAudit build() {
      return new AuthenticatedNonceAudit(useCounts, keyEpochs.size(), duplicateCount);
    }
  }

  private static final class NonceUse {
    private final Purpose purpose;
    private final int keyEpoch;
    private final long nonceCounter;

    private NonceUse(Purpose purpose, int keyEpoch, long nonceCounter) {
      this.purpose = purpose;
      this.keyEpoch = keyEpoch;
      this.nonceCounter = nonceCounter;
    }

    @Override
    public boolean equals(Object other) {
      if (!(other instanceof NonceUse)) {
        return false;
      }
      NonceUse that = (NonceUse) other;
      return purpose == that.purpose
          && keyEpoch == that.keyEpoch
          && nonceCounter == that.nonceCounter;
    }

    @Override
    public int hashCode() {
      int result = purpose.hashCode();
      result = 31 * result + keyEpoch;
      result = 31 * result + Long.hashCode(nonceCounter);
      return result;
    }
  }
}
