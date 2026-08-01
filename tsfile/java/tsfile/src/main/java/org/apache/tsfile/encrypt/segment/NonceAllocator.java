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

/** In-memory view of one already-persisted epoch counter reservation. */
public final class NonceAllocator {

  private final int keyEpoch;
  private final int nonceDomain;
  private final long limit;
  private long next;
  private boolean exhausted;

  public NonceAllocator(int keyEpoch, int nonceDomain, long firstCounter, long limit) {
    if (keyEpoch <= 0 || firstCounter <= 0 || limit < firstCounter) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.keyEpoch = keyEpoch;
    this.nonceDomain = nonceDomain;
    this.next = firstCounter;
    this.limit = limit;
  }

  public synchronized long allocate() {
    if (exhausted || next > limit) {
      throw new SecureFormatException(SecureFormatError.NONCE_EXHAUSTED);
    }
    long allocated = next;
    if (next == limit) {
      exhausted = true;
    } else {
      next++;
    }
    return allocated;
  }

  public int getKeyEpoch() {
    return keyEpoch;
  }

  public int getNonceDomain() {
    return nonceDomain;
  }

  public long getLimit() {
    return limit;
  }
}
