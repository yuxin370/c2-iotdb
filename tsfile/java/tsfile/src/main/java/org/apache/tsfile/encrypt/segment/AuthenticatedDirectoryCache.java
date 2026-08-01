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
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/** Bounded per-crypto-context cache keyed by identity and exact authenticated directory record. */
final class AuthenticatedDirectoryCache {

  private final int maximumEntries;
  private final LinkedHashMap<Key, SegmentDirectory> entries;

  AuthenticatedDirectoryCache(int maximumEntries) {
    if (maximumEntries <= 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.maximumEntries = maximumEntries;
    entries = new LinkedHashMap<>(16, 0.75f, true);
  }

  synchronized SegmentDirectory get(PageIdentity identity, ByteBuffer authenticatedRecord) {
    return entries.get(new Key(identity, authenticatedRecord));
  }

  synchronized void put(
      PageIdentity identity, ByteBuffer authenticatedRecord, SegmentDirectory directory) {
    if (identity == null || authenticatedRecord == null || directory == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    entries.put(new Key(identity, authenticatedRecord), directory);
    while (entries.size() > maximumEntries) {
      Map.Entry<Key, SegmentDirectory> eldest = entries.entrySet().iterator().next();
      entries.remove(eldest.getKey());
    }
  }

  private static final class Key {
    private final byte[] identity;
    private final byte[] recordHash;
    private final int hashCode;

    private Key(PageIdentity identity, ByteBuffer authenticatedRecord) {
      if (identity == null || authenticatedRecord == null) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      this.identity = identity.serialize();
      recordHash = SegmentHashes.sha256(authenticatedRecord);
      hashCode = 31 * Arrays.hashCode(this.identity) + Arrays.hashCode(recordHash);
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Key)) {
        return false;
      }
      Key that = (Key) other;
      return MessageDigest.isEqual(identity, that.identity)
          && MessageDigest.isEqual(recordHash, that.recordHash);
    }

    @Override
    public int hashCode() {
      return hashCode;
    }
  }
}
