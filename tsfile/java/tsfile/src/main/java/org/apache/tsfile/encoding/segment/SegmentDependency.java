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

package org.apache.tsfile.encoding.segment;

import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentHashes;
import org.apache.tsfile.encrypt.segment.SegmentKind;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/** Immutable reference to one earlier authenticated encoding dependency. */
public final class SegmentDependency {

  private static final byte[] ID_DOMAIN =
      "CCDB-AS-1.0/DEPENDENCY-ID\0".getBytes(StandardCharsets.US_ASCII);
  private static final int VERSION_1 = 1;

  private final DirectoryDependency directoryRecord;

  private SegmentDependency(DirectoryDependency directoryRecord) {
    this.directoryRecord = directoryRecord;
  }

  public static SegmentDependency forProducer(
      PageIdentity identity,
      SegmentKind producerKind,
      int producerOrdinal,
      ByteBuffer producerPlaintext) {
    if (identity == null
        || producerKind == null
        || producerOrdinal < 0
        || producerPlaintext == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    byte[] root = SegmentHashes.sha256(producerPlaintext.duplicate());
    byte[] id = dependencyId(identity, producerKind, producerOrdinal, root);
    return new SegmentDependency(new DirectoryDependency(producerKind, id, VERSION_1, root));
  }

  public DirectoryDependency getDirectoryRecord() {
    return directoryRecord;
  }

  private static byte[] dependencyId(
      PageIdentity identity, SegmentKind kind, int ordinal, byte[] root) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      digest.update(ID_DOMAIN);
      digest.update(identity.serialize());
      digest.update(kind.getId());
      digest.update(
          ByteBuffer.allocate(Integer.BYTES).order(ByteOrder.BIG_ENDIAN).putInt(ordinal).array());
      digest.update(root);
      return Arrays.copyOf(digest.digest(), 16);
    } catch (NoSuchAlgorithmException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    }
  }
}
