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
import java.security.MessageDigest;

/** Immutable reference to one earlier authenticated encoding dependency. */
public final class SegmentDependency {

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
    return new SegmentDependency(
        DirectoryDependency.forProducer(identity, producerKind, producerOrdinal, root));
  }

  public DirectoryDependency getDirectoryRecord() {
    return directoryRecord;
  }

  public static boolean matchesProducer(
      PageIdentity identity,
      org.apache.tsfile.encrypt.segment.SegmentDescriptor descriptor,
      DirectoryDependency dependency,
      byte[] plaintextRoot) {
    return identity != null
        && descriptor != null
        && matchesProducer(
            identity,
            descriptor.getSegmentKind(),
            descriptor.getSegmentOrdinal(),
            dependency,
            plaintextRoot);
  }

  public static boolean matchesProducer(
      PageIdentity identity,
      SegmentKind producerKind,
      int producerOrdinal,
      DirectoryDependency dependency,
      byte[] plaintextRoot) {
    return identity != null
        && producerKind != null
        && producerOrdinal >= 0
        && dependency != null
        && plaintextRoot != null
        && producerKind == dependency.getKind()
        && MessageDigest.isEqual(dependency.getRoot(), plaintextRoot)
        && MessageDigest.isEqual(
            dependency.getId(),
            DirectoryDependency.deriveId(identity, producerKind, producerOrdinal, plaintextRoot));
  }
}
