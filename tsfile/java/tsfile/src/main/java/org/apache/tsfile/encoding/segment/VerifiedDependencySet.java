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
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentHashes;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.read.common.block.column.BinaryColumn;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Deeply owned verified dependency plaintext, indexed by authenticated dependency records. */
public final class VerifiedDependencySet implements AutoCloseable {

  private final List<Record> records = new ArrayList<>();
  private boolean closed;

  public synchronized void add(DirectoryDependency dependency, VerifiedCompressedSegment producer) {
    ensureOpen();
    if (dependency == null || producer == null) {
      dependencyFailed();
    }
    SegmentDescriptor descriptor = producer.getDescriptor();
    verifyRequiredDependency(descriptor);
    ByteBuffer plaintext = producer.getPlaintext();
    byte[] value = new byte[plaintext.remaining()];
    plaintext.get(value);
    if (descriptor.getSegmentKind() != dependency.getKind()
        || !MessageDigest.isEqual(
            dependency.getRoot(), SegmentHashes.sha256(ByteBuffer.wrap(value)))) {
      Arrays.fill(value, (byte) 0);
      dependencyFailed();
    }
    for (Record record : records) {
      if (MessageDigest.isEqual(record.dependency.getId(), dependency.getId())) {
        Arrays.fill(value, (byte) 0);
        dependencyFailed();
      }
    }
    records.add(new Record(dependency, value));
  }

  public synchronized ByteBuffer require(SegmentDescriptor consumer) {
    ensureOpen();
    Record record = find(consumer);
    if (record == null) {
      dependencyFailed();
    }
    return ByteBuffer.wrap(record.plaintext).asReadOnlyBuffer();
  }

  public synchronized void verifyRequiredDependency(SegmentDescriptor consumer) {
    ensureOpen();
    if (!hasDependency(consumer)) {
      return;
    }
    if (find(consumer) == null) {
      dependencyFailed();
    }
  }

  /** Returns the unique verified producer of a kind from a transitive dependency closure. */
  public synchronized ByteBuffer requireKind(SegmentKind kind) {
    return ByteBuffer.wrap(requireRecord(kind).plaintext).asReadOnlyBuffer();
  }

  /** Page-local parsed dictionary, shared only after validating the unique producer. */
  synchronized BinaryColumn requireDictionary() {
    Record record = requireRecord(SegmentKind.DICT_VALUES);
    if (record.dictionary == null) {
      record.dictionary =
          DictionarySegmentAdapter.readVerifiedDictionary(ByteBuffer.wrap(record.plaintext));
    }
    return record.dictionary;
  }

  private Record requireRecord(SegmentKind kind) {
    ensureOpen();
    if (kind == null) {
      dependencyFailed();
    }
    Record match = null;
    for (Record record : records) {
      if (record.dependency.getKind() == kind) {
        if (match != null) {
          dependencyFailed();
        }
        match = record;
      }
    }
    if (match == null) {
      dependencyFailed();
    }
    return match;
  }

  public synchronized boolean containsKind(SegmentKind kind) {
    ensureOpen();
    if (kind == null) {
      dependencyFailed();
    }
    boolean found = false;
    for (Record record : records) {
      if (record.dependency.getKind() == kind) {
        if (found) {
          dependencyFailed();
        }
        found = true;
      }
    }
    return found;
  }

  private Record find(SegmentDescriptor consumer) {
    for (Record record : records) {
      DirectoryDependency dependency = record.dependency;
      if (dependency.getVersion() == consumer.getDependencyVersion()
          && MessageDigest.isEqual(dependency.getId(), consumer.getDependencyId())
          && MessageDigest.isEqual(dependency.getRoot(), consumer.getDependencyRoot())) {
        return record;
      }
    }
    return null;
  }

  private static boolean hasDependency(SegmentDescriptor descriptor) {
    int aggregate = descriptor.getDependencyVersion();
    for (byte value : descriptor.getDependencyId()) {
      aggregate |= value;
    }
    for (byte value : descriptor.getDependencyRoot()) {
      aggregate |= value;
    }
    return aggregate != 0;
  }

  @Override
  public synchronized void close() {
    if (!closed) {
      for (Record record : records) {
        Arrays.fill(record.plaintext, (byte) 0);
      }
      records.clear();
      closed = true;
    }
  }

  private void ensureOpen() {
    if (closed) {
      throw new IllegalStateException("Verified dependency set is closed");
    }
  }

  private static void dependencyFailed() {
    throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
  }

  private static final class Record {
    private final DirectoryDependency dependency;
    private final byte[] plaintext;
    private BinaryColumn dictionary;

    private Record(DirectoryDependency dependency, byte[] plaintext) {
      this.dependency = dependency;
      this.plaintext = plaintext;
    }
  }
}
