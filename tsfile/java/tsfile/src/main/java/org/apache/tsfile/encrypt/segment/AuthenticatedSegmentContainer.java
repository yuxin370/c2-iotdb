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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A directory-authenticated page with query-scoped, authenticated segment frames.
 *
 * <p>Normal full-page opens populate every frame. Selective readers first authenticate the
 * directory and then install only the frames required by a dependency-closed query plan. Keeping
 * sparse frame ownership here lets the encoding/query layer stay independent from TsFile I/O.
 */
public final class AuthenticatedSegmentContainer {

  private final LeakageMode leakageMode;
  private final int directoryKeyEpoch;
  private final long directoryNonceCounter;
  private final SegmentDirectory directory;
  private final EncryptedSegment[] segments;
  private final ByteBuffer authenticatedDirectoryRecord;
  private int loadedSegmentCount;

  AuthenticatedSegmentContainer(
      LeakageMode leakageMode,
      int directoryKeyEpoch,
      long directoryNonceCounter,
      SegmentDirectory directory,
      List<EncryptedSegment> segments,
      ByteBuffer authenticatedDirectoryRecord) {
    this.leakageMode = leakageMode;
    this.directoryKeyEpoch = directoryKeyEpoch;
    this.directoryNonceCounter = directoryNonceCounter;
    this.directory = directory;
    this.segments = new EncryptedSegment[directory.getEntries().size()];
    installSegments(segments);
    this.authenticatedDirectoryRecord = authenticatedDirectoryRecord.slice().asReadOnlyBuffer();
  }

  AuthenticatedSegmentContainer(
      LeakageMode leakageMode,
      int directoryKeyEpoch,
      long directoryNonceCounter,
      SegmentDirectory directory,
      ByteBuffer authenticatedDirectoryRecord) {
    this.leakageMode = leakageMode;
    this.directoryKeyEpoch = directoryKeyEpoch;
    this.directoryNonceCounter = directoryNonceCounter;
    this.directory = directory;
    this.segments = new EncryptedSegment[directory.getEntries().size()];
    this.authenticatedDirectoryRecord = authenticatedDirectoryRecord.slice().asReadOnlyBuffer();
  }

  public LeakageMode getLeakageMode() {
    return leakageMode;
  }

  public int getDirectoryKeyEpoch() {
    return directoryKeyEpoch;
  }

  public long getDirectoryNonceCounter() {
    return directoryNonceCounter;
  }

  public SegmentDirectory getDirectory() {
    return directory;
  }

  /** Returns every frame for full-page inspection and compatibility reconstruction. */
  public synchronized List<EncryptedSegment> getSegments() {
    if (loadedSegmentCount != segments.length) {
      throw new IllegalStateException();
    }
    List<EncryptedSegment> result = new ArrayList<>(segments.length);
    Collections.addAll(result, segments);
    return Collections.unmodifiableList(result);
  }

  /** Returns one already authenticated frame selected by its directory ordinal. */
  public synchronized EncryptedSegment getSegment(int ordinal) {
    if (ordinal < 0 || ordinal >= segments.length || segments[ordinal] == null) {
      throw new IllegalStateException();
    }
    return segments[ordinal];
  }

  public synchronized boolean hasSegment(int ordinal) {
    return ordinal >= 0 && ordinal < segments.length && segments[ordinal] != null;
  }

  public synchronized boolean hasAllSegments() {
    return loadedSegmentCount == segments.length;
  }

  public synchronized int getLoadedSegmentCount() {
    return loadedSegmentCount;
  }

  synchronized void installSegments(List<EncryptedSegment> loaded) {
    if (loaded == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    for (EncryptedSegment segment : loaded) {
      if (segment == null) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      int ordinal = segment.getDescriptor().getSegmentOrdinal();
      if (ordinal < 0 || ordinal >= segments.length) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      EncryptedSegment existing = segments[ordinal];
      if (existing == null) {
        segments[ordinal] = segment;
        loadedSegmentCount++;
      } else if (existing != segment) {
        throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
      }
    }
  }

  /** Exact ASC1 header, stored-directory bytes and tag committed by the file manifest. */
  public ByteBuffer getAuthenticatedDirectoryRecord() {
    return authenticatedDirectoryRecord.asReadOnlyBuffer();
  }
}
