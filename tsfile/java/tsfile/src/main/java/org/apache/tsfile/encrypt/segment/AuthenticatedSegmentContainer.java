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

/** A directory-authenticated page whose segment-frame digests have passed preflight. */
public final class AuthenticatedSegmentContainer {

  private final LeakageMode leakageMode;
  private final int directoryKeyEpoch;
  private final long directoryNonceCounter;
  private final SegmentDirectory directory;
  private final List<EncryptedSegment> segments;
  private final ByteBuffer authenticatedDirectoryRecord;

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
    this.segments = Collections.unmodifiableList(new ArrayList<>(segments));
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

  public List<EncryptedSegment> getSegments() {
    return segments;
  }

  /** Exact ASC1 header, stored-directory bytes and tag committed by the file manifest. */
  public ByteBuffer getAuthenticatedDirectoryRecord() {
    return authenticatedDirectoryRecord.asReadOnlyBuffer();
  }
}
