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

import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentKind;

import java.nio.ByteBuffer;
import java.util.Arrays;

/** One exact, immutable encoded-plaintext slice at a natural encoding boundary. */
public final class PlaintextSegmentSpec {

  private final SegmentKind kind;
  private final byte[] plaintext;
  private final long logicalStart;
  private final int logicalCount;
  private final boolean hasTimeRange;
  private final long timeMin;
  private final long timeMax;
  private final int codecParameter0;
  private final int codecParameter1;
  private final SegmentDependency dependency;
  private final int featureFlags;
  private final int encodingId;
  private final int dataTypeId;

  public PlaintextSegmentSpec(
      SegmentKind kind,
      ByteBuffer plaintext,
      long logicalStart,
      int logicalCount,
      boolean hasTimeRange,
      long timeMin,
      long timeMax,
      int codecParameter0,
      int codecParameter1,
      SegmentDependency dependency) {
    this(
        kind,
        plaintext,
        logicalStart,
        logicalCount,
        hasTimeRange,
        timeMin,
        timeMax,
        codecParameter0,
        codecParameter1,
        dependency,
        0,
        -1,
        -1);
  }

  public PlaintextSegmentSpec(
      SegmentKind kind,
      ByteBuffer plaintext,
      long logicalStart,
      int logicalCount,
      boolean hasTimeRange,
      long timeMin,
      long timeMax,
      int codecParameter0,
      int codecParameter1,
      SegmentDependency dependency,
      int featureFlags,
      int encodingId,
      int dataTypeId) {
    if (kind == null
        || plaintext == null
        || logicalStart < 0
        || logicalCount < 0
        || (hasTimeRange && timeMin > timeMax)
        || (!hasTimeRange && (timeMin != 0 || timeMax != 0))
        || encodingId < -1
        || encodingId > 0xFFFF
        || dataTypeId < -1
        || dataTypeId > 0xFFFF) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.kind = kind;
    this.plaintext = new byte[plaintext.remaining()];
    plaintext.duplicate().get(this.plaintext);
    this.logicalStart = logicalStart;
    this.logicalCount = logicalCount;
    this.hasTimeRange = hasTimeRange;
    this.timeMin = timeMin;
    this.timeMax = timeMax;
    this.codecParameter0 = codecParameter0;
    this.codecParameter1 = codecParameter1;
    this.dependency = dependency;
    this.featureFlags = featureFlags;
    this.encodingId = encodingId;
    this.dataTypeId = dataTypeId;
  }

  public SegmentKind getKind() {
    return kind;
  }

  public ByteBuffer getPlaintext() {
    return ByteBuffer.wrap(plaintext).asReadOnlyBuffer();
  }

  public byte[] copyPlaintext() {
    return Arrays.copyOf(plaintext, plaintext.length);
  }

  public long getLogicalStart() {
    return logicalStart;
  }

  public int getLogicalCount() {
    return logicalCount;
  }

  public boolean hasTimeRange() {
    return hasTimeRange;
  }

  public long getTimeMin() {
    return timeMin;
  }

  public long getTimeMax() {
    return timeMax;
  }

  public int getCodecParameter0() {
    return codecParameter0;
  }

  public int getCodecParameter1() {
    return codecParameter1;
  }

  public SegmentDependency getDependency() {
    return dependency;
  }

  public int getFeatureFlags() {
    return featureFlags;
  }

  public int getEncodingId() {
    return encodingId;
  }

  public int getDataTypeId() {
    return dataTypeId;
  }
}
