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
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/** Immutable canonical identity and range descriptor for one CCDB-AS-1.0 segment. */
public final class SegmentDescriptor {

  public static final short VERSION_1 = 1;
  public static final byte SEGMENT_OBJECT_DOMAIN = 4;
  public static final int SERIALIZED_SIZE = 216;
  public static final int GCM_TAG_SIZE = 16;
  public static final int TIME_RANGE_PRESENT = 1;
  public static final int STREAM_ROLE_MASK = 0x30000000;
  public static final int STREAM_ROLE_DEFAULT = 0;
  public static final int STREAM_ROLE_TIME = 0x10000000;
  public static final int STREAM_ROLE_VALUE = 0x20000000;
  public static final int STREAM_ROLE_FRAMING = 0x30000000;

  /** The page stores independently compressed segments instead of one outer-compressed page. */
  public static final int SEGMENT_LOCAL_COMPRESSION_LAYOUT = 0x04000000;

  /** This segment plaintext is an {@link SegmentCompressionFrame}. */
  public static final int SEGMENT_PAYLOAD_COMPRESSED = 0x08000000;

  private static final int FILE_ID_SIZE = 16;
  private static final int COMMITMENT_SIZE = 32;
  private static final int DEPENDENCY_ID_SIZE = 16;

  private final int featureFlags;
  private final byte[] fileId;
  private final long fileEpoch;
  private final int manifestGeneration;
  private final int keyEpoch;
  private final int chunkGroupOrdinal;
  private final int chunkOrdinal;
  private final int pageOrdinal;
  private final int columnOrdinal;
  private final byte[] measurementIdentityCommitment;
  private final int encodingId;
  private final int dataTypeId;
  private final int compressionId;
  private final SegmentKind segmentKind;
  private final int segmentOrdinal;
  private final long logicalStart;
  private final int logicalCount;
  private final int selectionFlags;
  private final long timeMin;
  private final long timeMax;
  private final long ciphertextOffset;
  private final int ciphertextLength;
  private final int plaintextLength;
  private final byte[] dependencyId;
  private final int dependencyVersion;
  private final byte[] dependencyRoot;
  private final long nonceCounter;
  private final int codecParameter0;
  private final int codecParameter1;

  private SegmentDescriptor(Builder builder) {
    featureFlags = builder.featureFlags;
    fileId = exactCopy(builder.fileId, FILE_ID_SIZE);
    fileEpoch = builder.fileEpoch;
    manifestGeneration = builder.manifestGeneration;
    keyEpoch = builder.keyEpoch;
    chunkGroupOrdinal = builder.chunkGroupOrdinal;
    chunkOrdinal = builder.chunkOrdinal;
    pageOrdinal = builder.pageOrdinal;
    columnOrdinal = builder.columnOrdinal;
    measurementIdentityCommitment =
        exactCopy(builder.measurementIdentityCommitment, COMMITMENT_SIZE);
    encodingId = unsignedShort(builder.encodingId);
    dataTypeId = unsignedShort(builder.dataTypeId);
    compressionId = unsignedShort(builder.compressionId);
    segmentKind = Objects.requireNonNull(builder.segmentKind, "segmentKind");
    segmentOrdinal = builder.segmentOrdinal;
    logicalStart = builder.logicalStart;
    logicalCount = builder.logicalCount;
    selectionFlags = builder.selectionFlags;
    timeMin = builder.timeMin;
    timeMax = builder.timeMax;
    ciphertextOffset = builder.ciphertextOffset;
    ciphertextLength = builder.ciphertextLength;
    plaintextLength = builder.plaintextLength;
    dependencyId = exactCopy(builder.dependencyId, DEPENDENCY_ID_SIZE);
    dependencyVersion = builder.dependencyVersion;
    dependencyRoot = exactCopy(builder.dependencyRoot, COMMITMENT_SIZE);
    nonceCounter = builder.nonceCounter;
    codecParameter0 = builder.codecParameter0;
    codecParameter1 = builder.codecParameter1;
    validate();
  }

  public static Builder builder() {
    return new Builder();
  }

  public Builder toBuilder() {
    return new Builder(this);
  }

  public byte[] serialize() {
    ByteBuffer output = ByteBuffer.allocate(SERIALIZED_SIZE).order(ByteOrder.BIG_ENDIAN);
    serializeTo(output);
    return output.array();
  }

  void serializeTo(ByteBuffer output) {
    if (output == null || output.remaining() < SERIALIZED_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteOrder originalOrder = output.order();
    int start = output.position();
    output.order(ByteOrder.BIG_ENDIAN);
    output.putShort(VERSION_1);
    output.put(SEGMENT_OBJECT_DOMAIN);
    output.put(segmentKind.getId());
    output.putInt(featureFlags);
    output.put(fileId);
    output.putLong(fileEpoch);
    output.putInt(manifestGeneration);
    output.putInt(keyEpoch);
    output.putInt(chunkGroupOrdinal);
    output.putInt(chunkOrdinal);
    output.putInt(pageOrdinal);
    output.putInt(columnOrdinal);
    output.put(measurementIdentityCommitment);
    output.putShort((short) encodingId);
    output.putShort((short) dataTypeId);
    output.putShort((short) compressionId);
    output.putShort((short) 0);
    output.putInt(segmentOrdinal);
    output.putLong(logicalStart);
    output.putInt(logicalCount);
    output.putInt(selectionFlags);
    output.putLong(timeMin);
    output.putLong(timeMax);
    output.putLong(ciphertextOffset);
    output.putInt(ciphertextLength);
    output.putInt(plaintextLength);
    output.put(dependencyId);
    output.putInt(dependencyVersion);
    output.put(dependencyRoot);
    output.putLong(nonceCounter);
    output.putInt(codecParameter0);
    output.putInt(codecParameter1);
    if (output.position() != start + SERIALIZED_SIZE) {
      throw new IllegalStateException("Unexpected descriptor size");
    }
    output.order(originalOrder);
  }

  public static SegmentDescriptor deserialize(ByteBuffer source) {
    if (source.remaining() < SERIALIZED_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteOrder originalOrder = source.order();
    source.order(ByteOrder.BIG_ENDIAN);
    try {
      short version = source.getShort();
      byte objectDomain = source.get();
      SegmentKind kind = SegmentKind.fromId(source.get());
      if (version != VERSION_1 || objectDomain != SEGMENT_OBJECT_DOMAIN) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      Builder builder =
          builder()
              .segmentKind(kind)
              .featureFlags(source.getInt())
              .fileId(readBytes(source, FILE_ID_SIZE))
              .fileEpoch(source.getLong())
              .manifestGeneration(source.getInt())
              .keyEpoch(source.getInt())
              .chunkGroupOrdinal(source.getInt())
              .chunkOrdinal(source.getInt())
              .pageOrdinal(source.getInt())
              .columnOrdinal(source.getInt())
              .measurementIdentityCommitment(readBytes(source, COMMITMENT_SIZE))
              .encodingId(Short.toUnsignedInt(source.getShort()))
              .dataTypeId(Short.toUnsignedInt(source.getShort()))
              .compressionId(Short.toUnsignedInt(source.getShort()));
      if (source.getShort() != 0) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      return builder
          .segmentOrdinal(source.getInt())
          .logicalStart(source.getLong())
          .logicalCount(source.getInt())
          .selectionFlags(source.getInt())
          .timeRange(source.getLong(), source.getLong())
          .ciphertextOffset(source.getLong())
          .ciphertextLength(source.getInt())
          .plaintextLength(source.getInt())
          .dependencyId(readBytes(source, DEPENDENCY_ID_SIZE))
          .dependencyVersion(source.getInt())
          .dependencyRoot(readBytes(source, COMMITMENT_SIZE))
          .nonceCounter(source.getLong())
          .codecParameters(source.getInt(), source.getInt())
          .build();
    } finally {
      source.order(originalOrder);
    }
  }

  private void validate() {
    if (manifestGeneration <= 0
        || keyEpoch <= 0
        || chunkGroupOrdinal < 0
        || chunkOrdinal < 0
        || pageOrdinal < 0
        || columnOrdinal < 0
        || segmentOrdinal < 0
        || logicalStart < 0
        || logicalCount < 0
        || ciphertextOffset < 0
        || ciphertextLength < GCM_TAG_SIZE
        || plaintextLength < 0
        || nonceCounter <= 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    long logicalEnd = logicalStart + Integer.toUnsignedLong(logicalCount);
    if (logicalEnd < logicalStart) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    boolean hasTime = (selectionFlags & TIME_RANGE_PRESENT) != 0;
    if ((hasTime && timeMin > timeMax) || (!hasTime && (timeMin != 0 || timeMax != 0))) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
  }

  private static int unsignedShort(int value) {
    if ((value & 0xFFFF0000) != 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return value;
  }

  private static byte[] exactCopy(byte[] value, int expectedLength) {
    if (value == null || value.length != expectedLength) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return Arrays.copyOf(value, value.length);
  }

  private static byte[] readBytes(ByteBuffer source, int length) {
    byte[] value = new byte[length];
    source.get(value);
    return value;
  }

  public byte[] getFileId() {
    return Arrays.copyOf(fileId, fileId.length);
  }

  public long getFileEpoch() {
    return fileEpoch;
  }

  public int getManifestGeneration() {
    return manifestGeneration;
  }

  public int getKeyEpoch() {
    return keyEpoch;
  }

  public int getChunkGroupOrdinal() {
    return chunkGroupOrdinal;
  }

  public int getChunkOrdinal() {
    return chunkOrdinal;
  }

  public int getPageOrdinal() {
    return pageOrdinal;
  }

  public int getColumnOrdinal() {
    return columnOrdinal;
  }

  public byte[] getMeasurementIdentityCommitment() {
    return Arrays.copyOf(measurementIdentityCommitment, measurementIdentityCommitment.length);
  }

  public int getEncodingId() {
    return encodingId;
  }

  public int getDataTypeId() {
    return dataTypeId;
  }

  public int getCompressionId() {
    return compressionId;
  }

  public SegmentKind getSegmentKind() {
    return segmentKind;
  }

  public int getSegmentOrdinal() {
    return segmentOrdinal;
  }

  public long getLogicalStart() {
    return logicalStart;
  }

  public int getLogicalCount() {
    return logicalCount;
  }

  public int getFeatureFlags() {
    return featureFlags;
  }

  public int getSelectionFlags() {
    return selectionFlags;
  }

  public long getTimeMin() {
    return timeMin;
  }

  public long getTimeMax() {
    return timeMax;
  }

  public long getCiphertextOffset() {
    return ciphertextOffset;
  }

  public int getCiphertextLength() {
    return ciphertextLength;
  }

  public int getPlaintextLength() {
    return plaintextLength;
  }

  public byte[] getDependencyId() {
    return Arrays.copyOf(dependencyId, dependencyId.length);
  }

  public int getDependencyVersion() {
    return dependencyVersion;
  }

  public byte[] getDependencyRoot() {
    return Arrays.copyOf(dependencyRoot, dependencyRoot.length);
  }

  public long getNonceCounter() {
    return nonceCounter;
  }

  public int getCodecParameter0() {
    return codecParameter0;
  }

  public int getCodecParameter1() {
    return codecParameter1;
  }

  /** Mutable construction helper; the built descriptor remains deeply immutable. */
  public static final class Builder {
    private int featureFlags;
    private byte[] fileId = new byte[FILE_ID_SIZE];
    private long fileEpoch;
    private int manifestGeneration;
    private int keyEpoch;
    private int chunkGroupOrdinal;
    private int chunkOrdinal;
    private int pageOrdinal;
    private int columnOrdinal;
    private byte[] measurementIdentityCommitment = new byte[COMMITMENT_SIZE];
    private int encodingId;
    private int dataTypeId;
    private int compressionId;
    private SegmentKind segmentKind;
    private int segmentOrdinal;
    private long logicalStart;
    private int logicalCount;
    private int selectionFlags;
    private long timeMin;
    private long timeMax;
    private long ciphertextOffset;
    private int ciphertextLength;
    private int plaintextLength;
    private byte[] dependencyId = new byte[DEPENDENCY_ID_SIZE];
    private int dependencyVersion;
    private byte[] dependencyRoot = new byte[COMMITMENT_SIZE];
    private long nonceCounter;
    private int codecParameter0;
    private int codecParameter1;

    private Builder() {}

    private Builder(SegmentDescriptor descriptor) {
      featureFlags = descriptor.featureFlags;
      fileId = descriptor.getFileId();
      fileEpoch = descriptor.fileEpoch;
      manifestGeneration = descriptor.manifestGeneration;
      keyEpoch = descriptor.keyEpoch;
      chunkGroupOrdinal = descriptor.chunkGroupOrdinal;
      chunkOrdinal = descriptor.chunkOrdinal;
      pageOrdinal = descriptor.pageOrdinal;
      columnOrdinal = descriptor.columnOrdinal;
      measurementIdentityCommitment = descriptor.getMeasurementIdentityCommitment();
      encodingId = descriptor.encodingId;
      dataTypeId = descriptor.dataTypeId;
      compressionId = descriptor.compressionId;
      segmentKind = descriptor.segmentKind;
      segmentOrdinal = descriptor.segmentOrdinal;
      logicalStart = descriptor.logicalStart;
      logicalCount = descriptor.logicalCount;
      selectionFlags = descriptor.selectionFlags;
      timeMin = descriptor.timeMin;
      timeMax = descriptor.timeMax;
      ciphertextOffset = descriptor.ciphertextOffset;
      ciphertextLength = descriptor.ciphertextLength;
      plaintextLength = descriptor.plaintextLength;
      dependencyId = descriptor.getDependencyId();
      dependencyVersion = descriptor.dependencyVersion;
      dependencyRoot = descriptor.getDependencyRoot();
      nonceCounter = descriptor.nonceCounter;
      codecParameter0 = descriptor.codecParameter0;
      codecParameter1 = descriptor.codecParameter1;
    }

    public Builder featureFlags(int value) {
      featureFlags = value;
      return this;
    }

    public Builder fileId(byte[] value) {
      fileId = value;
      return this;
    }

    public Builder fileEpoch(long value) {
      fileEpoch = value;
      return this;
    }

    public Builder manifestGeneration(int value) {
      manifestGeneration = value;
      return this;
    }

    public Builder keyEpoch(int value) {
      keyEpoch = value;
      return this;
    }

    public Builder chunkGroupOrdinal(int value) {
      chunkGroupOrdinal = value;
      return this;
    }

    public Builder chunkOrdinal(int value) {
      chunkOrdinal = value;
      return this;
    }

    public Builder pageOrdinal(int value) {
      pageOrdinal = value;
      return this;
    }

    public Builder columnOrdinal(int value) {
      columnOrdinal = value;
      return this;
    }

    public Builder measurementIdentityCommitment(byte[] value) {
      measurementIdentityCommitment = value;
      return this;
    }

    public Builder encodingId(int value) {
      encodingId = value;
      return this;
    }

    public Builder dataTypeId(int value) {
      dataTypeId = value;
      return this;
    }

    public Builder compressionId(int value) {
      compressionId = value;
      return this;
    }

    public Builder segmentKind(SegmentKind value) {
      segmentKind = value;
      return this;
    }

    public Builder segmentOrdinal(int value) {
      segmentOrdinal = value;
      return this;
    }

    public Builder logicalStart(long value) {
      logicalStart = value;
      return this;
    }

    public Builder logicalCount(int value) {
      logicalCount = value;
      return this;
    }

    public Builder selectionFlags(int value) {
      selectionFlags = value;
      return this;
    }

    public Builder timeRange(long minimum, long maximum) {
      timeMin = minimum;
      timeMax = maximum;
      return this;
    }

    public Builder ciphertextOffset(long value) {
      ciphertextOffset = value;
      return this;
    }

    public Builder ciphertextLength(int value) {
      ciphertextLength = value;
      return this;
    }

    public Builder plaintextLength(int value) {
      plaintextLength = value;
      return this;
    }

    public Builder dependencyId(byte[] value) {
      dependencyId = value;
      return this;
    }

    public Builder dependencyVersion(int value) {
      dependencyVersion = value;
      return this;
    }

    public Builder dependencyRoot(byte[] value) {
      dependencyRoot = value;
      return this;
    }

    public Builder nonceCounter(long value) {
      nonceCounter = value;
      return this;
    }

    public Builder codecParameters(int first, int second) {
      codecParameter0 = first;
      codecParameter1 = second;
      return this;
    }

    public SegmentDescriptor build() {
      return new SegmentDescriptor(this);
    }
  }
}
