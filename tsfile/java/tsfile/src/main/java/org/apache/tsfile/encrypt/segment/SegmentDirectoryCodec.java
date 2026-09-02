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

import java.io.ByteArrayOutputStream;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;

/** Canonical compact encoding of {@link SegmentDirectory}. */
public final class SegmentDirectoryCodec {

  public static final int MAX_DIRECTORY_SIZE = 16 * 1024 * 1024;
  private static final short LEGACY_VERSION = 1;
  private static final short VERSION = 2;
  private static final int VERSION_MASK = 0xFF;
  private static final int COMMON_FIELDS_SHIFT = Byte.SIZE;
  private static final int COMMON_ENCODING = 1;
  private static final int COMMON_DATA_TYPE = 1 << 1;
  private static final int COMMON_COMPRESSION = 1 << 2;
  private static final int COMMON_FEATURE_FLAGS = 1 << 3;
  private static final int KNOWN_COMMON_FIELDS =
      COMMON_ENCODING | COMMON_DATA_TYPE | COMMON_COMPRESSION | COMMON_FEATURE_FLAGS;

  private SegmentDirectoryCodec() {}

  public static byte[] serialize(SegmentDirectory directory) {
    List<SegmentDirectory.Entry> entries = directory.getEntries();
    int commonKeyEpoch = entries.get(0).getDescriptor().getKeyEpoch();
    SegmentDescriptor first = entries.get(0).getDescriptor();
    int commonFields = KNOWN_COMMON_FIELDS;
    for (SegmentDirectory.Entry entry : entries) {
      SegmentDescriptor descriptor = entry.getDescriptor();
      if (descriptor.getKeyEpoch() != commonKeyEpoch) {
        return serializeLegacy(directory);
      }
      if (descriptor.getEncodingId() != first.getEncodingId()) {
        commonFields &= ~COMMON_ENCODING;
      }
      if (descriptor.getDataTypeId() != first.getDataTypeId()) {
        commonFields &= ~COMMON_DATA_TYPE;
      }
      if (descriptor.getCompressionId() != first.getCompressionId()) {
        commonFields &= ~COMMON_COMPRESSION;
      }
      if (descriptor.getFeatureFlags() != first.getFeatureFlags()) {
        commonFields &= ~COMMON_FEATURE_FLAGS;
      }
    }

    ByteArrayOutputStream output = new ByteArrayOutputStream();
    writeShort(output, VERSION | (commonFields << COMMON_FIELDS_SHIFT));
    CanonicalVarInt.writeUnsigned(output, commonKeyEpoch);
    if ((commonFields & COMMON_ENCODING) != 0) {
      CanonicalVarInt.writeUnsigned(output, first.getEncodingId());
    }
    if ((commonFields & COMMON_DATA_TYPE) != 0) {
      CanonicalVarInt.writeUnsigned(output, first.getDataTypeId());
    }
    if ((commonFields & COMMON_COMPRESSION) != 0) {
      CanonicalVarInt.writeUnsigned(output, first.getCompressionId());
    }
    if ((commonFields & COMMON_FEATURE_FLAGS) != 0) {
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(first.getFeatureFlags()));
    }
    CanonicalVarInt.writeUnsigned(output, directory.getLogicalStart());
    CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(directory.getLogicalCount()));
    CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(directory.getSelectionFlags()));
    boolean pageHasTime =
        (directory.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
    if (pageHasTime) {
      CanonicalVarInt.writeSigned(output, directory.getTimeMin());
      CanonicalVarInt.writeSigned(output, directory.getTimeMax());
    }

    List<DirectoryDependency> dependencies = directory.getDependencies();
    CanonicalVarInt.writeUnsigned(output, dependencies.size());
    for (DirectoryDependency dependency : dependencies) {
      output.write(dependency.getKind().getId());
      CanonicalVarInt.writeUnsigned(output, producerOrdinal(directory, dependency));
      CanonicalVarInt.writeUnsigned(output, dependency.getVersion());
      output.writeBytes(dependency.getRoot());
    }

    CanonicalVarInt.writeUnsigned(output, entries.size());
    long previousLogicalStart = 0;
    long previousTimeMin = 0;
    long previousTimeMax = 0;
    long previousNonceCounter = 0;
    for (SegmentDirectory.Entry entry : entries) {
      SegmentDescriptor descriptor = entry.getDescriptor();
      output.write(descriptor.getSegmentKind().getId());
      CanonicalVarInt.writeSigned(
          output, subtractExact(descriptor.getLogicalStart(), previousLogicalStart));
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(descriptor.getLogicalCount()));
      CanonicalVarInt.writeUnsigned(
          output, Integer.toUnsignedLong(descriptor.getPlaintextLength()));
      if ((commonFields & COMMON_ENCODING) == 0) {
        CanonicalVarInt.writeUnsigned(output, descriptor.getEncodingId());
      }
      if ((commonFields & COMMON_DATA_TYPE) == 0) {
        CanonicalVarInt.writeUnsigned(output, descriptor.getDataTypeId());
      }
      if ((commonFields & COMMON_COMPRESSION) == 0) {
        CanonicalVarInt.writeUnsigned(output, descriptor.getCompressionId());
      }
      if ((commonFields & COMMON_FEATURE_FLAGS) == 0) {
        CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(descriptor.getFeatureFlags()));
      }
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(descriptor.getSelectionFlags()));
      CanonicalVarInt.writeUnsigned(output, directory.dependencyIndexPlusOne(descriptor));
      boolean hasTime =
          (descriptor.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
      if (hasTime) {
        CanonicalVarInt.writeSigned(
            output, subtractExact(descriptor.getTimeMin(), previousTimeMin));
        CanonicalVarInt.writeSigned(
            output, subtractExact(descriptor.getTimeMax(), previousTimeMax));
      }
      CanonicalVarInt.writeSigned(
          output, subtractExact(descriptor.getNonceCounter(), previousNonceCounter));
      CanonicalVarInt.writeSigned(output, descriptor.getCodecParameter0());
      CanonicalVarInt.writeSigned(output, descriptor.getCodecParameter1());
      output.writeBytes(
          Arrays.copyOf(
              entry.getCiphertextDigest(),
              SegmentDirectory.Entry.COMPACT_CIPHERTEXT_COMMITMENT_SIZE));

      previousLogicalStart = descriptor.getLogicalStart();
      previousNonceCounter = descriptor.getNonceCounter();
      if (hasTime) {
        previousTimeMin = descriptor.getTimeMin();
        previousTimeMax = descriptor.getTimeMax();
      }
      if (output.size() > MAX_DIRECTORY_SIZE) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
    }
    return output.toByteArray();
  }

  static byte[] serializeLegacy(SegmentDirectory directory) {
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    writeShort(output, LEGACY_VERSION);
    writeShort(output, 0);
    output.writeBytes(directory.getPageIdentity().serialize());
    CanonicalVarInt.writeUnsigned(output, directory.getLogicalStart());
    CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(directory.getLogicalCount()));
    CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(directory.getSelectionFlags()));
    boolean pageHasTime =
        (directory.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
    output.write(pageHasTime ? 1 : 0);
    CanonicalVarInt.writeSigned(output, pageHasTime ? directory.getTimeMin() : 0);
    CanonicalVarInt.writeSigned(output, pageHasTime ? directory.getTimeMax() : 0);
    CanonicalVarInt.writeUnsigned(output, directory.getCiphertextAreaLength());

    List<DirectoryDependency> dependencies = directory.getDependencies();
    CanonicalVarInt.writeUnsigned(output, dependencies.size());
    for (DirectoryDependency dependency : dependencies) {
      output.write(dependency.getKind().getId());
      output.writeBytes(dependency.getId());
      CanonicalVarInt.writeUnsigned(output, dependency.getVersion());
      output.writeBytes(dependency.getRoot());
    }

    List<SegmentDirectory.Entry> entries = directory.getEntries();
    CanonicalVarInt.writeUnsigned(output, entries.size());
    int previousOrdinal = 0;
    long previousLogicalStart = 0;
    long previousCiphertextOffset = 0;
    long previousTimeMin = 0;
    long previousTimeMax = 0;
    for (SegmentDirectory.Entry entry : entries) {
      SegmentDescriptor descriptor = entry.getDescriptor();
      CanonicalVarInt.writeUnsigned(output, descriptor.getSegmentOrdinal() - previousOrdinal);
      output.write(descriptor.getSegmentKind().getId());
      CanonicalVarInt.writeSigned(
          output, subtractExact(descriptor.getLogicalStart(), previousLogicalStart));
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(descriptor.getLogicalCount()));
      CanonicalVarInt.writeUnsigned(
          output, subtractExact(descriptor.getCiphertextOffset(), previousCiphertextOffset));
      CanonicalVarInt.writeUnsigned(
          output, Integer.toUnsignedLong(descriptor.getCiphertextLength()));
      CanonicalVarInt.writeUnsigned(
          output, Integer.toUnsignedLong(descriptor.getPlaintextLength()));
      CanonicalVarInt.writeUnsigned(output, descriptor.getEncodingId());
      CanonicalVarInt.writeUnsigned(output, descriptor.getDataTypeId());
      CanonicalVarInt.writeUnsigned(output, descriptor.getCompressionId());
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(descriptor.getFeatureFlags()));
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(descriptor.getSelectionFlags()));
      CanonicalVarInt.writeUnsigned(output, directory.dependencyIndexPlusOne(descriptor));
      boolean hasTime =
          (descriptor.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
      output.write(hasTime ? 1 : 0);
      CanonicalVarInt.writeSigned(
          output, hasTime ? subtractExact(descriptor.getTimeMin(), previousTimeMin) : 0);
      CanonicalVarInt.writeSigned(
          output, hasTime ? subtractExact(descriptor.getTimeMax(), previousTimeMax) : 0);
      CanonicalVarInt.writeUnsigned(output, descriptor.getKeyEpoch());
      CanonicalVarInt.writeUnsigned(output, descriptor.getNonceCounter());
      CanonicalVarInt.writeSigned(output, descriptor.getCodecParameter0());
      CanonicalVarInt.writeSigned(output, descriptor.getCodecParameter1());
      byte[] ciphertextDigest = entry.getCiphertextDigest();
      if (ciphertextDigest.length != SegmentDirectory.Entry.LEGACY_CIPHERTEXT_COMMITMENT_SIZE) {
        malformed();
      }
      output.writeBytes(ciphertextDigest);

      previousOrdinal = descriptor.getSegmentOrdinal();
      previousLogicalStart = descriptor.getLogicalStart();
      previousCiphertextOffset = descriptor.getCiphertextOffset();
      if (hasTime) {
        previousTimeMin = descriptor.getTimeMin();
        previousTimeMax = descriptor.getTimeMax();
      }
      if (output.size() > MAX_DIRECTORY_SIZE) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
    }
    return output.toByteArray();
  }

  public static SegmentDirectory deserialize(ByteBuffer source) {
    return deserialize(source, null);
  }

  public static SegmentDirectory deserialize(ByteBuffer source, PageIdentity expectedIdentity) {
    if (source == null || source.remaining() < Short.BYTES) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    int formatHeader =
        Short.toUnsignedInt(source.duplicate().order(ByteOrder.BIG_ENDIAN).getShort());
    int version = formatHeader & VERSION_MASK;
    if (version == LEGACY_VERSION) {
      SegmentDirectory directory = deserializeLegacy(source);
      if (expectedIdentity != null
          && !MessageDigest.isEqual(
              expectedIdentity.serialize(), directory.getPageIdentity().serialize())) {
        throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
      }
      return directory;
    }
    if (version != VERSION) {
      throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
    }
    if (expectedIdentity == null) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
    return deserializeCompact(source, expectedIdentity);
  }

  private static SegmentDirectory deserializeCompact(
      ByteBuffer source, PageIdentity expectedIdentity) {
    if (source.remaining() > MAX_DIRECTORY_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer input = source.slice().order(ByteOrder.BIG_ENDIAN);
    try {
      int formatHeader = Short.toUnsignedInt(input.getShort());
      if ((formatHeader & VERSION_MASK) != VERSION) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      int commonFields = formatHeader >>> COMMON_FIELDS_SHIFT;
      if ((commonFields & ~KNOWN_COMMON_FIELDS) != 0) {
        malformed();
      }
      int commonKeyEpoch = checkedPositiveInt(CanonicalVarInt.readUnsigned(input));
      int commonEncoding =
          (commonFields & COMMON_ENCODING) != 0
              ? checkedUnsignedShort(CanonicalVarInt.readUnsigned(input))
              : 0;
      int commonDataType =
          (commonFields & COMMON_DATA_TYPE) != 0
              ? checkedUnsignedShort(CanonicalVarInt.readUnsigned(input))
              : 0;
      int commonCompression =
          (commonFields & COMMON_COMPRESSION) != 0
              ? checkedUnsignedShort(CanonicalVarInt.readUnsigned(input))
              : 0;
      int commonFeatureFlags =
          (commonFields & COMMON_FEATURE_FLAGS) != 0
              ? checkedUnsignedInt(CanonicalVarInt.readUnsigned(input))
              : 0;
      long logicalStart = checkedNonNegative(CanonicalVarInt.readUnsigned(input));
      int logicalCount = checkedInt(CanonicalVarInt.readUnsigned(input));
      int pageSelectionFlags = checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
      boolean pageHasTime = (pageSelectionFlags & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
      long pageTimeMin = pageHasTime ? CanonicalVarInt.readSigned(input) : 0;
      long pageTimeMax = pageHasTime ? CanonicalVarInt.readSigned(input) : 0;

      int dependencyCount = checkedInt(CanonicalVarInt.readUnsigned(input));
      if (dependencyCount > SegmentDirectory.MAX_DEPENDENCIES) {
        malformed();
      }
      DirectoryDependency[] dependencies = new DirectoryDependency[dependencyCount];
      int[] dependencyProducerOrdinals = new int[dependencyCount];
      for (int i = 0; i < dependencyCount; i++) {
        SegmentKind kind = SegmentKind.fromId(input.get());
        int producerOrdinal = checkedInt(CanonicalVarInt.readUnsigned(input));
        int dependencyVersion = checkedPositiveInt(CanonicalVarInt.readUnsigned(input));
        byte[] root = readBytes(input, 32);
        dependencyProducerOrdinals[i] = producerOrdinal;
        dependencies[i] =
            new DirectoryDependency(
                kind,
                DirectoryDependency.deriveId(expectedIdentity, kind, producerOrdinal, root),
                dependencyVersion,
                root);
      }

      int segmentCount = checkedInt(CanonicalVarInt.readUnsigned(input));
      if (segmentCount == 0 || segmentCount > SegmentDirectory.MAX_SEGMENTS) {
        malformed();
      }
      SegmentDirectory.Builder builder =
          SegmentDirectory.builder(expectedIdentity)
              .logicalRange(logicalStart, logicalCount)
              .selectionFlags(pageSelectionFlags)
              .timeRange(pageTimeMin, pageTimeMax);
      for (DirectoryDependency dependency : dependencies) {
        builder.addDependency(dependency);
      }

      long previousLogicalStart = 0;
      long previousTimeMin = 0;
      long previousTimeMax = 0;
      long previousNonceCounter = 0;
      long ciphertextOffset = 0;
      for (int ordinal = 0; ordinal < segmentCount; ordinal++) {
        SegmentKind kind = SegmentKind.fromId(input.get());
        long segmentLogicalStart =
            addExact(previousLogicalStart, CanonicalVarInt.readSigned(input));
        int segmentLogicalCount = checkedInt(CanonicalVarInt.readUnsigned(input));
        int plaintextLength = checkedInt(CanonicalVarInt.readUnsigned(input));
        int ciphertextLength = Math.addExact(plaintextLength, SegmentDescriptor.GCM_TAG_SIZE);
        int encodingId =
            (commonFields & COMMON_ENCODING) != 0
                ? commonEncoding
                : checkedUnsignedShort(CanonicalVarInt.readUnsigned(input));
        int dataTypeId =
            (commonFields & COMMON_DATA_TYPE) != 0
                ? commonDataType
                : checkedUnsignedShort(CanonicalVarInt.readUnsigned(input));
        int compressionId =
            (commonFields & COMMON_COMPRESSION) != 0
                ? commonCompression
                : checkedUnsignedShort(CanonicalVarInt.readUnsigned(input));
        int featureFlags =
            (commonFields & COMMON_FEATURE_FLAGS) != 0
                ? commonFeatureFlags
                : checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
        int selectionFlags = checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
        int dependencyIndexPlusOne = checkedInt(CanonicalVarInt.readUnsigned(input));
        if (dependencyIndexPlusOne > dependencyCount) {
          throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
        }
        boolean hasTime = (selectionFlags & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
        long timeMin = hasTime ? addExact(previousTimeMin, CanonicalVarInt.readSigned(input)) : 0;
        long timeMax = hasTime ? addExact(previousTimeMax, CanonicalVarInt.readSigned(input)) : 0;
        long nonceCounter =
            checkedPositiveLong(addExact(previousNonceCounter, CanonicalVarInt.readSigned(input)));
        int codecParameter0 = checkedSignedInt(CanonicalVarInt.readSigned(input));
        int codecParameter1 = checkedSignedInt(CanonicalVarInt.readSigned(input));

        SegmentDescriptor.Builder descriptor =
            SegmentDescriptor.builder()
                .fileId(expectedIdentity.getFileId())
                .fileEpoch(expectedIdentity.getFileEpoch())
                .manifestGeneration(expectedIdentity.getManifestGeneration())
                .keyEpoch(commonKeyEpoch)
                .chunkGroupOrdinal(expectedIdentity.getChunkGroupOrdinal())
                .chunkOrdinal(expectedIdentity.getChunkOrdinal())
                .pageOrdinal(expectedIdentity.getPageOrdinal())
                .columnOrdinal(expectedIdentity.getColumnOrdinal())
                .measurementIdentityCommitment(expectedIdentity.getMeasurementCommitment())
                .segmentOrdinal(ordinal)
                .segmentKind(kind)
                .logicalStart(segmentLogicalStart)
                .logicalCount(segmentLogicalCount)
                .ciphertextOffset(ciphertextOffset)
                .ciphertextLength(ciphertextLength)
                .plaintextLength(plaintextLength)
                .encodingId(encodingId)
                .dataTypeId(dataTypeId)
                .compressionId(compressionId)
                .featureFlags(featureFlags)
                .selectionFlags(selectionFlags)
                .timeRange(timeMin, timeMax)
                .nonceCounter(nonceCounter)
                .codecParameters(codecParameter0, codecParameter1);
        if (dependencyIndexPlusOne != 0) {
          DirectoryDependency dependency = dependencies[dependencyIndexPlusOne - 1];
          descriptor
              .dependencyId(dependency.getId())
              .dependencyVersion(dependency.getVersion())
              .dependencyRoot(dependency.getRoot());
        }
        builder.addEntry(
            new SegmentDirectory.Entry(
                descriptor.build(),
                readBytes(input, SegmentDirectory.Entry.COMPACT_CIPHERTEXT_COMMITMENT_SIZE)));
        ciphertextOffset = addExact(ciphertextOffset, ciphertextLength);
        previousLogicalStart = segmentLogicalStart;
        previousNonceCounter = nonceCounter;
        if (hasTime) {
          previousTimeMin = timeMin;
          previousTimeMax = timeMax;
        }
      }
      if (input.hasRemaining()) {
        malformed();
      }
      builder.ciphertextAreaLength(ciphertextOffset);
      SegmentDirectory directory = builder.build();
      for (int index = 0; index < dependencies.length; index++) {
        int producerOrdinal = dependencyProducerOrdinals[index];
        if (producerOrdinal >= directory.getEntries().size()
            || directory.getEntries().get(producerOrdinal).getDescriptor().getSegmentKind()
                != dependencies[index].getKind()) {
          throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
        }
      }
      source.position(source.position() + source.remaining());
      return directory;
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static SegmentDirectory deserializeLegacy(ByteBuffer source) {
    if (source.remaining() > MAX_DIRECTORY_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer input = source.slice().order(ByteOrder.BIG_ENDIAN);
    try {
      if (input.getShort() != LEGACY_VERSION) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      if (input.getShort() != 0) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      PageIdentity identity = PageIdentity.deserialize(input);
      long logicalStart = checkedNonNegative(CanonicalVarInt.readUnsigned(input));
      int logicalCount = checkedInt(CanonicalVarInt.readUnsigned(input));
      int pageSelectionFlags = checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
      boolean pageHasTime = readPresence(input);
      long pageTimeMin = CanonicalVarInt.readSigned(input);
      long pageTimeMax = CanonicalVarInt.readSigned(input);
      if (!pageHasTime && (pageTimeMin != 0 || pageTimeMax != 0)) {
        malformed();
      }
      if (pageHasTime != ((pageSelectionFlags & SegmentDescriptor.TIME_RANGE_PRESENT) != 0)) {
        malformed();
      }
      long ciphertextAreaLength = checkedNonNegative(CanonicalVarInt.readUnsigned(input));
      int dependencyCount = checkedInt(CanonicalVarInt.readUnsigned(input));
      if (dependencyCount > SegmentDirectory.MAX_DEPENDENCIES) {
        malformed();
      }
      DirectoryDependency[] dependencies = new DirectoryDependency[dependencyCount];
      for (int i = 0; i < dependencyCount; i++) {
        dependencies[i] =
            new DirectoryDependency(
                SegmentKind.fromId(input.get()),
                readBytes(input, 16),
                checkedPositiveInt(CanonicalVarInt.readUnsigned(input)),
                readBytes(input, 32));
      }

      int segmentCount = checkedInt(CanonicalVarInt.readUnsigned(input));
      if (segmentCount == 0 || segmentCount > SegmentDirectory.MAX_SEGMENTS) {
        malformed();
      }
      SegmentDirectory.Builder builder =
          SegmentDirectory.builder(identity)
              .logicalRange(logicalStart, logicalCount)
              .selectionFlags(pageSelectionFlags)
              .timeRange(pageTimeMin, pageTimeMax)
              .ciphertextAreaLength(ciphertextAreaLength);
      for (DirectoryDependency dependency : dependencies) {
        builder.addDependency(dependency);
      }

      int previousOrdinal = 0;
      long previousLogicalStart = 0;
      long previousCiphertextOffset = 0;
      long previousTimeMin = 0;
      long previousTimeMax = 0;
      for (int i = 0; i < segmentCount; i++) {
        int ordinalDelta = checkedInt(CanonicalVarInt.readUnsigned(input));
        int ordinal = addExact(previousOrdinal, ordinalDelta);
        if (ordinal != i) {
          malformed();
        }
        SegmentKind kind = SegmentKind.fromId(input.get());
        long segmentLogicalStart =
            addExact(previousLogicalStart, CanonicalVarInt.readSigned(input));
        int segmentLogicalCount = checkedInt(CanonicalVarInt.readUnsigned(input));
        long ciphertextOffset =
            addExact(
                previousCiphertextOffset, checkedNonNegative(CanonicalVarInt.readUnsigned(input)));
        int ciphertextLength = checkedInt(CanonicalVarInt.readUnsigned(input));
        int plaintextLength = checkedInt(CanonicalVarInt.readUnsigned(input));
        int encodingId = checkedUnsignedShort(CanonicalVarInt.readUnsigned(input));
        int dataTypeId = checkedUnsignedShort(CanonicalVarInt.readUnsigned(input));
        int compressionId = checkedUnsignedShort(CanonicalVarInt.readUnsigned(input));
        int featureFlags = checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
        int selectionFlags = checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
        int dependencyIndexPlusOne = checkedInt(CanonicalVarInt.readUnsigned(input));
        if (dependencyIndexPlusOne > dependencyCount) {
          throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
        }
        boolean hasTime = readPresence(input);
        long timeMinDelta = CanonicalVarInt.readSigned(input);
        long timeMaxDelta = CanonicalVarInt.readSigned(input);
        if (!hasTime && (timeMinDelta != 0 || timeMaxDelta != 0)) {
          malformed();
        }
        if (hasTime != ((selectionFlags & SegmentDescriptor.TIME_RANGE_PRESENT) != 0)) {
          malformed();
        }
        long timeMin = hasTime ? addExact(previousTimeMin, timeMinDelta) : 0;
        long timeMax = hasTime ? addExact(previousTimeMax, timeMaxDelta) : 0;
        int keyEpoch = checkedPositiveInt(CanonicalVarInt.readUnsigned(input));
        long nonceCounter = checkedPositiveLong(CanonicalVarInt.readUnsigned(input));
        int codecParameter0 = checkedSignedInt(CanonicalVarInt.readSigned(input));
        int codecParameter1 = checkedSignedInt(CanonicalVarInt.readSigned(input));

        SegmentDescriptor.Builder descriptor =
            SegmentDescriptor.builder()
                .fileId(identity.getFileId())
                .fileEpoch(identity.getFileEpoch())
                .manifestGeneration(identity.getManifestGeneration())
                .keyEpoch(keyEpoch)
                .chunkGroupOrdinal(identity.getChunkGroupOrdinal())
                .chunkOrdinal(identity.getChunkOrdinal())
                .pageOrdinal(identity.getPageOrdinal())
                .columnOrdinal(identity.getColumnOrdinal())
                .measurementIdentityCommitment(identity.getMeasurementCommitment())
                .segmentOrdinal(ordinal)
                .segmentKind(kind)
                .logicalStart(segmentLogicalStart)
                .logicalCount(segmentLogicalCount)
                .ciphertextOffset(ciphertextOffset)
                .ciphertextLength(ciphertextLength)
                .plaintextLength(plaintextLength)
                .encodingId(encodingId)
                .dataTypeId(dataTypeId)
                .compressionId(compressionId)
                .featureFlags(featureFlags)
                .selectionFlags(selectionFlags)
                .timeRange(timeMin, timeMax)
                .nonceCounter(nonceCounter)
                .codecParameters(codecParameter0, codecParameter1);
        if (dependencyIndexPlusOne != 0) {
          DirectoryDependency dependency = dependencies[dependencyIndexPlusOne - 1];
          descriptor
              .dependencyId(dependency.getId())
              .dependencyVersion(dependency.getVersion())
              .dependencyRoot(dependency.getRoot());
        }
        builder.addEntry(new SegmentDirectory.Entry(descriptor.build(), readBytes(input, 32)));
        previousOrdinal = ordinal;
        previousLogicalStart = segmentLogicalStart;
        previousCiphertextOffset = ciphertextOffset;
        if (hasTime) {
          previousTimeMin = timeMin;
          previousTimeMax = timeMax;
        }
      }
      if (input.hasRemaining()) {
        malformed();
      }
      source.position(source.position() + source.remaining());
      return builder.build();
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static boolean readPresence(ByteBuffer input) {
    byte value = input.get();
    if (value != 0 && value != 1) {
      malformed();
    }
    return value == 1;
  }

  private static int producerOrdinal(SegmentDirectory directory, DirectoryDependency dependency) {
    int producerOrdinal = -1;
    for (SegmentDirectory.Entry entry : directory.getEntries()) {
      SegmentDescriptor descriptor = entry.getDescriptor();
      if (descriptor.getSegmentKind() == dependency.getKind()
          && MessageDigest.isEqual(
              dependency.getId(),
              DirectoryDependency.deriveId(
                  directory.getPageIdentity(),
                  dependency.getKind(),
                  descriptor.getSegmentOrdinal(),
                  dependency.getRoot()))) {
        if (producerOrdinal >= 0) {
          throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
        }
        producerOrdinal = descriptor.getSegmentOrdinal();
      }
    }
    if (producerOrdinal < 0) {
      throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
    }
    return producerOrdinal;
  }

  private static byte[] readBytes(ByteBuffer input, int size) {
    byte[] value = new byte[size];
    input.get(value);
    return value;
  }

  private static void writeShort(ByteArrayOutputStream output, int value) {
    output.write(value >>> 8);
    output.write(value);
  }

  private static long subtractExact(long value, long base) {
    try {
      return Math.subtractExact(value, base);
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static long addExact(long left, long right) {
    return Math.addExact(left, right);
  }

  private static int addExact(int left, int right) {
    return Math.addExact(left, right);
  }

  private static int checkedInt(long value) {
    return CanonicalVarInt.checkedInt(value);
  }

  private static int checkedPositiveInt(long value) {
    int checked = checkedInt(value);
    if (checked == 0) {
      malformed();
    }
    return checked;
  }

  private static long checkedPositiveLong(long value) {
    if (value <= 0) {
      malformed();
    }
    return value;
  }

  private static long checkedNonNegative(long value) {
    if (value < 0) {
      malformed();
    }
    return value;
  }

  private static int checkedUnsignedShort(long value) {
    if (value < 0 || value > 0xFFFFL) {
      malformed();
    }
    return (int) value;
  }

  private static int checkedUnsignedInt(long value) {
    if (value < 0 || value > 0xFFFF_FFFFL) {
      malformed();
    }
    return (int) value;
  }

  private static int checkedSignedInt(long value) {
    if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
      malformed();
    }
    return (int) value;
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
