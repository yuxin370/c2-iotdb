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

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.io.ByteArrayOutputStream;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Canonical manifest plaintext codec and encrypted AMF1 container. */
public final class FileManifestCodec {

  public static final int MAX_MANIFEST_SIZE = 64 * 1024 * 1024;
  public static final int CONTAINER_PREAMBLE_SIZE = 28;
  private static final int LEGACY_PLAINTEXT_FIXED_SIZE = 268;
  private static final int COMPACT_PLAINTEXT_MINIMUM_SIZE = 179;
  private static final byte[] CONTAINER_MAGIC = "AMF1".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] PLAINTEXT_MAGIC = "MPL1".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] AAD_DOMAIN = "CCDB-MANIFEST-1\0".getBytes(StandardCharsets.US_ASCII);
  private static final int LEGACY_VERSION = 1;
  private static final int VERSION = 2;
  private static final int TAG_SIZE = SegmentDescriptor.GCM_TAG_SIZE;
  private static final int TAG_BITS = TAG_SIZE * Byte.SIZE;
  private static final String TRANSFORMATION = "AES/GCM/NoPadding";

  private final FileCryptoContext context;

  public FileManifestCodec(FileCryptoContext context) {
    this.context = context;
  }

  public AuthenticatedFileManifest seal(
      FileManifestV1 manifest, CryptoHeaderV1 cryptoHeader, int keyEpoch, long nonceCounter) {
    verifyHeaderBinding(manifest, cryptoHeader);
    byte[] plaintext = serializePlaintext(manifest);
    byte[] preamble = containerPreamble(keyEpoch, nonceCounter, plaintext.length);
    byte[] headerDigest = SegmentHashes.sha256(cryptoHeader.getEncoded());
    byte[] key = context.deriveKey(KeyPurpose.MANIFEST, keyEpoch);
    byte[] result = null;
    try {
      Cipher cipher = cipher(Cipher.ENCRYPT_MODE, key, keyEpoch, nonceCounter);
      updateAad(cipher, headerDigest, preamble);
      result = cipher.doFinal(plaintext);
      int totalLength = Math.addExact(CONTAINER_PREAMBLE_SIZE, result.length);
      if (totalLength > MAX_MANIFEST_SIZE) {
        malformed();
      }
      byte[] encoded = Arrays.copyOf(preamble, totalLength);
      System.arraycopy(result, 0, encoded, preamble.length, result.length);
      context.telemetry().record(SecureTelemetry.Event.MANIFEST_SEALED, 1, totalLength);
      return new AuthenticatedFileManifest(manifest, keyEpoch, nonceCounter, encoded);
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    } finally {
      Arrays.fill(key, (byte) 0);
      Arrays.fill(plaintext, (byte) 0);
      Arrays.fill(headerDigest, (byte) 0);
      if (result != null) {
        Arrays.fill(result, (byte) 0);
      }
    }
  }

  public AuthenticatedFileManifest open(ByteBuffer source, CryptoHeaderV1 cryptoHeader) {
    return openInternal(source, cryptoHeader, null);
  }

  public AuthenticatedFileManifest open(
      ByteBuffer source, CryptoHeaderV1 cryptoHeader, long trustedExternalGeneration) {
    return openInternal(source, cryptoHeader, trustedExternalGeneration);
  }

  private AuthenticatedFileManifest openInternal(
      ByteBuffer source, CryptoHeaderV1 cryptoHeader, Long trustedExternalGeneration) {
    if (source == null
        || cryptoHeader == null
        || source.remaining() < CONTAINER_PREAMBLE_SIZE + TAG_SIZE
        || source.remaining() > MAX_MANIFEST_SIZE) {
      malformed();
    }
    byte[] preamble = new byte[CONTAINER_PREAMBLE_SIZE];
    ByteBuffer input = source.slice().order(ByteOrder.BIG_ENDIAN);
    byte[] ciphertextAndTag = null;
    byte[] plaintext = null;
    byte[] key = null;
    byte[] headerDigest = SegmentHashes.sha256(cryptoHeader.getEncoded());
    try {
      input.get(preamble);
      ByteBuffer fields = ByteBuffer.wrap(preamble).order(ByteOrder.BIG_ENDIAN);
      if (!MessageDigest.isEqual(readBytes(fields, 4), CONTAINER_MAGIC)) {
        malformed();
      }
      int version = Short.toUnsignedInt(fields.getShort());
      if (version != LEGACY_VERSION && version != VERSION) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      if (fields.getShort() != 0) {
        malformed();
      }
      int keyEpoch = fields.getInt();
      long nonceCounter = fields.getLong();
      int plaintextLength = fields.getInt();
      int ciphertextLength = fields.getInt();
      if (keyEpoch <= 0
          || nonceCounter <= 0
          || plaintextLength < minimumPlaintextSize(version)
          || ciphertextLength != plaintextLength
          || Math.addExact(CONTAINER_PREAMBLE_SIZE, Math.addExact(ciphertextLength, TAG_SIZE))
              != source.remaining()) {
        malformed();
      }
      ciphertextAndTag = readBytes(input, ciphertextLength + TAG_SIZE);
      key = context.deriveKey(KeyPurpose.MANIFEST, keyEpoch);
      Cipher cipher = cipher(Cipher.DECRYPT_MODE, key, keyEpoch, nonceCounter);
      updateAad(cipher, headerDigest, preamble);
      plaintext = cipher.doFinal(ciphertextAndTag);
      FileManifestV1 manifest = deserializePlaintext(ByteBuffer.wrap(plaintext));
      verifyHeaderBinding(manifest, cryptoHeader);
      if (trustedExternalGeneration != null) {
        if (manifest.getExternalGeneration() == CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE
            || manifest.getExternalGeneration() != trustedExternalGeneration) {
          throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
        }
      }
      byte[] encoded = new byte[source.remaining()];
      source.duplicate().get(encoded);
      source.position(source.position() + source.remaining());
      context.telemetry().record(SecureTelemetry.Event.MANIFEST_VERIFIED, 1, encoded.length);
      return new AuthenticatedFileManifest(manifest, keyEpoch, nonceCounter, encoded);
    } catch (AEADBadTagException e) {
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } finally {
      if (key != null) {
        Arrays.fill(key, (byte) 0);
      }
      if (ciphertextAndTag != null) {
        Arrays.fill(ciphertextAndTag, (byte) 0);
      }
      if (plaintext != null) {
        Arrays.fill(plaintext, (byte) 0);
      }
      Arrays.fill(headerDigest, (byte) 0);
    }
  }

  public static void verifyChain(List<AuthenticatedFileManifest> manifests) {
    if (manifests == null) {
      malformed();
    }
    AuthenticatedFileManifest previous = null;
    for (AuthenticatedFileManifest current : manifests) {
      if (current == null) {
        malformed();
      }
      if (previous == null) {
        if (current.getManifest().getGeneration() != 1
            || !allZero(current.getManifest().getPreviousManifestRoot())) {
          throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
        }
      } else {
        FileManifestV1 before = previous.getManifest();
        FileManifestV1 after = current.getManifest();
        boolean externalValid =
            before.getExternalGeneration() == CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE
                ? after.getExternalGeneration() == CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE
                : after.getExternalGeneration() > before.getExternalGeneration();
        if (!MessageDigest.isEqual(before.getFileId(), after.getFileId())
            || before.getFileEpoch() != after.getFileEpoch()
            || after.getGeneration() != before.getGeneration() + 1
            || !MessageDigest.isEqual(after.getPreviousManifestRoot(), previous.getManifestRoot())
            || !externalValid) {
          throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
        }
      }
      previous = current;
    }
  }

  static byte[] serializePlaintext(FileManifestV1 manifest) {
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    output.writeBytes(PLAINTEXT_MAGIC);
    writeShort(output, VERSION);
    writeShort(output, 0);
    output.writeBytes(manifest.getFileId());
    writeLong(output, manifest.getFileEpoch());
    writeLong(output, manifest.getExternalGeneration());
    CanonicalVarInt.writeUnsigned(output, manifest.getGeneration());
    writeInt(output, FileManifestV1.COMPLETION_MARKER);
    output.writeBytes(manifest.getCryptoHeaderDigest());
    output.writeBytes(manifest.getLatestEpochRecordDigest());
    output.writeBytes(manifest.getPreviousManifestRoot());
    CanonicalVarInt.writeUnsigned(output, manifest.getStandardMetadataOffset());
    CanonicalVarInt.writeUnsigned(output, manifest.getStandardMetadataLength());
    output.writeBytes(manifest.getStandardMetadataDigest());
    CanonicalVarInt.writeUnsigned(output, manifest.getTotalLogicalEnd());
    output.write(manifest.getLeakageMode().getId());
    CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(manifest.getApprovedFlags()));
    CanonicalVarInt.writeUnsigned(output, manifest.getPages().size());

    int previousChunkGroup = 0;
    int previousChunk = 0;
    int previousPage = 0;
    int previousColumn = 0;
    byte[] previousMeasurement = null;
    long previousBodyEnd = 0;
    long previousLogicalStart = 0;
    long previousTimeMin = 0;
    long previousTimeMax = 0;
    for (FileManifestV1.PageRecord page : manifest.getPages()) {
      PageIdentity identity = page.getPageIdentity();
      CanonicalVarInt.writeUnsigned(output, identity.getManifestGeneration());
      CanonicalVarInt.writeSigned(
          output, subtractExact(identity.getChunkGroupOrdinal(), previousChunkGroup));
      CanonicalVarInt.writeSigned(output, subtractExact(identity.getChunkOrdinal(), previousChunk));
      CanonicalVarInt.writeSigned(output, subtractExact(identity.getPageOrdinal(), previousPage));
      CanonicalVarInt.writeSigned(
          output, subtractExact(identity.getColumnOrdinal(), previousColumn));
      boolean reuseMeasurement =
          previousMeasurement != null
              && MessageDigest.isEqual(previousMeasurement, identity.getMeasurementCommitment());
      output.write(reuseMeasurement ? 1 : 0);
      if (!reuseMeasurement) {
        output.writeBytes(identity.getMeasurementCommitment());
      }

      CanonicalVarInt.writeUnsigned(output, subtractExact(page.getBodyOffset(), previousBodyEnd));
      CanonicalVarInt.writeUnsigned(output, page.getBodyLength());
      output.writeBytes(
          Arrays.copyOf(page.getPageHeaderDigest(), FileManifestV1.COMPACT_DIGEST_SIZE));
      output.writeBytes(
          Arrays.copyOf(
              page.getAuthenticatedDirectoryDigest(), FileManifestV1.COMPACT_DIGEST_SIZE));
      CanonicalVarInt.writeSigned(
          output, subtractExact(page.getLogicalStart(), previousLogicalStart));
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(page.getLogicalCount()));
      CanonicalVarInt.writeUnsigned(output, Integer.toUnsignedLong(page.getSelectionFlags()));
      boolean hasTime = (page.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
      if (hasTime) {
        CanonicalVarInt.writeSigned(output, subtractExact(page.getTimeMin(), previousTimeMin));
        CanonicalVarInt.writeSigned(output, subtractExact(page.getTimeMax(), previousTimeMax));
      }
      CanonicalVarInt.writeUnsigned(output, page.getSegmentCount());

      previousChunkGroup = identity.getChunkGroupOrdinal();
      previousChunk = identity.getChunkOrdinal();
      previousPage = identity.getPageOrdinal();
      previousColumn = identity.getColumnOrdinal();
      previousMeasurement = identity.getMeasurementCommitment();
      previousBodyEnd = Math.addExact(page.getBodyOffset(), page.getBodyLength());
      previousLogicalStart = page.getLogicalStart();
      if (hasTime) {
        previousTimeMin = page.getTimeMin();
        previousTimeMax = page.getTimeMax();
      }
      if (output.size() + CONTAINER_PREAMBLE_SIZE + TAG_SIZE > MAX_MANIFEST_SIZE) {
        malformed();
      }
    }
    return output.toByteArray();
  }

  static FileManifestV1 deserializePlaintext(ByteBuffer source) {
    if (source == null || source.remaining() < 6) {
      malformed();
    }
    ByteBuffer versionInput = source.duplicate().order(ByteOrder.BIG_ENDIAN);
    if (!MessageDigest.isEqual(readBytes(versionInput, 4), PLAINTEXT_MAGIC)) {
      malformed();
    }
    int version = Short.toUnsignedInt(versionInput.getShort());
    if (version == LEGACY_VERSION) {
      return deserializeLegacyPlaintext(source);
    }
    if (version != VERSION) {
      throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
    }
    return deserializeCompactPlaintext(source);
  }

  private static FileManifestV1 deserializeCompactPlaintext(ByteBuffer source) {
    ByteBuffer input = source.slice().order(ByteOrder.BIG_ENDIAN);
    try {
      if (!MessageDigest.isEqual(readBytes(input, 4), PLAINTEXT_MAGIC)) {
        malformed();
      }
      if (Short.toUnsignedInt(input.getShort()) != VERSION) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      if (input.getShort() != 0) {
        malformed();
      }
      byte[] fileId = readBytes(input, 16);
      long fileEpoch = input.getLong();
      long externalGeneration = input.getLong();
      int generation = checkedPositiveInt(CanonicalVarInt.readUnsigned(input));
      if (input.getInt() != FileManifestV1.COMPLETION_MARKER) {
        throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
      }
      byte[] headerDigest = readBytes(input, 32);
      byte[] epochDigest = readBytes(input, 32);
      byte[] previousRoot = readBytes(input, 32);
      long metadataOffset = checkedNonNegative(CanonicalVarInt.readUnsigned(input));
      long metadataLength = checkedNonNegative(CanonicalVarInt.readUnsigned(input));
      byte[] metadataDigest = readBytes(input, 32);
      long logicalEnd = checkedNonNegative(CanonicalVarInt.readUnsigned(input));
      LeakageMode mode = LeakageMode.fromId(input.get());
      int approvedFlags = checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
      int pageCount = checkedInt(CanonicalVarInt.readUnsigned(input));
      if (pageCount > FileManifestV1.MAX_PAGE_RECORDS) {
        malformed();
      }
      List<FileManifestV1.PageRecord> pages = new ArrayList<>(pageCount);
      int previousChunkGroup = 0;
      int previousChunk = 0;
      int previousPage = 0;
      int previousColumn = 0;
      byte[] previousMeasurement = null;
      long previousBodyEnd = 0;
      long previousLogicalStart = 0;
      long previousTimeMin = 0;
      long previousTimeMax = 0;
      for (int i = 0; i < pageCount; i++) {
        int manifestGeneration = checkedPositiveInt(CanonicalVarInt.readUnsigned(input));
        int chunkGroup =
            checkedNonNegativeInt(addExact(previousChunkGroup, CanonicalVarInt.readSigned(input)));
        int chunk =
            checkedNonNegativeInt(addExact(previousChunk, CanonicalVarInt.readSigned(input)));
        int page = checkedNonNegativeInt(addExact(previousPage, CanonicalVarInt.readSigned(input)));
        int column =
            checkedNonNegativeInt(addExact(previousColumn, CanonicalVarInt.readSigned(input)));
        boolean reuseMeasurement = readPresence(input);
        if (reuseMeasurement && previousMeasurement == null) {
          malformed();
        }
        byte[] measurement =
            reuseMeasurement ? Arrays.copyOf(previousMeasurement, 32) : readBytes(input, 32);

        long bodyOffset =
            addExact(previousBodyEnd, checkedNonNegative(CanonicalVarInt.readUnsigned(input)));
        long bodyLength = checkedPositiveLong(CanonicalVarInt.readUnsigned(input));
        byte[] pageHeaderDigest = readBytes(input, FileManifestV1.COMPACT_DIGEST_SIZE);
        byte[] directoryDigest = readBytes(input, FileManifestV1.COMPACT_DIGEST_SIZE);
        long pageLogicalStart =
            checkedNonNegative(addExact(previousLogicalStart, CanonicalVarInt.readSigned(input)));
        int logicalCount = checkedInt(CanonicalVarInt.readUnsigned(input));
        int selectionFlags = checkedUnsignedInt(CanonicalVarInt.readUnsigned(input));
        boolean hasTime = (selectionFlags & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
        long timeMin = hasTime ? addExact(previousTimeMin, CanonicalVarInt.readSigned(input)) : 0;
        long timeMax = hasTime ? addExact(previousTimeMax, CanonicalVarInt.readSigned(input)) : 0;
        int segmentCount = checkedPositiveInt(CanonicalVarInt.readUnsigned(input));
        PageIdentity identity =
            new PageIdentity(
                fileId,
                fileEpoch,
                manifestGeneration,
                chunkGroup,
                chunk,
                page,
                column,
                measurement);
        pages.add(
            new FileManifestV1.PageRecord(
                identity,
                bodyOffset,
                bodyLength,
                pageHeaderDigest,
                directoryDigest,
                pageLogicalStart,
                logicalCount,
                selectionFlags,
                timeMin,
                timeMax,
                segmentCount));

        previousChunkGroup = chunkGroup;
        previousChunk = chunk;
        previousPage = page;
        previousColumn = column;
        previousMeasurement = measurement;
        previousBodyEnd = addExact(bodyOffset, bodyLength);
        previousLogicalStart = pageLogicalStart;
        if (hasTime) {
          previousTimeMin = timeMin;
          previousTimeMax = timeMax;
        }
      }
      if (input.hasRemaining()) {
        malformed();
      }
      FileManifestV1.Builder builder =
          FileManifestV1.builder(fileId, fileEpoch, externalGeneration, generation, mode)
              .cryptoHeaderDigest(headerDigest)
              .latestEpochRecordDigest(epochDigest)
              .previousManifestRoot(previousRoot)
              .standardMetadata(metadataOffset, metadataLength, metadataDigest)
              .totalLogicalEnd(logicalEnd)
              .approvedFlags(approvedFlags);
      for (FileManifestV1.PageRecord page : pages) {
        builder.addPage(page);
      }
      FileManifestV1 manifest = builder.build();
      source.position(source.position() + source.remaining());
      return manifest;
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static FileManifestV1 deserializeLegacyPlaintext(ByteBuffer source) {
    ByteBuffer input = source.slice().order(ByteOrder.BIG_ENDIAN);
    try {
      if (!MessageDigest.isEqual(readBytes(input, 4), PLAINTEXT_MAGIC)) {
        malformed();
      }
      if (Short.toUnsignedInt(input.getShort()) != LEGACY_VERSION) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      if (input.getShort() != 0) {
        malformed();
      }
      byte[] fileId = readBytes(input, 16);
      long fileEpoch = input.getLong();
      long externalGeneration = input.getLong();
      int generation = input.getInt();
      if (input.getInt() != FileManifestV1.COMPLETION_MARKER) {
        throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
      }
      byte[] headerDigest = readBytes(input, 32);
      byte[] epochDigest = readBytes(input, 32);
      byte[] previousRoot = readBytes(input, 32);
      long metadataOffset = input.getLong();
      long metadataLength = input.getLong();
      byte[] metadataDigest = readBytes(input, 32);
      long totalPages = input.getLong();
      long totalDirectories = input.getLong();
      long totalSegments = input.getLong();
      long logicalEnd = input.getLong();
      LeakageMode mode = LeakageMode.fromId(input.get());
      if (input.get() != 0 || input.get() != 0 || input.get() != 0) {
        malformed();
      }
      int approvedFlags = input.getInt();
      int pageCount = input.getInt();
      if (pageCount < 0
          || pageCount > FileManifestV1.MAX_PAGE_RECORDS
          || Math.addExact(
                  LEGACY_PLAINTEXT_FIXED_SIZE,
                  Math.multiplyExact(pageCount, FileManifestV1.PAGE_RECORD_SIZE))
              != source.remaining()) {
        malformed();
      }
      List<FileManifestV1.PageRecord> pages = new ArrayList<>(pageCount);
      for (int i = 0; i < pageCount; i++) {
        pages.add(FileManifestV1.PageRecord.deserialize(input));
      }
      byte[] claimedDirectoryRoot = readBytes(input, 32);
      if (input.hasRemaining()) {
        malformed();
      }
      FileManifestV1.Builder builder =
          FileManifestV1.builder(fileId, fileEpoch, externalGeneration, generation, mode)
              .cryptoHeaderDigest(headerDigest)
              .latestEpochRecordDigest(epochDigest)
              .previousManifestRoot(previousRoot)
              .standardMetadata(metadataOffset, metadataLength, metadataDigest)
              .totalLogicalEnd(logicalEnd)
              .approvedFlags(approvedFlags);
      for (FileManifestV1.PageRecord page : pages) {
        builder.addPage(page);
      }
      FileManifestV1 manifest = builder.build();
      if (totalPages != manifest.getTotalPageCount()
          || totalDirectories != manifest.getTotalDirectoryCount()
          || totalSegments != manifest.getTotalSegmentCount()
          || !MessageDigest.isEqual(
              claimedDirectoryRoot, FileManifestV1.computeLegacyDirectoryRoot(pages))) {
        malformed();
      }
      source.position(source.position() + source.remaining());
      return manifest;
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private void verifyHeaderBinding(FileManifestV1 manifest, CryptoHeaderV1 header) {
    context.verifyIdentity(
        new PageIdentity(
            manifest.getFileId(),
            manifest.getFileEpoch(),
            manifest.getGeneration(),
            0,
            0,
            0,
            0,
            new byte[32]));
    if (!MessageDigest.isEqual(manifest.getFileId(), header.getFileId())
        || manifest.getFileEpoch() != header.getFileEpoch()
        || manifest.getExternalGeneration() != header.getExternalGeneration()
        || manifest.getLeakageMode() != header.getLeakageMode()
        || !MessageDigest.isEqual(
            manifest.getCryptoHeaderDigest(), SegmentHashes.sha256(header.getEncoded()))) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
  }

  private Cipher cipher(int mode, byte[] key, int keyEpoch, long nonceCounter)
      throws GeneralSecurityException {
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(
        mode,
        new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(TAG_BITS, context.nonce(keyEpoch, nonceCounter)));
    return cipher;
  }

  private static void updateAad(Cipher cipher, byte[] headerDigest, byte[] preamble) {
    cipher.updateAAD(AAD_DOMAIN);
    cipher.updateAAD(headerDigest);
    cipher.updateAAD(preamble);
  }

  private static byte[] containerPreamble(int keyEpoch, long nonceCounter, int plaintextLength) {
    if (keyEpoch <= 0 || nonceCounter <= 0 || plaintextLength < COMPACT_PLAINTEXT_MINIMUM_SIZE) {
      malformed();
    }
    return ByteBuffer.allocate(CONTAINER_PREAMBLE_SIZE)
        .order(ByteOrder.BIG_ENDIAN)
        .put(CONTAINER_MAGIC)
        .putShort((short) VERSION)
        .putShort((short) 0)
        .putInt(keyEpoch)
        .putLong(nonceCounter)
        .putInt(plaintextLength)
        .putInt(plaintextLength)
        .array();
  }

  private static int minimumPlaintextSize(int version) {
    return version == LEGACY_VERSION ? LEGACY_PLAINTEXT_FIXED_SIZE : COMPACT_PLAINTEXT_MINIMUM_SIZE;
  }

  private static boolean readPresence(ByteBuffer input) {
    byte value = input.get();
    if (value != 0 && value != 1) {
      malformed();
    }
    return value == 1;
  }

  private static void writeShort(ByteArrayOutputStream output, int value) {
    output.write(value >>> 8);
    output.write(value);
  }

  private static void writeInt(ByteArrayOutputStream output, int value) {
    output.write(value >>> 24);
    output.write(value >>> 16);
    output.write(value >>> 8);
    output.write(value);
  }

  private static void writeLong(ByteArrayOutputStream output, long value) {
    output.write((int) (value >>> 56));
    output.write((int) (value >>> 48));
    output.write((int) (value >>> 40));
    output.write((int) (value >>> 32));
    output.write((int) (value >>> 24));
    output.write((int) (value >>> 16));
    output.write((int) (value >>> 8));
    output.write((int) value);
  }

  private static long subtractExact(long value, long base) {
    return Math.subtractExact(value, base);
  }

  private static long addExact(long value, long delta) {
    return Math.addExact(value, delta);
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

  private static int checkedNonNegativeInt(long value) {
    return checkedInt(value);
  }

  private static int checkedUnsignedInt(long value) {
    if (value < 0 || value > 0xFFFF_FFFFL) {
      malformed();
    }
    return (int) value;
  }

  private static long checkedNonNegative(long value) {
    if (value < 0) {
      malformed();
    }
    return value;
  }

  private static long checkedPositiveLong(long value) {
    if (value <= 0) {
      malformed();
    }
    return value;
  }

  private static boolean allZero(byte[] value) {
    int aggregate = 0;
    for (byte current : value) {
      aggregate |= current;
    }
    return aggregate == 0;
  }

  private static byte[] readBytes(ByteBuffer input, int length) {
    byte[] value = new byte[length];
    input.get(value);
    return value;
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
