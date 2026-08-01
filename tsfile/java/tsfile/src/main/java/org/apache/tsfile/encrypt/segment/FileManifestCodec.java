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
  private static final int PLAINTEXT_FIXED_SIZE = 268;
  private static final byte[] CONTAINER_MAGIC = "AMF1".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] PLAINTEXT_MAGIC = "MPL1".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] AAD_DOMAIN = "CCDB-MANIFEST-1\0".getBytes(StandardCharsets.US_ASCII);
  private static final int VERSION = 1;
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
      if (Short.toUnsignedInt(fields.getShort()) != VERSION) {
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
          || plaintextLength < PLAINTEXT_FIXED_SIZE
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
    int size =
        Math.addExact(
            PLAINTEXT_FIXED_SIZE,
            Math.multiplyExact(manifest.getPages().size(), FileManifestV1.PAGE_RECORD_SIZE));
    if (size + CONTAINER_PREAMBLE_SIZE + TAG_SIZE > MAX_MANIFEST_SIZE) {
      malformed();
    }
    ByteBuffer output = ByteBuffer.allocate(size).order(ByteOrder.BIG_ENDIAN);
    output
        .put(PLAINTEXT_MAGIC)
        .putShort((short) VERSION)
        .putShort((short) 0)
        .put(manifest.getFileId())
        .putLong(manifest.getFileEpoch())
        .putLong(manifest.getExternalGeneration())
        .putInt(manifest.getGeneration())
        .putInt(FileManifestV1.COMPLETION_MARKER)
        .put(manifest.getCryptoHeaderDigest())
        .put(manifest.getLatestEpochRecordDigest())
        .put(manifest.getPreviousManifestRoot())
        .putLong(manifest.getStandardMetadataOffset())
        .putLong(manifest.getStandardMetadataLength())
        .put(manifest.getStandardMetadataDigest())
        .putLong(manifest.getTotalPageCount())
        .putLong(manifest.getTotalDirectoryCount())
        .putLong(manifest.getTotalSegmentCount())
        .putLong(manifest.getTotalLogicalEnd())
        .put(manifest.getLeakageMode().getId())
        .put(new byte[3])
        .putInt(manifest.getApprovedFlags())
        .putInt(manifest.getPages().size());
    for (FileManifestV1.PageRecord page : manifest.getPages()) {
      output.put(page.serialize());
    }
    output.put(manifest.getDirectoryRoot());
    return output.array();
  }

  static FileManifestV1 deserializePlaintext(ByteBuffer source) {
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
                  PLAINTEXT_FIXED_SIZE,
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
          || !MessageDigest.isEqual(claimedDirectoryRoot, manifest.getDirectoryRoot())) {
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
    if (keyEpoch <= 0 || nonceCounter <= 0 || plaintextLength < PLAINTEXT_FIXED_SIZE) {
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
