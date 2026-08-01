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
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/** Bounded parser and AES-GCM authenticator for the amended CryptoHeaderV1.1 format. */
public final class CryptoHeaderCodec {

  public static final int MAX_HEADER_SIZE = 1024 * 1024;
  public static final int OPTIONAL_EXTERNAL_GENERATION_ABSENT = 1;
  public static final long EXTERNAL_GENERATION_UNAVAILABLE = -1L;

  private static final byte[] MAGIC = "CSH1".getBytes(StandardCharsets.US_ASCII);
  private static final int MAJOR = 1;
  private static final int MINOR = 1;
  private static final int MAX_KEY_ID_SIZE = 4096;
  private static final int MAX_WRAP_FIELD_SIZE = 64 * 1024;
  private static final int FIXED_PREAMBLE_SIZE = 71;
  private static final int TAG_SIZE = SegmentDescriptor.GCM_TAG_SIZE;
  private static final int MIN_HEADER_SIZE = FIXED_PREAMBLE_SIZE + TAG_SIZE;
  private static final byte[] HEADER_NONCE =
      ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).putInt(0x48445231).putLong(0).array();
  private static final String TRANSFORMATION = "AES/GCM/NoPadding";

  private CryptoHeaderCodec() {}

  public static CryptoHeaderV1 seal(
      int requiredFlags,
      int optionalFlags,
      int headerKeyEpoch,
      byte[] fileId,
      long fileEpoch,
      long externalGeneration,
      LeakageMode leakageMode,
      byte[] keyId,
      byte[] wrapMetadata,
      byte[] wrappedRootDek,
      byte[] rootDek) {
    validateFields(
        requiredFlags,
        optionalFlags,
        headerKeyEpoch,
        fileId,
        externalGeneration,
        leakageMode,
        keyId,
        wrapMetadata,
        wrappedRootDek);
    int totalLength =
        checkedLength(
            FIXED_PREAMBLE_SIZE,
            keyId.length,
            wrapMetadata.length,
            wrappedRootDek.length,
            TAG_SIZE);
    ByteBuffer preamble = ByteBuffer.allocate(totalLength - TAG_SIZE).order(ByteOrder.BIG_ENDIAN);
    preamble
        .put(MAGIC)
        .putInt(totalLength)
        .putShort((short) MAJOR)
        .putShort((short) MINOR)
        .putInt(requiredFlags)
        .putInt(optionalFlags)
        .putInt(headerKeyEpoch)
        .put(fileId)
        .putLong(fileEpoch)
        .putLong(externalGeneration)
        .put(leakageMode.getId())
        .put((byte) 1)
        .put((byte) 1)
        .put((byte) 1)
        .put((byte) 0)
        .putShort((short) keyId.length)
        .putInt(wrapMetadata.length)
        .putInt(wrappedRootDek.length)
        .put(keyId)
        .put(wrapMetadata)
        .put(wrappedRootDek);
    byte[] preambleBytes = preamble.array();
    byte[] tag =
        authenticate(
            Cipher.ENCRYPT_MODE, fileId, fileEpoch, headerKeyEpoch, rootDek, preambleBytes, null);
    byte[] encoded = Arrays.copyOf(preambleBytes, totalLength);
    System.arraycopy(tag, 0, encoded, preambleBytes.length, tag.length);
    return verify(parse(ByteBuffer.wrap(encoded)), rootDek);
  }

  public static UnverifiedCryptoHeader parse(ByteBuffer source) {
    if (source == null || source.remaining() < MIN_HEADER_SIZE) {
      malformed();
    }
    ByteBuffer input = source.slice().order(ByteOrder.BIG_ENDIAN);
    try {
      if (!MessageDigest.isEqual(readBytes(input, MAGIC.length), MAGIC)) {
        malformed();
      }
      int totalLength = input.getInt();
      if (totalLength < MIN_HEADER_SIZE
          || totalLength > MAX_HEADER_SIZE
          || totalLength > source.remaining()) {
        malformed();
      }
      input.limit(totalLength);
      if (Short.toUnsignedInt(input.getShort()) != MAJOR
          || Short.toUnsignedInt(input.getShort()) != MINOR) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      int requiredFlags = input.getInt();
      if (requiredFlags != 0) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      int optionalFlags = input.getInt();
      int headerKeyEpoch = input.getInt();
      byte[] fileId = readBytes(input, 16);
      long fileEpoch = input.getLong();
      long externalGeneration = input.getLong();
      LeakageMode leakageMode = LeakageMode.fromId(input.get());
      if (input.get() != 1 || input.get() != 1 || input.get() != 1) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      if (input.get() != 0) {
        malformed();
      }
      int keyIdLength = Short.toUnsignedInt(input.getShort());
      int wrapMetadataLength = input.getInt();
      int wrappedRootDekLength = input.getInt();
      if (keyIdLength == 0
          || keyIdLength > MAX_KEY_ID_SIZE
          || wrapMetadataLength < 0
          || wrapMetadataLength > MAX_WRAP_FIELD_SIZE
          || wrappedRootDekLength <= 0
          || wrappedRootDekLength > MAX_WRAP_FIELD_SIZE
          || checkedLength(
                  FIXED_PREAMBLE_SIZE,
                  keyIdLength,
                  wrapMetadataLength,
                  wrappedRootDekLength,
                  TAG_SIZE)
              != totalLength) {
        malformed();
      }
      byte[] keyId = readBytes(input, keyIdLength);
      validateUtf8(keyId);
      byte[] wrapMetadata = readBytes(input, wrapMetadataLength);
      byte[] wrappedRootDek = readBytes(input, wrappedRootDekLength);
      int preambleLength = totalLength - TAG_SIZE;
      byte[] encoded = new byte[totalLength];
      ByteBuffer encodedSource = source.duplicate();
      encodedSource.limit(source.position() + totalLength);
      encodedSource.get(encoded);
      byte[] preamble = Arrays.copyOf(encoded, preambleLength);
      byte[] tag = Arrays.copyOfRange(encoded, preambleLength, totalLength);
      validateFields(
          requiredFlags,
          optionalFlags,
          headerKeyEpoch,
          fileId,
          externalGeneration,
          leakageMode,
          keyId,
          wrapMetadata,
          wrappedRootDek);
      source.position(source.position() + totalLength);
      return new UnverifiedCryptoHeader(
          requiredFlags,
          optionalFlags,
          headerKeyEpoch,
          fileId,
          fileEpoch,
          externalGeneration,
          leakageMode,
          keyId,
          wrapMetadata,
          wrappedRootDek,
          preamble,
          tag,
          encoded);
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  public static CryptoHeaderV1 verify(UnverifiedCryptoHeader header, byte[] rootDek) {
    if (header == null) {
      malformed();
    }
    authenticate(
        Cipher.DECRYPT_MODE,
        header.getFileId(),
        header.getFileEpoch(),
        header.getHeaderKeyEpoch(),
        rootDek,
        header.getAuthenticationPreamble(),
        header.getHeaderTag());
    return new CryptoHeaderV1(header);
  }

  public static byte[] keyWrapContext(
      byte[] fileId, long fileEpoch, int headerKeyEpoch, byte[] keyId) {
    if (fileId == null
        || fileId.length != 16
        || headerKeyEpoch <= 0
        || keyId == null
        || keyId.length == 0
        || keyId.length > MAX_KEY_ID_SIZE) {
      malformed();
    }
    byte[] keyIdDigest = sha256(keyId);
    return ByteBuffer.allocate(1 + 16 + Long.BYTES + Integer.BYTES + keyIdDigest.length)
        .order(ByteOrder.BIG_ENDIAN)
        .put((byte) 6)
        .put(fileId)
        .putLong(fileEpoch)
        .putInt(headerKeyEpoch)
        .put(keyIdDigest)
        .array();
  }

  private static byte[] authenticate(
      int mode,
      byte[] fileId,
      long fileEpoch,
      int headerKeyEpoch,
      byte[] rootDek,
      byte[] preamble,
      byte[] tag) {
    byte[] key = null;
    try (FileCryptoContext context = new FileCryptoContext(fileId, fileEpoch, rootDek)) {
      key = context.deriveKey(KeyPurpose.HEADER, headerKeyEpoch);
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(
          mode,
          new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(TAG_SIZE * Byte.SIZE, HEADER_NONCE));
      cipher.updateAAD(preamble);
      byte[] result = cipher.doFinal(mode == Cipher.ENCRYPT_MODE ? new byte[0] : tag);
      if (mode == Cipher.DECRYPT_MODE && result.length != 0) {
        malformed();
      }
      return result;
    } catch (AEADBadTagException e) {
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(
          mode == Cipher.ENCRYPT_MODE
              ? SecureFormatError.KEY_UNAVAILABLE
              : SecureFormatError.AUTHENTICATION_FAILED,
          e);
    } finally {
      if (key != null) {
        Arrays.fill(key, (byte) 0);
      }
    }
  }

  private static void validateFields(
      int requiredFlags,
      int optionalFlags,
      int headerKeyEpoch,
      byte[] fileId,
      long externalGeneration,
      LeakageMode leakageMode,
      byte[] keyId,
      byte[] wrapMetadata,
      byte[] wrappedRootDek) {
    boolean externalAbsent = (optionalFlags & OPTIONAL_EXTERNAL_GENERATION_ABSENT) != 0;
    if (requiredFlags != 0
        || headerKeyEpoch <= 0
        || fileId == null
        || fileId.length != 16
        || leakageMode == null
        || keyId == null
        || keyId.length == 0
        || keyId.length > MAX_KEY_ID_SIZE
        || wrapMetadata == null
        || wrapMetadata.length > MAX_WRAP_FIELD_SIZE
        || wrappedRootDek == null
        || wrappedRootDek.length == 0
        || wrappedRootDek.length > MAX_WRAP_FIELD_SIZE
        || externalAbsent != (externalGeneration == EXTERNAL_GENERATION_UNAVAILABLE)) {
      malformed();
    }
    validateUtf8(keyId);
  }

  private static int checkedLength(int... parts) {
    int total = 0;
    for (int part : parts) {
      total = Math.addExact(total, part);
    }
    if (total > MAX_HEADER_SIZE) {
      malformed();
    }
    return total;
  }

  private static void validateUtf8(byte[] value) {
    try {
      StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(value));
    } catch (CharacterCodingException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static byte[] sha256(byte[] value) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(value);
    } catch (NoSuchAlgorithmException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    }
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
