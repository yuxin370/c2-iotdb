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

import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Encoder/parser for the bounded ASC1 authenticated segment container. */
public final class AuthenticatedSegmentContainerCodec {

  public static final int HEADER_SIZE = 36;
  public static final int MAX_CONTAINER_SIZE = 64 * 1024 * 1024;
  private static final byte[] MAGIC = "ASC1".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] AAD_DOMAIN = "CCDB-DIRECTORY1\0".getBytes(StandardCharsets.US_ASCII);
  private static final int VERSION = 1;
  private static final int PERFORMANCE_FLAG = 1;
  private static final int TAG_SIZE = SegmentDescriptor.GCM_TAG_SIZE;
  private static final int TAG_BITS = TAG_SIZE * Byte.SIZE;
  private static final int DEFAULT_DIRECTORY_CACHE_ENTRIES = 64;

  private final FileCryptoContext context;
  private final AuthenticatedDirectoryCache directoryCache;

  public AuthenticatedSegmentContainerCodec(FileCryptoContext context) {
    this.context = context;
    directoryCache = new AuthenticatedDirectoryCache(DEFAULT_DIRECTORY_CACHE_ENTRIES);
  }

  public ByteBuffer seal(
      SegmentDirectory directory,
      List<EncryptedSegment> segments,
      LeakageMode leakageMode,
      int directoryKeyEpoch,
      long directoryNonceCounter) {
    if (directory == null || segments == null || leakageMode == null) {
      malformed();
    }
    context.verifyIdentity(directory.getPageIdentity());
    verifyFrames(directory, segments);
    byte[] plaintextDirectory = SegmentDirectoryCodec.serialize(directory);
    byte[] header =
        header(
            leakageMode,
            plaintextDirectory.length,
            segments.size(),
            directory.getCiphertextAreaLength(),
            directoryKeyEpoch,
            directoryNonceCounter);
    byte[] storedDirectory = null;
    byte[] tag = null;
    try {
      Cipher cipher =
          directoryCipher(Cipher.ENCRYPT_MODE, directoryKeyEpoch, directoryNonceCounter);
      updateDirectoryAad(
          cipher, header, directory.getPageIdentity(), leakageMode, plaintextDirectory);
      byte[] result =
          cipher.doFinal(leakageMode == LeakageMode.STRICT ? plaintextDirectory : new byte[0]);
      if (leakageMode == LeakageMode.STRICT) {
        storedDirectory = Arrays.copyOf(result, result.length - TAG_SIZE);
        tag = Arrays.copyOfRange(result, result.length - TAG_SIZE, result.length);
      } else {
        storedDirectory = Arrays.copyOf(plaintextDirectory, plaintextDirectory.length);
        tag = result;
      }
      long totalLength =
          checkedAdd(
              HEADER_SIZE + (long) storedDirectory.length + TAG_SIZE,
              directory.getCiphertextAreaLength());
      if (totalLength > MAX_CONTAINER_SIZE || totalLength > Integer.MAX_VALUE) {
        malformed();
      }
      ByteBuffer output = ByteBuffer.allocate((int) totalLength).order(ByteOrder.BIG_ENDIAN);
      output.put(header).put(storedDirectory).put(tag);
      for (EncryptedSegment segment : segments) {
        output.put(segment.getCiphertext());
      }
      output.flip();
      return output.asReadOnlyBuffer();
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    } finally {
      Arrays.fill(plaintextDirectory, (byte) 0);
      if (storedDirectory != null) {
        Arrays.fill(storedDirectory, (byte) 0);
      }
      if (tag != null) {
        Arrays.fill(tag, (byte) 0);
      }
    }
  }

  public AuthenticatedSegmentContainer open(ByteBuffer source, PageIdentity expectedIdentity) {
    return open(source, expectedIdentity, QueryExecutionTelemetry.NONE);
  }

  public AuthenticatedSegmentContainer open(
      ByteBuffer source, PageIdentity expectedIdentity, QueryExecutionTelemetry queryTelemetry) {
    if (queryTelemetry == null) {
      malformed();
    }
    if (source == null || expectedIdentity == null || source.remaining() > MAX_CONTAINER_SIZE) {
      malformed();
    }
    ByteBuffer input = source.slice().asReadOnlyBuffer();
    if (input.remaining() < HEADER_SIZE) {
      malformed();
    }
    ByteBuffer header = input.duplicate();
    header.limit(HEADER_SIZE);
    int directoryRecordLength = authenticatedDirectoryRecordLength(header);
    if (directoryRecordLength > input.remaining()) {
      malformed();
    }
    ByteBuffer authenticatedRecord = input.duplicate();
    authenticatedRecord.limit(directoryRecordLength);
    AuthenticatedSegmentContainer container =
        openDirectory(authenticatedRecord, expectedIdentity, source.remaining(), queryTelemetry);
    input.position(directoryRecordLength);
    List<EncryptedSegment> segments =
        materializeAndPreflight(container.getDirectory(), input.slice().asReadOnlyBuffer());
    container.installSegments(segments);
    context
        .telemetry()
        .record(
            SecureTelemetry.Event.CIPHERTEXT_PREFLIGHT_VERIFIED,
            segments.size(),
            container.getDirectory().getCiphertextAreaLength());
    source.position(source.position() + source.remaining());
    return container;
  }

  /** Returns the exact ASC1 header/directory/tag length without reading the ciphertext area. */
  public static int authenticatedDirectoryRecordLength(ByteBuffer encodedHeader) {
    if (encodedHeader == null || encodedHeader.remaining() != HEADER_SIZE) {
      malformed();
    }
    byte[] header = readBytes(encodedHeader.slice(), HEADER_SIZE);
    return authenticatedRecordLength(parseHeader(header));
  }

  /**
   * Authenticates only the ASC1 header/directory/tag prefix for a container of {@code totalLength}.
   */
  public AuthenticatedSegmentContainer openDirectory(
      ByteBuffer authenticatedRecord, PageIdentity expectedIdentity, long totalLength) {
    return openDirectory(
        authenticatedRecord, expectedIdentity, totalLength, QueryExecutionTelemetry.NONE);
  }

  public AuthenticatedSegmentContainer openDirectory(
      ByteBuffer authenticatedRecord,
      PageIdentity expectedIdentity,
      long totalLength,
      QueryExecutionTelemetry queryTelemetry) {
    if (authenticatedRecord == null
        || expectedIdentity == null
        || queryTelemetry == null
        || totalLength < 0
        || totalLength > MAX_CONTAINER_SIZE) {
      malformed();
    }
    context.verifyIdentity(expectedIdentity);
    ByteBuffer input = authenticatedRecord.slice().order(ByteOrder.BIG_ENDIAN);
    byte[] storedDirectory = null;
    byte[] tag = null;
    byte[] plaintextDirectory = null;
    long indexStartNanos = System.nanoTime();
    long aeadStartNanos = -1;
    long ciphertextPayloadBytes = 0;
    long aadBytes = 0;
    boolean indexAuthenticated = false;
    try {
      byte[] header = readBytes(input, HEADER_SIZE);
      Header parsed = parseHeader(header);
      int expectedRecordLength = authenticatedRecordLength(parsed);
      long expectedLength = checkedAdd(expectedRecordLength, parsed.ciphertextAreaLength);
      if (expectedLength != totalLength
          || authenticatedRecord.remaining() != expectedRecordLength) {
        malformed();
      }
      storedDirectory = readBytes(input, parsed.directoryStoredLength);
      tag = readBytes(input, TAG_SIZE);
      if (input.hasRemaining()) {
        malformed();
      }
      ByteBuffer cacheRecord =
          ByteBuffer.allocate(HEADER_SIZE + parsed.directoryStoredLength + TAG_SIZE)
              .put(header)
              .put(storedDirectory)
              .put(tag);
      cacheRecord.flip();
      SegmentDirectory directory = directoryCache.get(expectedIdentity, cacheRecord);
      if (directory == null) {
        context
            .telemetry()
            .record(SecureTelemetry.Event.DIRECTORY_CACHE_MISS, 1, cacheRecord.remaining());
        ciphertextPayloadBytes =
            parsed.leakageMode == LeakageMode.STRICT ? storedDirectory.length : 0;
        aadBytes =
            Math.addExact(
                Math.addExact(AAD_DOMAIN.length + HEADER_SIZE, expectedIdentity.serialize().length),
                parsed.leakageMode == LeakageMode.PERFORMANCE ? storedDirectory.length : 0);
        aeadStartNanos = System.nanoTime();
        Cipher cipher =
            directoryCipher(
                Cipher.DECRYPT_MODE,
                parsed.directoryKeyEpoch,
                parsed.directoryNonceCounter,
                queryTelemetry);
        updateDirectoryAad(cipher, header, expectedIdentity, parsed.leakageMode, storedDirectory);
        if (parsed.leakageMode == LeakageMode.STRICT) {
          plaintextDirectory = cipher.doFinal(join(storedDirectory, tag));
        } else {
          byte[] empty = cipher.doFinal(tag);
          if (empty.length != 0) {
            malformed();
          }
          plaintextDirectory = Arrays.copyOf(storedDirectory, storedDirectory.length);
        }
        queryTelemetry.recordDirectoryAeadSuccess(
            ciphertextPayloadBytes,
            aadBytes,
            parsed.leakageMode == LeakageMode.STRICT ? plaintextDirectory.length : 0,
            1,
            System.nanoTime() - aeadStartNanos);
        queryTelemetry.recordPlaintextBufferBytes(plaintextDirectory.length);
        directory =
            SegmentDirectoryCodec.deserialize(
                ByteBuffer.wrap(plaintextDirectory), expectedIdentity);
      } else {
        context
            .telemetry()
            .record(SecureTelemetry.Event.DIRECTORY_CACHE_HIT, 1, cacheRecord.remaining());
        queryTelemetry.recordDirectoryAeadCacheHit();
      }
      if (!MessageDigest.isEqual(
          expectedIdentity.serialize(), directory.getPageIdentity().serialize())) {
        throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
      }
      if (parsed.segmentCount != directory.getEntries().size()
          || parsed.ciphertextAreaLength != directory.getCiphertextAreaLength()) {
        malformed();
      }
      if (plaintextDirectory != null) {
        directoryCache.put(expectedIdentity, cacheRecord, directory);
      }
      context.telemetry().record(SecureTelemetry.Event.DIRECTORY_VERIFIED, 1, expectedRecordLength);
      indexAuthenticated = true;
      return new AuthenticatedSegmentContainer(
          parsed.leakageMode,
          parsed.directoryKeyEpoch,
          parsed.directoryNonceCounter,
          directory,
          authenticatedRecord);
    } catch (AEADBadTagException e) {
      queryTelemetry.recordDirectoryAeadFailure(
          ciphertextPayloadBytes,
          aadBytes,
          1,
          aeadStartNanos < 0 ? 0 : System.nanoTime() - aeadStartNanos);
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    } catch (GeneralSecurityException e) {
      queryTelemetry.recordDirectoryAeadFailure(
          ciphertextPayloadBytes,
          aadBytes,
          1,
          aeadStartNanos < 0 ? 0 : System.nanoTime() - aeadStartNanos);
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } finally {
      queryTelemetry.recordAuthenticatedIndexLookup(System.nanoTime() - indexStartNanos);
      queryTelemetry.recordAuthenticatedIndexResult(indexAuthenticated);
      if (storedDirectory != null) {
        Arrays.fill(storedDirectory, (byte) 0);
      }
      if (tag != null) {
        Arrays.fill(tag, (byte) 0);
      }
      if (plaintextDirectory != null) {
        Arrays.fill(plaintextDirectory, (byte) 0);
      }
    }
  }

  /** Verifies and installs only query-selected frames into a sparse container. */
  public void installSelectedFrames(
      AuthenticatedSegmentContainer container, List<EncryptedSegment> segments) {
    if (container == null || segments == null) {
      malformed();
    }
    List<SegmentDirectory.Entry> entries = container.getDirectory().getEntries();
    for (EncryptedSegment segment : segments) {
      if (segment == null) {
        malformed();
      }
      int ordinal = segment.getDescriptor().getSegmentOrdinal();
      if (ordinal < 0 || ordinal >= entries.size()) {
        malformed();
      }
      SegmentDirectory.Entry entry = entries.get(ordinal);
      if (!MessageDigest.isEqual(
              entry.getDescriptor().serialize(), segment.getDescriptor().serialize())
          || !entry.digestMatches(SegmentHashes.sha256(segment.getCiphertext()))) {
        throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED);
      }
    }
    container.installSegments(segments);
    long bytes = 0;
    for (EncryptedSegment segment : segments) {
      bytes = Math.addExact(bytes, segment.getDescriptor().getCiphertextLength());
    }
    context
        .telemetry()
        .record(SecureTelemetry.Event.CIPHERTEXT_PREFLIGHT_VERIFIED, segments.size(), bytes);
  }

  private void verifyFrames(SegmentDirectory directory, List<EncryptedSegment> segments) {
    List<SegmentDirectory.Entry> entries = directory.getEntries();
    if (segments.size() != entries.size()) {
      malformed();
    }
    for (int i = 0; i < entries.size(); i++) {
      SegmentDirectory.Entry entry = entries.get(i);
      EncryptedSegment segment = segments.get(i);
      if (!MessageDigest.isEqual(
              entry.getDescriptor().serialize(), segment.getDescriptor().serialize())
          || !entry.digestMatches(SegmentHashes.sha256(segment.getCiphertext()))) {
        throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED);
      }
    }
  }

  private static List<EncryptedSegment> materializeAndPreflight(
      SegmentDirectory directory, ByteBuffer ciphertextArea) {
    if (ciphertextArea.remaining() != directory.getCiphertextAreaLength()) {
      malformed();
    }
    List<EncryptedSegment> segments = new ArrayList<>(directory.getEntries().size());
    for (SegmentDirectory.Entry entry : directory.getEntries()) {
      SegmentDescriptor descriptor = entry.getDescriptor();
      ByteBuffer frame = ciphertextArea.asReadOnlyBuffer();
      int offset = checkedArrayIndex(descriptor.getCiphertextOffset());
      int end =
          checkedArrayIndex(
              checkedAdd(descriptor.getCiphertextOffset(), descriptor.getCiphertextLength()));
      frame.position(offset).limit(end);
      ByteBuffer boundedFrame = frame.slice().asReadOnlyBuffer();
      if (!entry.digestMatches(SegmentHashes.sha256(boundedFrame))) {
        throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED);
      }
      segments.add(new EncryptedSegment(descriptor, boundedFrame));
    }
    return segments;
  }

  private Cipher directoryCipher(int mode, int keyEpoch, long nonceCounter)
      throws GeneralSecurityException {
    return directoryCipher(mode, keyEpoch, nonceCounter, QueryExecutionTelemetry.NONE);
  }

  private Cipher directoryCipher(
      int mode, int keyEpoch, long nonceCounter, QueryExecutionTelemetry queryTelemetry)
      throws GeneralSecurityException {
    Cipher cipher = context.cipher();
    context.initCipher(
        cipher,
        mode,
        KeyPurpose.DIRECTORY,
        keyEpoch,
        new GCMParameterSpec(TAG_BITS, context.nonce(keyEpoch, nonceCounter)),
        queryTelemetry);
    return cipher;
  }

  private static void updateDirectoryAad(
      Cipher cipher,
      byte[] header,
      PageIdentity identity,
      LeakageMode mode,
      byte[] storedOrPlaintextDirectory) {
    cipher.updateAAD(AAD_DOMAIN);
    cipher.updateAAD(header);
    cipher.updateAAD(identity.serialize());
    if (mode == LeakageMode.PERFORMANCE) {
      cipher.updateAAD(storedOrPlaintextDirectory);
    }
  }

  private static byte[] header(
      LeakageMode mode,
      int directoryStoredLength,
      int segmentCount,
      long ciphertextAreaLength,
      int directoryKeyEpoch,
      long directoryNonceCounter) {
    if (directoryStoredLength < 0
        || directoryStoredLength > SegmentDirectoryCodec.MAX_DIRECTORY_SIZE
        || segmentCount <= 0
        || segmentCount > SegmentDirectory.MAX_SEGMENTS
        || ciphertextAreaLength < 0
        || directoryKeyEpoch <= 0
        || directoryNonceCounter <= 0) {
      malformed();
    }
    return ByteBuffer.allocate(HEADER_SIZE)
        .order(ByteOrder.BIG_ENDIAN)
        .put(MAGIC)
        .putShort((short) VERSION)
        .putShort((short) (mode == LeakageMode.PERFORMANCE ? PERFORMANCE_FLAG : 0))
        .putInt(directoryStoredLength)
        .putInt(segmentCount)
        .putLong(ciphertextAreaLength)
        .putInt(directoryKeyEpoch)
        .putLong(directoryNonceCounter)
        .array();
  }

  private static Header parseHeader(byte[] header) {
    ByteBuffer input = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN);
    if (!MessageDigest.isEqual(readBytes(input, MAGIC.length), MAGIC)) {
      malformed();
    }
    if (Short.toUnsignedInt(input.getShort()) != VERSION) {
      throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
    }
    int flags = Short.toUnsignedInt(input.getShort());
    if ((flags & ~PERFORMANCE_FLAG) != 0) {
      malformed();
    }
    LeakageMode mode =
        (flags & PERFORMANCE_FLAG) == 0 ? LeakageMode.STRICT : LeakageMode.PERFORMANCE;
    int directoryLength = input.getInt();
    int segmentCount = input.getInt();
    long areaLength = input.getLong();
    int keyEpoch = input.getInt();
    long nonceCounter = input.getLong();
    if (directoryLength < 0
        || directoryLength > SegmentDirectoryCodec.MAX_DIRECTORY_SIZE
        || segmentCount <= 0
        || segmentCount > SegmentDirectory.MAX_SEGMENTS
        || areaLength < 0
        || keyEpoch <= 0
        || nonceCounter <= 0) {
      malformed();
    }
    return new Header(mode, directoryLength, segmentCount, areaLength, keyEpoch, nonceCounter);
  }

  private static byte[] join(byte[] first, byte[] second) {
    byte[] joined = Arrays.copyOf(first, first.length + second.length);
    System.arraycopy(second, 0, joined, first.length, second.length);
    return joined;
  }

  private static int authenticatedRecordLength(Header header) {
    return HEADER_SIZE + header.directoryStoredLength + TAG_SIZE;
  }

  private static byte[] readBytes(ByteBuffer input, int length) {
    byte[] result = new byte[length];
    input.get(result);
    return result;
  }

  private static int checkedArrayIndex(long value) {
    if (value < 0 || value > Integer.MAX_VALUE) {
      malformed();
    }
    return (int) value;
  }

  private static long checkedAdd(long left, long right) {
    return Math.addExact(left, right);
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  private static final class Header {
    private final LeakageMode leakageMode;
    private final int directoryStoredLength;
    private final int segmentCount;
    private final long ciphertextAreaLength;
    private final int directoryKeyEpoch;
    private final long directoryNonceCounter;

    private Header(
        LeakageMode leakageMode,
        int directoryStoredLength,
        int segmentCount,
        long ciphertextAreaLength,
        int directoryKeyEpoch,
        long directoryNonceCounter) {
      this.leakageMode = leakageMode;
      this.directoryStoredLength = directoryStoredLength;
      this.segmentCount = segmentCount;
      this.ciphertextAreaLength = ciphertextAreaLength;
      this.directoryKeyEpoch = directoryKeyEpoch;
      this.directoryNonceCounter = directoryNonceCounter;
    }
  }
}
