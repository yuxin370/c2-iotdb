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

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class AuthenticatedSegmentCodecTest {

  private static final byte[] FILE_ID = hex("00112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

  @Test
  public void testCanonicalDescriptorAndAadRoundTrip() {
    byte[] plaintext = "encoded-pack".getBytes(StandardCharsets.UTF_8);
    SegmentDescriptor descriptor = descriptor(SegmentKind.TS2DIFF_PACKS, 4, plaintext.length);

    byte[] serialized = descriptor.serialize();
    assertEquals(216, serialized.length);
    assertEquals(236, AadEncoder.encodeSegment(descriptor).length);

    SegmentDescriptor restored = SegmentDescriptor.deserialize(ByteBuffer.wrap(serialized));
    assertArrayEquals(serialized, restored.serialize());
    assertEquals(SegmentKind.TS2DIFF_PACKS, restored.getSegmentKind());
    assertEquals(128, restored.getLogicalCount());
    assertEquals(7, restored.getCodecParameter0());
  }

  @Test
  public void testRfc5869Sha256Vector() {
    byte[] inputKeyMaterial = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    byte[] salt = hex("000102030405060708090a0b0c");
    byte[] info = hex("f0f1f2f3f4f5f6f7f8f9");
    byte[] expectedPrk = hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    byte[] expectedOkm =
        hex(
            "3cb25f25faacd57a90434f64d0362f2a"
                + "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                + "34007208d5b887185865");

    byte[] prk = HkdfSha256.extract(salt, inputKeyMaterial);
    assertArrayEquals(expectedPrk, prk);
    assertArrayEquals(expectedOkm, HkdfSha256.expand(prk, info, 42));
  }

  @Test
  public void testThreeEncodingKindsUseOneCodec() {
    assertByteArrayRoundTrip(SegmentKind.RLE_RUNS, 2, "complete-rle-run");
    assertRoundTrip(SegmentKind.DICT_IDS, 1, "complete-dictionary-id-run");
    assertRoundTrip(SegmentKind.TS2DIFF_PACKS, 4, "complete-ts2diff-pack");
  }

  @Test
  public void testTamperAndDescriptorSwapFailClosed() {
    byte[] plaintext = "authenticated compressed bytes".getBytes(StandardCharsets.UTF_8);
    SegmentDescriptor descriptor = descriptor(SegmentKind.RLE_RUNS, 2, plaintext.length);
    try (FileCryptoContext context = context(ROOT_DEK)) {
      AuthenticatedSegmentCodec codec = new AuthenticatedSegmentCodec(context);
      EncryptedSegment encrypted = codec.seal(descriptor, ByteBuffer.wrap(plaintext));
      byte[] tampered = bytes(encrypted.getCiphertext());
      tampered[tampered.length - 1] ^= 1;

      SecureFormatException tamperFailure =
          assertThrows(
              SecureFormatException.class,
              () -> codec.open(new EncryptedSegment(descriptor, ByteBuffer.wrap(tampered))));
      assertEquals(SecureFormatError.AUTHENTICATION_FAILED, tamperFailure.getError());

      SegmentDescriptor moved = descriptor.toBuilder().pageOrdinal(9).build();
      SecureFormatException moveFailure =
          assertThrows(
              SecureFormatException.class,
              () -> codec.open(new EncryptedSegment(moved, encrypted.getCiphertext())));
      assertEquals(SecureFormatError.AUTHENTICATION_FAILED, moveFailure.getError());

      assertDescriptorTamperFails(codec, encrypted, descriptor.toBuilder().logicalStart(1).build());
      assertDescriptorTamperFails(
          codec, encrypted, descriptor.toBuilder().logicalCount(plaintext.length - 1).build());
      assertDescriptorTamperFails(
          codec, encrypted, descriptor.toBuilder().segmentOrdinal(3).build());
      assertDescriptorTamperFails(
          codec,
          encrypted,
          descriptor.toBuilder()
              .measurementIdentityCommitment(
                  SegmentHashes.sha256(
                      ByteBuffer.wrap("other-column".getBytes(StandardCharsets.UTF_8))))
              .build());
    }
  }

  private static void assertDescriptorTamperFails(
      AuthenticatedSegmentCodec codec,
      EncryptedSegment encrypted,
      SegmentDescriptor tamperedDescriptor) {
    SecureFormatException failure =
        assertThrows(
            SecureFormatException.class,
            () -> codec.open(new EncryptedSegment(tamperedDescriptor, encrypted.getCiphertext())));
    assertEquals(SecureFormatError.AUTHENTICATION_FAILED, failure.getError());
  }

  @Test
  public void testWrongKeyAndCrossFileIdentityFailClosed() {
    byte[] plaintext = "dictionary dependency".getBytes(StandardCharsets.UTF_8);
    SegmentDescriptor descriptor = descriptor(SegmentKind.DICT_VALUES, 1, plaintext.length);
    EncryptedSegment encrypted;
    try (FileCryptoContext writer = context(ROOT_DEK)) {
      encrypted =
          new AuthenticatedSegmentCodec(writer).seal(descriptor, ByteBuffer.wrap(plaintext));
    }

    byte[] wrongRoot = Arrays.copyOf(ROOT_DEK, ROOT_DEK.length);
    wrongRoot[0] ^= 1;
    try (FileCryptoContext wrongKey = context(wrongRoot)) {
      SecureFormatException failure =
          assertThrows(
              SecureFormatException.class,
              () -> new AuthenticatedSegmentCodec(wrongKey).open(encrypted));
      assertEquals(SecureFormatError.AUTHENTICATION_FAILED, failure.getError());
    }

    byte[] otherFileId = Arrays.copyOf(FILE_ID, FILE_ID.length);
    otherFileId[0] ^= 1;
    try (FileCryptoContext otherFile = new FileCryptoContext(otherFileId, 42, ROOT_DEK)) {
      otherFile.registerEpoch(1, 0x01020304);
      SecureFormatException failure =
          assertThrows(
              SecureFormatException.class,
              () -> new AuthenticatedSegmentCodec(otherFile).open(encrypted));
      assertEquals(SecureFormatError.IDENTITY_MISMATCH, failure.getError());
    }
  }

  @Test
  public void testNonceAllocatorNeverReusesOrWraps() {
    NonceAllocator allocator = new NonceAllocator(3, 0x10203040, 7, 8);
    assertEquals(7, allocator.allocate());
    assertEquals(8, allocator.allocate());
    SecureFormatException failure = assertThrows(SecureFormatException.class, allocator::allocate);
    assertEquals(SecureFormatError.NONCE_EXHAUSTED, failure.getError());

    NonceAllocator maximum = new NonceAllocator(4, 0x50607080, Long.MAX_VALUE, Long.MAX_VALUE);
    assertEquals(Long.MAX_VALUE, maximum.allocate());
    SecureFormatException wrapFailure =
        assertThrows(SecureFormatException.class, maximum::allocate);
    assertEquals(SecureFormatError.NONCE_EXHAUSTED, wrapFailure.getError());
  }

  @Test
  public void testParserRejectsReservedFieldAndTruncation() {
    byte[] serialized = descriptor(SegmentKind.RLE_RUNS, 2, 4).serialize();
    serialized[95] = 1;
    SecureFormatException reservedFailure =
        assertThrows(
            SecureFormatException.class,
            () -> SegmentDescriptor.deserialize(ByteBuffer.wrap(serialized)));
    assertEquals(SecureFormatError.MALFORMED_SECURE_FORMAT, reservedFailure.getError());

    SecureFormatException truncationFailure =
        assertThrows(
            SecureFormatException.class,
            () ->
                SegmentDescriptor.deserialize(
                    ByteBuffer.wrap(Arrays.copyOf(serialized, serialized.length - 1))));
    assertEquals(SecureFormatError.MALFORMED_SECURE_FORMAT, truncationFailure.getError());
  }

  @Test
  public void testStorageAndVerifiedStatesAreNotColumns() {
    assertFalse(Column.class.isAssignableFrom(EncryptedSegment.class));
    assertFalse(Column.class.isAssignableFrom(VerifiedCompressedSegment.class));
  }

  @Test
  public void testFileScopedCryptoCacheAndWipeablePoolAreBoundedCapabilities() {
    FileCryptoContext context = context(ROOT_DEK);
    AuthenticatedSegmentCodec codec = new AuthenticatedSegmentCodec(context);
    byte[] plaintext = "reusable plaintext buffer".getBytes(StandardCharsets.UTF_8);
    SegmentDescriptor first = descriptor(SegmentKind.TS2DIFF_PACKS, 4, plaintext.length);
    SegmentDescriptor second = first.toBuilder().segmentOrdinal(6).nonceCounter(7).build();

    EncryptedSegment firstEncrypted = codec.seal(first, plaintext);
    EncryptedSegment secondEncrypted = codec.seal(second, plaintext);
    assertFalse(
        Arrays.equals(
            bytes(firstEncrypted.getCiphertext()), bytes(secondEncrypted.getCiphertext())));
    assertEquals(1, context.derivedKeyCacheSizeForTest());
    assertSame(context.cipher(), context.cipher());

    try (VerifiedCompressedSegment opened = codec.open(firstEncrypted)) {
      assertArrayEquals(plaintext, bytes(opened.getPlaintext()));
    }
    assertEquals(plaintext.length, context.pooledPlaintextBytesForTest());
    byte[] pooled = context.borrowPlaintextBuffer(plaintext.length);
    for (byte value : pooled) {
      assertEquals(0, value);
    }
    Arrays.fill(pooled, (byte) 0x5A);
    context.releasePlaintextBuffer(pooled);
    assertEquals(plaintext.length, context.pooledPlaintextBytesForTest());

    byte[] outstanding = context.borrowPlaintextBuffer(plaintext.length);
    Arrays.fill(outstanding, (byte) 0x33);
    context.close();
    for (byte value : outstanding) {
      assertEquals(0, value);
    }
    assertEquals(0, context.derivedKeyCacheSizeForTest());
    assertEquals(0, context.pooledPlaintextBytesForTest());
    assertTrue(
        assertThrows(SecureFormatException.class, () -> codec.open(secondEncrypted)).getError()
            == SecureFormatError.KEY_UNAVAILABLE);
  }

  @Test
  public void testFileScopedCachesRemainBounded() {
    try (FileCryptoContext context = context(ROOT_DEK)) {
      for (int epoch = 2; epoch <= 129; epoch++) {
        context.registerEpoch(epoch, epoch);
        context.derivedKey(KeyPurpose.SEGMENT, epoch);
      }
      assertEquals(64, context.derivedKeyCacheSizeForTest());

      byte[][] buffers = new byte[300][];
      for (int index = 0; index < buffers.length; index++) {
        buffers[index] = context.borrowPlaintextBuffer(1);
      }
      for (byte[] buffer : buffers) {
        context.releasePlaintextBuffer(buffer);
      }
      assertEquals(256, context.pooledPlaintextBytesForTest());
    }
  }

  @Test
  public void testAuthenticatedSegmentLocalCompressionRoundTrip() throws Exception {
    byte[] plaintext = new byte[4096];
    Arrays.fill(plaintext, (byte) 0x2A);
    ByteBuffer frame =
        SegmentCompressionFrame.compressIfBeneficial(
            ByteBuffer.wrap(plaintext), CompressionType.SNAPPY);
    assertTrue(frame != null && frame.remaining() < plaintext.length);
    int frameLength = frame.remaining();
    long[] decompression = new long[3];
    QueryExecutionTelemetry queryTelemetry =
        new QueryExecutionTelemetry() {
          @Override
          public void recordOuterDecompression(
              long compressedBytes, long decompressedBytes, long nanos) {
            decompression[0]++;
            decompression[1] += compressedBytes;
            decompression[2] += decompressedBytes;
            assertTrue(nanos >= 0);
          }
        };

    SegmentDescriptor descriptor =
        descriptor(SegmentKind.TS2DIFF_PACKS, 4, frame.remaining()).toBuilder()
            .featureFlags(
                SegmentDescriptor.SEGMENT_LOCAL_COMPRESSION_LAYOUT
                    | SegmentDescriptor.SEGMENT_PAYLOAD_COMPRESSED)
            .compressionId(Byte.toUnsignedInt(CompressionType.SNAPPY.serialize()))
            .ciphertextLength(frame.remaining() + SegmentDescriptor.GCM_TAG_SIZE)
            .plaintextLength(frame.remaining())
            .build();
    try (FileCryptoContext context = context(ROOT_DEK)) {
      AuthenticatedSegmentCodec codec = new AuthenticatedSegmentCodec(context);
      EncryptedSegment encrypted = codec.seal(descriptor, frame);
      try (VerifiedCompressedSegment verified = codec.open(encrypted, queryTelemetry)) {
        assertArrayEquals(plaintext, bytes(verified.getPlaintext()));
      }
      assertArrayEquals(
          new long[] {1, frameLength - 2 * Integer.BYTES, plaintext.length}, decompression);
      assertEquals(plaintext.length + frameLength, context.pooledPlaintextBytesForTest());
      byte[] corrupt = bytes(encrypted.getCiphertext());
      corrupt[corrupt.length - 1] ^= 1;
      SecureFormatException failure =
          assertThrows(
              SecureFormatException.class,
              () ->
                  codec.open(
                      new EncryptedSegment(descriptor, ByteBuffer.wrap(corrupt)), queryTelemetry));
      assertEquals(SecureFormatError.AUTHENTICATION_FAILED, failure.getError());
      assertEquals(1, decompression[0]);
    }
  }

  @Test
  public void testProductionDispatchRejectsPrototypeFormats() {
    String previous = System.clearProperty(PrototypeFormatGuard.MIGRATION_PROPERTY);
    try {
      for (int magic : new int[] {0x4147434D, 0x5047434D}) {
        SecureFormatException failure =
            assertThrows(
                SecureFormatException.class,
                () ->
                    PrototypeFormatGuard.rejectProductionPrototype(
                        ByteBuffer.allocate(4).putInt(magic).flip()));
        assertEquals(SecureFormatError.PROTOTYPE_FORMAT_UNSUPPORTED, failure.getError());
      }
      PrototypeFormatGuard.rejectProductionPrototype(
          ByteBuffer.allocate(4).putInt(0x41534331).flip());
    } finally {
      if (previous != null) {
        System.setProperty(PrototypeFormatGuard.MIGRATION_PROPERTY, previous);
      }
    }
  }

  private static void assertRoundTrip(SegmentKind kind, int encodingId, String value) {
    byte[] plaintext = value.getBytes(StandardCharsets.UTF_8);
    SegmentDescriptor descriptor = descriptor(kind, encodingId, plaintext.length);
    try (FileCryptoContext context = context(ROOT_DEK)) {
      AuthenticatedSegmentCodec codec = new AuthenticatedSegmentCodec(context);
      EncryptedSegment encrypted = codec.seal(descriptor, ByteBuffer.wrap(plaintext));
      assertEquals(plaintext.length + 16, encrypted.getCiphertext().remaining());
      try (VerifiedCompressedSegment verified = codec.open(encrypted)) {
        assertArrayEquals(plaintext, bytes(verified.getPlaintext()));
        assertEquals(kind, verified.getDescriptor().getSegmentKind());
      }
    }
  }

  private static void assertByteArrayRoundTrip(SegmentKind kind, int encodingId, String value) {
    byte[] plaintext = value.getBytes(StandardCharsets.UTF_8);
    SegmentDescriptor descriptor = descriptor(kind, encodingId, plaintext.length);
    try (FileCryptoContext context = context(ROOT_DEK)) {
      AuthenticatedSegmentCodec codec = new AuthenticatedSegmentCodec(context);
      EncryptedSegment encrypted = codec.seal(descriptor, plaintext);
      try (VerifiedCompressedSegment verified = codec.open(encrypted)) {
        assertArrayEquals(plaintext, bytes(verified.getPlaintext()));
      }
    }
  }

  private static SegmentDescriptor descriptor(
      SegmentKind kind, int encodingId, int plaintextLength) {
    byte[] measurementCommitment = new byte[32];
    byte[] dependencyId = new byte[16];
    byte[] dependencyRoot = new byte[32];
    Arrays.fill(measurementCommitment, (byte) 0x5A);
    Arrays.fill(dependencyId, (byte) 0x33);
    Arrays.fill(dependencyRoot, (byte) 0x44);
    return SegmentDescriptor.builder()
        .segmentKind(kind)
        .featureFlags(0)
        .fileId(FILE_ID)
        .fileEpoch(42)
        .manifestGeneration(1)
        .keyEpoch(1)
        .chunkGroupOrdinal(2)
        .chunkOrdinal(3)
        .pageOrdinal(4)
        .columnOrdinal(1)
        .measurementIdentityCommitment(measurementCommitment)
        .encodingId(encodingId)
        .dataTypeId(1)
        .compressionId(0)
        .segmentOrdinal(5)
        .logicalStart(256)
        .logicalCount(128)
        .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
        .timeRange(1_000, 2_000)
        .ciphertextOffset(0)
        .ciphertextLength(plaintextLength + SegmentDescriptor.GCM_TAG_SIZE)
        .plaintextLength(plaintextLength)
        .dependencyId(dependencyId)
        .dependencyVersion(1)
        .dependencyRoot(dependencyRoot)
        .nonceCounter(6)
        .codecParameters(7, 8)
        .build();
  }

  private static FileCryptoContext context(byte[] rootDek) {
    FileCryptoContext context = new FileCryptoContext(FILE_ID, 42, rootDek);
    context.registerEpoch(1, 0x01020304);
    return context;
  }

  private static byte[] bytes(ByteBuffer buffer) {
    byte[] bytes = new byte[buffer.remaining()];
    buffer.get(bytes);
    return bytes;
  }

  private static byte[] hex(String value) {
    if ((value.length() & 1) != 0) {
      throw new IllegalArgumentException("Odd hex length");
    }
    byte[] bytes = new byte[value.length() / 2];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }
}
