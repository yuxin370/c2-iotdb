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

import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class FileManifestCodecTest {

  private static final byte[] FILE_ID = hex("00112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x5A);
  private static final byte[] METADATA =
      "standard-footer-metadata".getBytes(StandardCharsets.UTF_8);
  private static final byte[] PAGE_HEADER = "standard-page-header".getBytes(StandardCharsets.UTF_8);

  @Test
  public void testManifestRoundTripPreflightsMetadataPageAndDirectory() throws Exception {
    try (Fixture fixture = fixture()) {
      FileManifestCodec codec = new FileManifestCodec(fixture.context);
      AuthenticatedFileManifest sealed = codec.seal(fixture.manifest, fixture.cryptoHeader, 1, 3);
      ByteBuffer encodedWithTail = ByteBuffer.allocate(sealed.getEncoded().remaining() + 2);
      encodedWithTail.put(sealed.getEncoded()).put((byte) 7).put((byte) 8).flip();
      ByteBuffer bounded = encodedWithTail.slice();
      bounded.limit(sealed.getEncoded().remaining());
      AuthenticatedFileManifest opened = codec.open(bounded, fixture.cryptoHeader);

      assertEquals(1, opened.getManifest().getGeneration());
      assertEquals(1, opened.getManifest().getTotalPageCount());
      assertEquals(1, opened.getManifest().getTotalDirectoryCount());
      assertEquals(1, opened.getManifest().getTotalSegmentCount());
      opened.verifyStandardMetadata(50, ByteBuffer.wrap(METADATA));
      opened.verifyPage(
          fixture.identity,
          100,
          fixture.containerBytes.length,
          ByteBuffer.wrap(PAGE_HEADER),
          fixture.container);
      assertArrayEquals(
          fixture.manifest.getDirectoryRoot(), opened.getManifest().getDirectoryRoot());
      InMemorySecureTelemetry.Snapshot telemetry = fixture.telemetry.snapshot();
      assertEquals(1, telemetry.getObjectCount(SecureTelemetry.Event.EPOCH_RESERVATION_FORCED));
      assertEquals(1, telemetry.getObjectCount(SecureTelemetry.Event.SEGMENT_SEALED));
      assertEquals(1, telemetry.getObjectCount(SecureTelemetry.Event.DIRECTORY_VERIFIED));
      assertEquals(
          1, telemetry.getObjectCount(SecureTelemetry.Event.CIPHERTEXT_PREFLIGHT_VERIFIED));
      assertEquals(1, telemetry.getObjectCount(SecureTelemetry.Event.MANIFEST_SEALED));
      assertEquals(1, telemetry.getObjectCount(SecureTelemetry.Event.MANIFEST_VERIFIED));
    }
  }

  @Test
  public void testManifestTamperWrongHeaderTruncationAndRollbackHookFailClosed() throws Exception {
    try (Fixture fixture = fixture()) {
      FileManifestCodec codec = new FileManifestCodec(fixture.context);
      byte[] encoded = bytes(codec.seal(fixture.manifest, fixture.cryptoHeader, 1, 3).getEncoded());

      byte[] ciphertextTamper = Arrays.copyOf(encoded, encoded.length);
      ciphertextTamper[FileManifestCodec.CONTAINER_PREAMBLE_SIZE + 5] ^= 1;
      assertOpenError(
          codec, fixture.cryptoHeader, ciphertextTamper, SecureFormatError.AUTHENTICATION_FAILED);

      byte[] nonceTamper = Arrays.copyOf(encoded, encoded.length);
      nonceTamper[19] ^= 1;
      assertOpenError(
          codec, fixture.cryptoHeader, nonceTamper, SecureFormatError.AUTHENTICATION_FAILED);
      assertOpenError(
          codec,
          fixture.cryptoHeader,
          Arrays.copyOf(encoded, encoded.length - 1),
          SecureFormatError.MALFORMED_SECURE_FORMAT);

      byte[] changedWrappedRoot = repeated(48, (byte) 0x55);
      CryptoHeaderV1 otherHeader = cryptoHeader(2, changedWrappedRoot);
      assertOpenError(codec, otherHeader, encoded, SecureFormatError.AUTHENTICATION_FAILED);

      assertError(
          SecureFormatError.ROLLBACK_DETECTED,
          () -> codec.open(ByteBuffer.wrap(encoded), fixture.cryptoHeader, 9));
    }
  }

  @Test
  public void testLegacyManifestPlaintextStillReads() throws Exception {
    try (Fixture fixture = fixture()) {
      FileManifestV1 restored =
          FileManifestCodec.deserializePlaintext(
              ByteBuffer.wrap(serializeLegacyPlaintext(fixture.manifest)));
      assertEquals(fixture.manifest.getGeneration(), restored.getGeneration());
      assertEquals(fixture.manifest.getTotalSegmentCount(), restored.getTotalSegmentCount());
      assertArrayEquals(fixture.manifest.getDirectoryRoot(), restored.getDirectoryRoot());
    }
  }

  @Test
  public void testManifestRejectsMissingOrChangedCommittedObjects() throws Exception {
    try (Fixture fixture = fixture()) {
      FileManifestCodec codec = new FileManifestCodec(fixture.context);
      AuthenticatedFileManifest opened =
          codec.open(
              codec.seal(fixture.manifest, fixture.cryptoHeader, 1, 3).getEncoded(),
              fixture.cryptoHeader);

      byte[] changedMetadata = Arrays.copyOf(METADATA, METADATA.length);
      changedMetadata[0] ^= 1;
      assertError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () -> opened.verifyStandardMetadata(50, ByteBuffer.wrap(changedMetadata)));

      byte[] changedPageHeader = Arrays.copyOf(PAGE_HEADER, PAGE_HEADER.length);
      changedPageHeader[0] ^= 1;
      assertError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () ->
              opened.verifyPage(
                  fixture.identity,
                  100,
                  fixture.containerBytes.length,
                  ByteBuffer.wrap(changedPageHeader),
                  fixture.container));

      PageIdentity missing = new PageIdentity(FILE_ID, 42, 1, 2, 3, 9, 1, MEASUREMENT);
      assertError(
          SecureFormatError.MANIFEST_INCOMPLETE,
          () ->
              opened.verifyPage(
                  missing,
                  101,
                  fixture.containerBytes.length,
                  ByteBuffer.wrap(PAGE_HEADER),
                  fixture.container));
    }
  }

  @Test
  public void testCompletionMarkerTrailingDataAndCanonicalPageOrderAreStrict() throws Exception {
    try (Fixture fixture = fixture()) {
      byte[] plaintext = FileManifestCodec.serializePlaintext(fixture.manifest);
      int completionMarkerOffset = indexOfInt(plaintext, FileManifestV1.COMPLETION_MARKER);
      assertTrue(completionMarkerOffset >= 0);
      ByteBuffer.wrap(plaintext).order(ByteOrder.BIG_ENDIAN).putInt(completionMarkerOffset, 0);
      assertError(
          SecureFormatError.MANIFEST_INCOMPLETE,
          () -> FileManifestCodec.deserializePlaintext(ByteBuffer.wrap(plaintext)));

      byte[] canonical = FileManifestCodec.serializePlaintext(fixture.manifest);
      assertTrue(
          canonical.length
              < 268 + fixture.manifest.getPages().size() * FileManifestV1.PAGE_RECORD_SIZE);
      byte[] trailingData = Arrays.copyOf(canonical, canonical.length + 1);
      assertError(
          SecureFormatError.MALFORMED_SECURE_FORMAT,
          () -> FileManifestCodec.deserializePlaintext(ByteBuffer.wrap(trailingData)));

      PageIdentity later = new PageIdentity(FILE_ID, 42, 1, 2, 3, 5, 1, MEASUREMENT);
      PageIdentity earlier = new PageIdentity(FILE_ID, 42, 1, 2, 3, 4, 1, MEASUREMENT);
      FileManifestV1.Builder reordered = manifestBuilder(fixture.cryptoHeader, 1, new byte[32]);
      reordered
          .addPage(pageRecord(later, 100, 20, repeated(32, (byte) 1)))
          .addPage(pageRecord(earlier, 200, 20, repeated(32, (byte) 2)));
      assertError(SecureFormatError.MALFORMED_SECURE_FORMAT, reordered::build);
    }
  }

  @Test
  public void testInternalGenerationChainDetectsDeleteReorderAndWrongPreviousRoot()
      throws Exception {
    try (Fixture fixture = fixture()) {
      FileManifestCodec codec = new FileManifestCodec(fixture.context);
      AuthenticatedFileManifest first = codec.seal(fixture.manifest, fixture.cryptoHeader, 1, 3);
      PageIdentity secondIdentity = new PageIdentity(FILE_ID, 42, 2, 2, 3, 4, 1, MEASUREMENT);
      FileManifestV1 secondPlaintext =
          manifestBuilder(fixture.cryptoHeader, 2, first.getManifestRoot())
              .addPage(
                  pageRecord(
                      secondIdentity,
                      100,
                      fixture.containerBytes.length,
                      SegmentHashes.sha256(fixture.container.getAuthenticatedDirectoryRecord())))
              .build();
      AuthenticatedFileManifest second = codec.seal(secondPlaintext, fixture.cryptoHeader, 1, 4);
      FileManifestCodec.verifyChain(List.of(first, second));

      assertError(
          SecureFormatError.ROLLBACK_DETECTED,
          () -> FileManifestCodec.verifyChain(List.of(second, first)));
      assertError(
          SecureFormatError.ROLLBACK_DETECTED,
          () -> FileManifestCodec.verifyChain(List.of(second)));

      FileManifestV1 wrongPrevious =
          manifestBuilder(fixture.cryptoHeader, 2, repeated(32, (byte) 9))
              .addPage(
                  pageRecord(
                      secondIdentity,
                      100,
                      fixture.containerBytes.length,
                      SegmentHashes.sha256(fixture.container.getAuthenticatedDirectoryRecord())))
              .build();
      AuthenticatedFileManifest wrong = codec.seal(wrongPrevious, fixture.cryptoHeader, 1, 5);
      assertError(
          SecureFormatError.ROLLBACK_DETECTED,
          () -> FileManifestCodec.verifyChain(List.of(first, wrong)));
    }
  }

  private static Fixture fixture() throws Exception {
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    FileCryptoContext context = new FileCryptoContext(FILE_ID, 42, ROOT_DEK, telemetry);
    CryptoHeaderV1 header = cryptoHeader(1, repeated(48, (byte) 0x44));
    List<byte[]> epochRecords = new ArrayList<>();
    new EpochReservationCodec(context)
        .sealAndForce(
            1, 1, 0x10203040, 1, 100, new byte[32], value -> epochRecords.add(bytes(value)));

    PageIdentity identity = new PageIdentity(FILE_ID, 42, 1, 2, 3, 4, 1, MEASUREMENT);
    byte[] plaintext = "whole-page-encoded-bytes".getBytes(StandardCharsets.UTF_8);
    SegmentDescriptor descriptor =
        SegmentDescriptor.builder()
            .segmentKind(SegmentKind.WHOLE_PAGE)
            .fileId(FILE_ID)
            .fileEpoch(42)
            .manifestGeneration(1)
            .keyEpoch(1)
            .chunkGroupOrdinal(2)
            .chunkOrdinal(3)
            .pageOrdinal(4)
            .columnOrdinal(1)
            .measurementIdentityCommitment(MEASUREMENT)
            .encodingId(1)
            .dataTypeId(1)
            .compressionId(0)
            .segmentOrdinal(0)
            .logicalStart(0)
            .logicalCount(4)
            .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
            .timeRange(10, 40)
            .ciphertextOffset(0)
            .ciphertextLength(plaintext.length + SegmentDescriptor.GCM_TAG_SIZE)
            .plaintextLength(plaintext.length)
            .nonceCounter(1)
            .build();
    EncryptedSegment segment =
        new AuthenticatedSegmentCodec(context).seal(descriptor, ByteBuffer.wrap(plaintext));
    SegmentDirectory directory =
        SegmentDirectory.builder(identity)
            .logicalRange(0, 4)
            .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
            .timeRange(10, 40)
            .ciphertextAreaLength(descriptor.getCiphertextLength())
            .addEntry(
                new SegmentDirectory.Entry(
                    descriptor, SegmentHashes.sha256(segment.getCiphertext())))
            .build();
    AuthenticatedSegmentContainerCodec containerCodec =
        new AuthenticatedSegmentContainerCodec(context);
    byte[] containerBytes =
        bytes(containerCodec.seal(directory, List.of(segment), LeakageMode.STRICT, 1, 2));
    AuthenticatedSegmentContainer container =
        containerCodec.open(ByteBuffer.wrap(containerBytes), identity);

    FileManifestV1 manifest =
        manifestBuilder(header, 1, new byte[32])
            .latestEpochRecordDigest(SegmentHashes.sha256(ByteBuffer.wrap(epochRecords.get(0))))
            .addPage(
                pageRecord(
                    identity,
                    100,
                    containerBytes.length,
                    SegmentHashes.sha256(container.getAuthenticatedDirectoryRecord())))
            .build();
    return new Fixture(context, telemetry, header, identity, container, containerBytes, manifest);
  }

  private static FileManifestV1.Builder manifestBuilder(
      CryptoHeaderV1 header, int generation, byte[] previousRoot) {
    return FileManifestV1.builder(
            FILE_ID,
            42,
            CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE,
            generation,
            LeakageMode.STRICT)
        .cryptoHeaderDigest(SegmentHashes.sha256(header.getEncoded()))
        .latestEpochRecordDigest(new byte[32])
        .previousManifestRoot(previousRoot)
        .standardMetadata(50, METADATA.length, SegmentHashes.sha256(ByteBuffer.wrap(METADATA)))
        .totalLogicalEnd(4);
  }

  private static FileManifestV1.PageRecord pageRecord(
      PageIdentity identity, long offset, long length, byte[] directoryDigest) {
    return new FileManifestV1.PageRecord(
        identity,
        offset,
        length,
        SegmentHashes.sha256(ByteBuffer.wrap(PAGE_HEADER)),
        directoryDigest,
        0,
        4,
        SegmentDescriptor.TIME_RANGE_PRESENT,
        10,
        40,
        1);
  }

  private static CryptoHeaderV1 cryptoHeader(int headerKeyEpoch, byte[] wrappedRoot) {
    return CryptoHeaderCodec.seal(
        0,
        CryptoHeaderCodec.OPTIONAL_EXTERNAL_GENERATION_ABSENT,
        headerKeyEpoch,
        FILE_ID,
        42,
        CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE,
        LeakageMode.STRICT,
        "kms://key".getBytes(StandardCharsets.UTF_8),
        new byte[0],
        wrappedRoot,
        ROOT_DEK);
  }

  private static void assertOpenError(
      FileManifestCodec codec, CryptoHeaderV1 header, byte[] encoded, SecureFormatError expected) {
    assertError(expected, () -> codec.open(ByteBuffer.wrap(encoded), header));
  }

  private static void assertError(SecureFormatError expected, Runnable action) {
    SecureFormatException failure = assertThrows(SecureFormatException.class, action::run);
    assertEquals(expected, failure.getError());
  }

  private static byte[] bytes(ByteBuffer input) {
    ByteBuffer copy = input.duplicate();
    byte[] result = new byte[copy.remaining()];
    copy.get(result);
    return result;
  }

  private static byte[] repeated(int length, byte value) {
    byte[] result = new byte[length];
    Arrays.fill(result, value);
    return result;
  }

  private static int indexOfInt(byte[] input, int value) {
    byte[] encoded =
        ByteBuffer.allocate(Integer.BYTES).order(ByteOrder.BIG_ENDIAN).putInt(value).array();
    for (int offset = 0; offset <= input.length - encoded.length; offset++) {
      boolean match = true;
      for (int index = 0; index < encoded.length; index++) {
        match &= input[offset + index] == encoded[index];
      }
      if (match) {
        return offset;
      }
    }
    return -1;
  }

  private static byte[] serializeLegacyPlaintext(FileManifestV1 manifest) {
    int fixedSize = 268;
    ByteBuffer output =
        ByteBuffer.allocate(
                fixedSize + manifest.getPages().size() * FileManifestV1.PAGE_RECORD_SIZE)
            .order(ByteOrder.BIG_ENDIAN);
    output
        .put("MPL1".getBytes(StandardCharsets.US_ASCII))
        .putShort((short) 1)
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
    output.put(FileManifestV1.computeLegacyDirectoryRoot(manifest.getPages()));
    return output.array();
  }

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
    }
    return result;
  }

  private static final class Fixture implements AutoCloseable {
    private final FileCryptoContext context;
    private final InMemorySecureTelemetry telemetry;
    private final CryptoHeaderV1 cryptoHeader;
    private final PageIdentity identity;
    private final AuthenticatedSegmentContainer container;
    private final byte[] containerBytes;
    private final FileManifestV1 manifest;

    private Fixture(
        FileCryptoContext context,
        InMemorySecureTelemetry telemetry,
        CryptoHeaderV1 cryptoHeader,
        PageIdentity identity,
        AuthenticatedSegmentContainer container,
        byte[] containerBytes,
        FileManifestV1 manifest) {
      this.context = context;
      this.telemetry = telemetry;
      this.cryptoHeader = cryptoHeader;
      this.identity = identity;
      this.container = container;
      this.containerBytes = containerBytes;
      this.manifest = manifest;
    }

    @Override
    public void close() {
      context.close();
    }
  }
}
