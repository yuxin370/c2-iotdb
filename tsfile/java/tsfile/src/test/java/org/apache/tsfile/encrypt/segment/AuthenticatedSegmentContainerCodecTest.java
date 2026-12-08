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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class AuthenticatedSegmentContainerCodecTest {

  private static final byte[] FILE_ID = hex("00112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x5A);

  @Test
  public void testUnorderedNestedRangesPreserveSelectionAndDependencies() {
    try (FileCryptoContext context = context(ROOT_DEK)) {
      SegmentDirectory directory = fixture(context).directory;
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(
                  directory,
                  QueryRequirement.builder()
                      .addLogicalRange(4, 5)
                      .addLogicalRange(0, 2)
                      .addLogicalRange(0, 1)
                      .build());
      assertTrue(selection.includesOrdinal(0));
      assertTrue(selection.includesOrdinal(1));
      assertFalse(selection.includesOrdinal(2));
      assertTrue(selection.includesOrdinal(3));
    }
  }

  @Test
  public void testStrictAndPerformanceRoundTripWithDigestPreflight() {
    for (LeakageMode mode : LeakageMode.values()) {
      try (FileCryptoContext context = context(ROOT_DEK)) {
        Fixture fixture = fixture(context);
        AuthenticatedSegmentContainerCodec containerCodec =
            new AuthenticatedSegmentContainerCodec(context);
        ByteBuffer encoded = containerCodec.seal(fixture.directory, fixture.segments, mode, 1, 5);

        AuthenticatedSegmentContainer opened =
            containerCodec.open(encoded.duplicate(), fixture.identity);
        assertEquals(mode, opened.getLeakageMode());
        assertEquals(4, opened.getSegments().size());
        assertEquals(
            AuthenticatedSegmentContainerCodec.HEADER_SIZE
                + SegmentDirectoryCodec.serialize(fixture.directory).length
                + SegmentDescriptor.GCM_TAG_SIZE,
            opened.getAuthenticatedDirectoryRecord().remaining());

        AuthenticatedSegmentCodec segmentCodec = new AuthenticatedSegmentCodec(context);
        for (int i = 0; i < opened.getSegments().size(); i++) {
          try (VerifiedCompressedSegment verified =
              segmentCodec.open(opened.getSegments().get(i))) {
            assertArrayEquals(fixture.plaintexts.get(i), bytes(verified.getPlaintext()));
          }
        }
      }
    }
  }

  @Test
  public void testDirectoryFirstOpenInstallsOnlySelectedFrames() {
    try (FileCryptoContext context = context(ROOT_DEK)) {
      Fixture fixture = fixture(context);
      AuthenticatedSegmentContainerCodec codec = new AuthenticatedSegmentContainerCodec(context);
      ByteBuffer encoded =
          codec.seal(fixture.directory, fixture.segments, LeakageMode.STRICT, 1, 5);
      ByteBuffer header = encoded.duplicate();
      header.limit(AuthenticatedSegmentContainerCodec.HEADER_SIZE);
      int recordLength =
          AuthenticatedSegmentContainerCodec.authenticatedDirectoryRecordLength(header);
      ByteBuffer record = encoded.duplicate();
      record.limit(recordLength);

      AuthenticatedSegmentContainer sparse =
          codec.openDirectory(record, fixture.identity, encoded.remaining());
      assertFalse(sparse.hasAllSegments());
      assertEquals(0, sparse.getLoadedSegmentCount());

      codec.installSelectedFrames(
          sparse, Arrays.asList(fixture.segments.get(1), fixture.segments.get(2)));
      assertEquals(2, sparse.getLoadedSegmentCount());
      assertTrue(sparse.hasSegment(1));
      assertTrue(sparse.hasSegment(2));
      assertFalse(sparse.hasSegment(0));
      assertThrows(IllegalStateException.class, sparse::getSegments);
    }
  }

  @Test
  public void testCanonicalDirectoryRoundTripAndNonMinimalVarIntRejection() {
    try (FileCryptoContext context = context(ROOT_DEK)) {
      SegmentDirectory directory = fixture(context).directory;
      byte[] encoded = SegmentDirectoryCodec.serialize(directory);
      byte[] legacy = SegmentDirectoryCodec.serializeLegacy(directory);
      SegmentDirectory restored =
          SegmentDirectoryCodec.deserialize(ByteBuffer.wrap(encoded), directory.getPageIdentity());
      assertArrayEquals(encoded, SegmentDirectoryCodec.serialize(restored));
      assertTrue(encoded.length + PageIdentity.SERIALIZED_SIZE < legacy.length);
      assertEquals(
          SegmentDirectory.Entry.COMPACT_CIPHERTEXT_COMMITMENT_SIZE,
          restored.getEntries().get(0).getCiphertextDigest().length);
      assertArrayEquals(
          directory.getPageIdentity().serialize(),
          SegmentDirectoryCodec.deserialize(ByteBuffer.wrap(legacy)).getPageIdentity().serialize());
      assertError(
          SecureFormatError.IDENTITY_MISMATCH,
          () -> SegmentDirectoryCodec.deserialize(ByteBuffer.wrap(encoded)));
      assertEquals(
          SegmentKind.ENCODING_PREFIX,
          restored.getEntries().get(0).getDescriptor().getSegmentKind());
      assertEquals(
          SegmentKind.TS2DIFF_PACKS, restored.getEntries().get(3).getDescriptor().getSegmentKind());
    }

    assertError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () -> CanonicalVarInt.readUnsigned(ByteBuffer.wrap(new byte[] {(byte) 0x80, 0})));
    assertError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () ->
            CanonicalVarInt.readUnsigned(
                ByteBuffer.wrap(
                    new byte[] {
                      (byte) 0xFF,
                      (byte) 0xFF,
                      (byte) 0xFF,
                      (byte) 0xFF,
                      (byte) 0xFF,
                      (byte) 0xFF,
                      (byte) 0xFF,
                      (byte) 0xFF,
                      (byte) 0xFF,
                      2
                    })));
  }

  @Test
  public void testDirectoryTagAndCiphertextTamperFailClosedInBothModes() {
    for (LeakageMode mode : LeakageMode.values()) {
      try (FileCryptoContext context = context(ROOT_DEK)) {
        Fixture fixture = fixture(context);
        AuthenticatedSegmentContainerCodec codec = new AuthenticatedSegmentContainerCodec(context);
        byte[] original = bytes(codec.seal(fixture.directory, fixture.segments, mode, 1, 5));
        int directoryLength = ByteBuffer.wrap(original).order(ByteOrder.BIG_ENDIAN).getInt(8);

        byte[] directoryTamper = Arrays.copyOf(original, original.length);
        directoryTamper[AuthenticatedSegmentContainerCodec.HEADER_SIZE] ^= 1;
        assertOpenError(
            codec, fixture.identity, directoryTamper, SecureFormatError.AUTHENTICATION_FAILED);

        byte[] tagTamper = Arrays.copyOf(original, original.length);
        tagTamper[AuthenticatedSegmentContainerCodec.HEADER_SIZE + directoryLength] ^= 1;
        assertOpenError(
            codec, fixture.identity, tagTamper, SecureFormatError.AUTHENTICATION_FAILED);

        byte[] ciphertextTamper = Arrays.copyOf(original, original.length);
        ciphertextTamper[ciphertextTamper.length - 1] ^= 1;
        assertOpenError(
            codec, fixture.identity, ciphertextTamper, SecureFormatError.AUTHENTICATION_FAILED);

        assertOpenError(
            codec,
            fixture.identity,
            Arrays.copyOf(original, original.length - 1),
            SecureFormatError.MALFORMED_SECURE_FORMAT);
        assertOpenError(
            codec,
            fixture.identity,
            Arrays.copyOf(original, original.length + 1),
            SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
    }
  }

  @Test
  public void testTruncatedHeaderFailsClosed() {
    try (FileCryptoContext context = context(ROOT_DEK)) {
      Fixture fixture = fixture(context);
      AuthenticatedSegmentContainerCodec codec = new AuthenticatedSegmentContainerCodec(context);
      for (int length = 0; length < AuthenticatedSegmentContainerCodec.HEADER_SIZE; length++) {
        assertOpenError(
            codec, fixture.identity, new byte[length], SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
    }
  }

  @Test
  public void testWrongKeyAndCrossPageDirectoryReplayFailClosed() {
    byte[] encoded;
    PageIdentity identity;
    try (FileCryptoContext writer = context(ROOT_DEK)) {
      Fixture fixture = fixture(writer);
      identity = fixture.identity;
      encoded =
          bytes(
              new AuthenticatedSegmentContainerCodec(writer)
                  .seal(fixture.directory, fixture.segments, LeakageMode.STRICT, 1, 5));
    }

    byte[] wrongRoot = Arrays.copyOf(ROOT_DEK, ROOT_DEK.length);
    wrongRoot[0] ^= 1;
    try (FileCryptoContext wrongKey = context(wrongRoot)) {
      assertOpenError(
          new AuthenticatedSegmentContainerCodec(wrongKey),
          identity,
          encoded,
          SecureFormatError.AUTHENTICATION_FAILED);
    }

    PageIdentity otherPage = new PageIdentity(FILE_ID, 42, 1, 2, 3, 99, 1, MEASUREMENT);
    try (FileCryptoContext reader = context(ROOT_DEK)) {
      assertOpenError(
          new AuthenticatedSegmentContainerCodec(reader),
          otherPage,
          encoded,
          SecureFormatError.AUTHENTICATION_FAILED);
    }
  }

  @Test
  public void testPhysicalDeleteDuplicateAndReorderFailClosed() {
    for (LeakageMode mode : LeakageMode.values()) {
      try (FileCryptoContext context = context(ROOT_DEK)) {
        Fixture fixture = fixture(context);
        AuthenticatedSegmentContainerCodec codec = new AuthenticatedSegmentContainerCodec(context);
        byte[] original = bytes(codec.seal(fixture.directory, fixture.segments, mode, 1, 5));
        int ciphertextStart =
            AuthenticatedSegmentContainerCodec.HEADER_SIZE
                + ByteBuffer.wrap(original).order(ByteOrder.BIG_ENDIAN).getInt(8)
                + SegmentDescriptor.GCM_TAG_SIZE;
        SegmentDescriptor third = fixture.directory.getEntries().get(2).getDescriptor();
        SegmentDescriptor fourth = fixture.directory.getEntries().get(3).getDescriptor();
        assertEquals(third.getCiphertextLength(), fourth.getCiphertextLength());

        int thirdStart = ciphertextStart + (int) third.getCiphertextOffset();
        int fourthStart = ciphertextStart + (int) fourth.getCiphertextOffset();
        int frameLength = third.getCiphertextLength();

        byte[] deleted = new byte[original.length - frameLength];
        System.arraycopy(original, 0, deleted, 0, thirdStart);
        System.arraycopy(
            original,
            thirdStart + frameLength,
            deleted,
            thirdStart,
            original.length - thirdStart - frameLength);
        assertOpenError(
            codec, fixture.identity, deleted, SecureFormatError.MALFORMED_SECURE_FORMAT);

        byte[] duplicated = Arrays.copyOf(original, original.length);
        System.arraycopy(original, thirdStart, duplicated, fourthStart, frameLength);
        assertOpenError(
            codec, fixture.identity, duplicated, SecureFormatError.AUTHENTICATION_FAILED);

        byte[] reordered = Arrays.copyOf(original, original.length);
        System.arraycopy(original, fourthStart, reordered, thirdStart, frameLength);
        System.arraycopy(original, thirdStart, reordered, fourthStart, frameLength);
        assertOpenError(
            codec, fixture.identity, reordered, SecureFormatError.AUTHENTICATION_FAILED);
      }
    }
  }

  @Test
  public void testSelectionClosesSharedTransitiveDependencies() {
    try (FileCryptoContext context = context(ROOT_DEK)) {
      Fixture fixture = fixture(context);
      List<SegmentDirectory.Entry> entries = fixture.directory.getEntries();
      DirectoryDependency dictionary =
          DirectoryDependency.forProducer(
              fixture.identity,
              SegmentKind.DICT_VALUES,
              1,
              SegmentHashes.sha256(ByteBuffer.wrap(fixture.plaintexts.get(1))));
      SegmentDirectory.Builder builder =
          SegmentDirectory.builder(fixture.identity)
              .logicalRange(0, 6)
              .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
              .timeRange(10, 60)
              .ciphertextAreaLength(fixture.directory.getCiphertextAreaLength())
              .addDependency(fixture.directory.getDependencies().get(0))
              .addDependency(dictionary)
              .addEntry(entries.get(0))
              .addEntry(
                  new SegmentDirectory.Entry(
                      entries.get(1).getDescriptor().toBuilder()
                          .segmentKind(SegmentKind.DICT_VALUES)
                          .logicalCount(0)
                          .build(),
                      entries.get(1).getCiphertextDigest()));
      for (int i = 2; i < entries.size(); i++) {
        builder.addEntry(
            new SegmentDirectory.Entry(
                entries.get(i).getDescriptor().toBuilder()
                    .dependencyId(dictionary.getId())
                    .dependencyVersion(dictionary.getVersion())
                    .dependencyRoot(dictionary.getRoot())
                    .build(),
                entries.get(i).getCiphertextDigest()));
      }
      SegmentDirectory directory = builder.build();
      directory =
          SegmentDirectoryCodec.deserialize(
              ByteBuffer.wrap(SegmentDirectoryCodec.serialize(directory)), fixture.identity);
      AuthenticatedSegmentSelector selector = new AuthenticatedSegmentSelector();
      SegmentSelection selection =
          selector.select(directory, QueryRequirement.builder().addLogicalRange(4, 6).build());
      assertEquals(3, selection.getSelectedEntries().size());
      assertTrue(selection.includesOrdinal(0));
      assertTrue(selection.includesOrdinal(1));
      assertFalse(selection.includesOrdinal(2));
      assertTrue(selection.includesOrdinal(3));
      assertEquals(
          4,
          selector
              .select(directory, QueryRequirement.builder().addLogicalRange(2, 6).build())
              .getSelectedEntries()
              .size());
      SegmentSelection metadata =
          selector.select(
              directory,
              QueryRequirement.builder()
                  .metadataOnly()
                  .requireDependency(SegmentKind.DICT_VALUES)
                  .build());
      assertEquals(2, metadata.getSelectedEntries().size());
      assertTrue(metadata.includesOrdinal(0));
      assertTrue(metadata.includesOrdinal(1));
    }
  }

  @Test
  public void testMissingDependencyAndNonContiguousOffsetsAreRejected() {
    try (FileCryptoContext context = context(ROOT_DEK)) {
      Fixture fixture = fixture(context);
      SegmentDirectory.Builder missingDependency =
          SegmentDirectory.builder(fixture.identity)
              .logicalRange(0, 6)
              .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
              .timeRange(10, 60)
              .ciphertextAreaLength(fixture.directory.getCiphertextAreaLength());
      for (SegmentDirectory.Entry entry : fixture.directory.getEntries()) {
        missingDependency.addEntry(entry);
      }
      assertError(SecureFormatError.DEPENDENCY_FAILED, missingDependency::build);

      List<SegmentDirectory.Entry> entries = fixture.directory.getEntries();
      SegmentDescriptor moved =
          entries.get(1).getDescriptor().toBuilder().ciphertextOffset(1).build();
      SegmentDirectory.Builder movedOffset =
          SegmentDirectory.builder(fixture.identity)
              .logicalRange(0, 6)
              .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
              .timeRange(10, 60)
              .ciphertextAreaLength(fixture.directory.getCiphertextAreaLength())
              .addDependency(fixture.directory.getDependencies().get(0))
              .addEntry(entries.get(0))
              .addEntry(new SegmentDirectory.Entry(moved, entries.get(1).getCiphertextDigest()));
      for (int i = 2; i < entries.size(); i++) {
        movedOffset.addEntry(entries.get(i));
      }
      assertError(SecureFormatError.MALFORMED_SECURE_FORMAT, movedOffset::build);
    }
  }

  private static Fixture fixture(FileCryptoContext context) {
    PageIdentity identity = new PageIdentity(FILE_ID, 42, 1, 2, 3, 4, 1, MEASUREMENT);
    List<byte[]> plaintexts =
        List.of(
            "rle-prefix".getBytes(StandardCharsets.UTF_8),
            "complete-rle-runs".getBytes(StandardCharsets.UTF_8),
            "dictionary-id-runs".getBytes(StandardCharsets.UTF_8),
            "complete-ts2-packs".getBytes(StandardCharsets.UTF_8));
    byte[] dependencyRoot = SegmentHashes.sha256(ByteBuffer.wrap(plaintexts.get(0)));
    DirectoryDependency dependency =
        DirectoryDependency.forProducer(identity, SegmentKind.ENCODING_PREFIX, 0, dependencyRoot);
    byte[] dependencyId = dependency.getId();
    SegmentKind[] kinds = {
      SegmentKind.ENCODING_PREFIX,
      SegmentKind.RLE_RUNS,
      SegmentKind.DICT_IDS,
      SegmentKind.TS2DIFF_PACKS
    };
    long[] logicalStarts = {0, 0, 2, 4};
    int[] logicalCounts = {0, 2, 2, 2};
    long[] timeMins = {0, 10, 21, 41};
    long[] timeMaxes = {0, 20, 40, 60};

    AuthenticatedSegmentCodec segmentCodec = new AuthenticatedSegmentCodec(context);
    List<EncryptedSegment> segments = new ArrayList<>();
    long offset = 0;
    for (int i = 0; i < kinds.length; i++) {
      int plaintextLength = plaintexts.get(i).length;
      SegmentDescriptor.Builder descriptor =
          SegmentDescriptor.builder()
              .segmentKind(kinds[i])
              .fileId(FILE_ID)
              .fileEpoch(42)
              .manifestGeneration(1)
              .keyEpoch(1)
              .chunkGroupOrdinal(2)
              .chunkOrdinal(3)
              .pageOrdinal(4)
              .columnOrdinal(1)
              .measurementIdentityCommitment(MEASUREMENT)
              .encodingId(i + 1)
              .dataTypeId(1)
              .compressionId(0)
              .segmentOrdinal(i)
              .logicalStart(logicalStarts[i])
              .logicalCount(logicalCounts[i])
              .ciphertextOffset(offset)
              .ciphertextLength(plaintextLength + SegmentDescriptor.GCM_TAG_SIZE)
              .plaintextLength(plaintextLength)
              .nonceCounter(i + 1L)
              .codecParameters(-7 + i, 11 + i);
      if (i != 0) {
        descriptor
            .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
            .timeRange(timeMins[i], timeMaxes[i]);
      }
      if (i == 1) {
        descriptor.dependencyId(dependencyId).dependencyVersion(1).dependencyRoot(dependencyRoot);
      }
      SegmentDescriptor built = descriptor.build();
      EncryptedSegment encrypted = segmentCodec.seal(built, ByteBuffer.wrap(plaintexts.get(i)));
      segments.add(encrypted);
      offset += built.getCiphertextLength();
    }

    SegmentDirectory.Builder directory =
        SegmentDirectory.builder(identity)
            .logicalRange(0, 6)
            .selectionFlags(SegmentDescriptor.TIME_RANGE_PRESENT)
            .timeRange(10, 60)
            .ciphertextAreaLength(offset)
            .addDependency(dependency);
    for (EncryptedSegment segment : segments) {
      directory.addEntry(
          new SegmentDirectory.Entry(
              segment.getDescriptor(), SegmentHashes.sha256(segment.getCiphertext())));
    }
    return new Fixture(identity, directory.build(), segments, plaintexts);
  }

  private static FileCryptoContext context(byte[] rootDek) {
    FileCryptoContext context = new FileCryptoContext(FILE_ID, 42, rootDek);
    context.registerEpoch(1, 0x01020304);
    return context;
  }

  private static void assertOpenError(
      AuthenticatedSegmentContainerCodec codec,
      PageIdentity identity,
      byte[] encoded,
      SecureFormatError expected) {
    assertError(expected, () -> codec.open(ByteBuffer.wrap(encoded), identity));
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

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
    }
    return result;
  }

  private static final class Fixture {
    private final PageIdentity identity;
    private final SegmentDirectory directory;
    private final List<EncryptedSegment> segments;
    private final List<byte[]> plaintexts;

    private Fixture(
        PageIdentity identity,
        SegmentDirectory directory,
        List<EncryptedSegment> segments,
        List<byte[]> plaintexts) {
      this.identity = identity;
      this.directory = directory;
      this.segments = segments;
      this.plaintexts = plaintexts;
    }
  }
}
