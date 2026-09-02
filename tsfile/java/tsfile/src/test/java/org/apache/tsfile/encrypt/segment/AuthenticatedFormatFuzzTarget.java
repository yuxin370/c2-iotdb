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

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/** Coverage-guided fuzz entry point for every externally persisted authenticated-format parser. */
public final class AuthenticatedFormatFuzzTarget {

  private static final int PARSER_COUNT = 6;
  private static final int MAX_INPUT_BYTES = 1024 * 1024;
  private static final int NONCE_DOMAIN = 0x46555A5A;
  private static final byte[] FILE_ID = bytes(16, 0x31);
  private static final byte[] ROOT_DEK = bytes(32, 0x52);
  private static final byte[] MEASUREMENT = bytes(32, 0x6D);
  private static final long FILE_EPOCH = 17;
  private static final CryptoHeaderV1 CRYPTO_HEADER;
  private static final PageIdentity PAGE_IDENTITY =
      new PageIdentity(FILE_ID, FILE_EPOCH, 1, 0, 0, 0, 0, MEASUREMENT);
  private static final byte[][] VALID_SEEDS = new byte[PARSER_COUNT][];

  static {
    CRYPTO_HEADER =
        CryptoHeaderCodec.seal(
            0,
            0,
            1,
            FILE_ID,
            FILE_EPOCH,
            1,
            LeakageMode.STRICT,
            "fuzz-key".getBytes(StandardCharsets.UTF_8),
            new byte[] {1, 2, 3},
            bytes(40, 0x77),
            ROOT_DEK);
    VALID_SEEDS[0] = toArray(CRYPTO_HEADER.getEncoded());
    try (FileCryptoContext context = context()) {
      EpochReservationV1 epoch =
          new EpochReservationCodec(context)
              .sealAndForceRecord(1, 1, NONCE_DOMAIN, 1, 10_000, new byte[32], ignored -> {});
      VALID_SEEDS[2] = toArray(epoch.getEncoded());
      VALID_SEEDS[3] = toArray(epoch.getEncoded());

      byte[] plaintext = bytes(64, 0x2A);
      SegmentDescriptor descriptor =
          SegmentDescriptor.builder()
              .segmentKind(SegmentKind.WHOLE_PAGE)
              .fileId(FILE_ID)
              .fileEpoch(FILE_EPOCH)
              .manifestGeneration(1)
              .keyEpoch(1)
              .chunkGroupOrdinal(0)
              .chunkOrdinal(0)
              .pageOrdinal(0)
              .columnOrdinal(0)
              .measurementIdentityCommitment(MEASUREMENT)
              .encodingId(0)
              .dataTypeId(1)
              .compressionId(0)
              .segmentOrdinal(0)
              .logicalStart(0)
              .logicalCount(16)
              .ciphertextOffset(0)
              .ciphertextLength(plaintext.length + SegmentDescriptor.GCM_TAG_SIZE)
              .plaintextLength(plaintext.length)
              .nonceCounter(2)
              .codecParameters(0, 0)
              .build();
      EncryptedSegment encrypted =
          new AuthenticatedSegmentCodec(context).seal(descriptor, ByteBuffer.wrap(plaintext));
      SegmentDirectory directory =
          SegmentDirectory.builder(PAGE_IDENTITY)
              .logicalRange(0, 16)
              .ciphertextAreaLength(descriptor.getCiphertextLength())
              .addEntry(
                  new SegmentDirectory.Entry(
                      descriptor, SegmentHashes.sha256(encrypted.getCiphertext())))
              .build();
      VALID_SEEDS[1] = SegmentDirectoryCodec.serialize(directory);
      VALID_SEEDS[4] =
          toArray(
              new AuthenticatedSegmentContainerCodec(context)
                  .seal(directory, List.of(encrypted), LeakageMode.STRICT, 1, 3));

      FileManifestV1 manifest =
          FileManifestV1.builder(FILE_ID, FILE_EPOCH, 1, 1, LeakageMode.STRICT)
              .cryptoHeaderDigest(SegmentHashes.sha256(CRYPTO_HEADER.getEncoded()))
              .latestEpochRecordDigest(SegmentHashes.sha256(epoch.getEncoded()))
              .standardMetadata(0, 0, SegmentHashes.sha256(ByteBuffer.allocate(0)))
              .totalLogicalEnd(0)
              .build();
      VALID_SEEDS[5] =
          toArray(new FileManifestCodec(context).seal(manifest, CRYPTO_HEADER, 1, 4).getEncoded());
    } catch (IOException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private AuthenticatedFormatFuzzTarget() {}

  /**
   * Jazzer-compatible entry point. Parser rejection is expected; every other throwable remains a
   * crash signal for the fuzzing engine.
   */
  public static void fuzzerTestOneInput(byte[] input) {
    if (input == null || input.length == 0 || input.length > MAX_INPUT_BYTES) {
      return;
    }
    int control = Byte.toUnsignedInt(input[0]);
    int parser = control % PARSER_COUNT;
    byte[] encoded =
        (control & 0x40) == 0
            ? mutateSeed(VALID_SEEDS[parser], input)
            : Arrays.copyOfRange(input, 1, input.length);
    ByteBuffer source = guardedBuffer(encoded, (control & 0x80) != 0);
    try (FileCryptoContext context = context()) {
      switch (parser) {
        case 0:
          CryptoHeaderCodec.verify(CryptoHeaderCodec.parse(source), ROOT_DEK);
          break;
        case 1:
          SegmentDirectoryCodec.deserialize(source, PAGE_IDENTITY);
          break;
        case 2:
          new EpochReservationCodec(context).parseAndVerify(source);
          break;
        case 3:
          new EpochReservationCodec(context).scanCompleteRecords(source);
          break;
        case 4:
          new AuthenticatedSegmentContainerCodec(context).open(source, PAGE_IDENTITY);
          break;
        case 5:
          new FileManifestCodec(context).open(source, CRYPTO_HEADER, 1);
          break;
        default:
          throw new AssertionError("unreachable parser selector");
      }
    } catch (SecureFormatException expectedRejection) {
      // A stable, bounded security-format rejection is the only accepted parser failure.
    }
  }

  private static byte[] mutateSeed(byte[] seed, byte[] commands) {
    if (commands.length == 1) {
      return Arrays.copyOf(seed, seed.length);
    }
    int mode = Byte.toUnsignedInt(commands[1]) & 3;
    int length = seed.length;
    if (mode == 1 && commands.length > 2) {
      length = Byte.toUnsignedInt(commands[2]) * seed.length / 255;
    } else if (mode == 2) {
      length = Math.min(MAX_INPUT_BYTES, seed.length + commands.length - 2);
    }
    byte[] mutated = Arrays.copyOf(seed, length);
    if (mode == 2) {
      System.arraycopy(commands, 2, mutated, seed.length, length - seed.length);
    }
    for (int i = mode == 2 ? 2 : 1; i < commands.length && mutated.length > 0; i++) {
      int position = Math.floorMod(i * 257 + Byte.toUnsignedInt(commands[i]), mutated.length);
      mutated[position] ^= commands[i];
    }
    return mutated;
  }

  private static ByteBuffer guardedBuffer(byte[] encoded, boolean direct) {
    ByteBuffer guarded =
        direct
            ? ByteBuffer.allocateDirect(encoded.length + 16)
            : ByteBuffer.allocate(encoded.length + 16);
    guarded.position(8);
    guarded.put(encoded);
    guarded.limit(8 + encoded.length);
    guarded.position(8);
    return guarded;
  }

  private static FileCryptoContext context() {
    FileCryptoContext context = new FileCryptoContext(FILE_ID, FILE_EPOCH, ROOT_DEK);
    context.registerEpoch(1, NONCE_DOMAIN);
    return context;
  }

  private static byte[] toArray(ByteBuffer value) {
    ByteBuffer copy = value.duplicate();
    byte[] result = new byte[copy.remaining()];
    copy.get(result);
    return result;
  }

  private static byte[] bytes(int length, int seed) {
    byte[] result = new byte[length];
    for (int i = 0; i < length; i++) {
      result[i] = (byte) (seed + i * 17);
    }
    return result;
  }
}
