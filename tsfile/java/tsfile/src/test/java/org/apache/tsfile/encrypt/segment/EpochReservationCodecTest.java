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

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

public class EpochReservationCodecTest {

  private static final byte[] FILE_ID = hex("00112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

  @Test
  public void testEpochCannotIssueNonceUntilReservationIsForced() throws Exception {
    try (FileCryptoContext context = new FileCryptoContext(FILE_ID, 42, ROOT_DEK)) {
      EpochReservationCodec codec = new EpochReservationCodec(context);
      List<byte[]> forced = new ArrayList<>();
      NonceAllocator allocator =
          codec.sealAndForce(
              1,
              1,
              0x10203040,
              1,
              3,
              new byte[32],
              record -> {
                assertError(SecureFormatError.KEY_UNAVAILABLE, () -> context.nonce(1, 1));
                forced.add(bytes(record));
              });

      assertEquals(1, forced.size());
      assertEquals(12, context.nonce(1, 1).length);
      assertEquals(1, allocator.allocate());
      assertEquals(2, allocator.allocate());
      assertEquals(3, allocator.allocate());
      assertError(SecureFormatError.NONCE_EXHAUSTED, allocator::allocate);

      EpochReservationV1 restored = codec.parseAndVerify(ByteBuffer.wrap(forced.get(0)));
      assertEquals(1, restored.getKeyEpoch());
      assertEquals(0x10203040, restored.getNonceDomain());
      assertArrayEquals(new byte[32], restored.getPreviousManifestRoot());
    }
  }

  @Test
  public void testForceFailureDoesNotActivateEpoch() {
    try (FileCryptoContext context = new FileCryptoContext(FILE_ID, 42, ROOT_DEK)) {
      EpochReservationCodec codec = new EpochReservationCodec(context);
      assertThrows(
          IOException.class,
          () ->
              codec.sealAndForce(
                  1,
                  1,
                  0x10203040,
                  1,
                  9,
                  new byte[32],
                  ignored -> {
                    throw new IOException("simulated force failure");
                  }));
      assertError(SecureFormatError.KEY_UNAVAILABLE, () -> context.nonce(1, 1));
    }
  }

  @Test
  public void testTamperPartialAndCrossFileReplayFailClosed() throws Exception {
    byte[] encoded;
    try (FileCryptoContext context = new FileCryptoContext(FILE_ID, 42, ROOT_DEK)) {
      List<byte[]> forced = new ArrayList<>();
      new EpochReservationCodec(context)
          .sealAndForce(1, 1, 7, 1, 9, new byte[32], value -> forced.add(bytes(value)));
      encoded = forced.get(0);

      byte[] tampered = Arrays.copyOf(encoded, encoded.length);
      tampered[30] ^= 1;
      assertError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () -> new EpochReservationCodec(context).parseAndVerify(ByteBuffer.wrap(tampered)));
      assertError(
          SecureFormatError.MALFORMED_SECURE_FORMAT,
          () ->
              new EpochReservationCodec(context)
                  .parseAndVerify(ByteBuffer.wrap(Arrays.copyOf(encoded, encoded.length - 1))));
    }

    byte[] otherFileId = Arrays.copyOf(FILE_ID, FILE_ID.length);
    otherFileId[0] ^= 1;
    try (FileCryptoContext other = new FileCryptoContext(otherFileId, 42, ROOT_DEK)) {
      assertError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () -> new EpochReservationCodec(other).parseAndVerify(ByteBuffer.wrap(encoded)));
    }
  }

  @Test
  public void testRecoveryConsumesIncompleteGenerationEpochsForever() throws Exception {
    try (FileCryptoContext context = new FileCryptoContext(FILE_ID, 42, ROOT_DEK)) {
      EpochReservationCodec codec = new EpochReservationCodec(context);
      List<byte[]> records = new ArrayList<>();
      codec.sealAndForce(1, 1, 11, 1, 9, new byte[32], value -> records.add(bytes(value)));
      codec.sealAndForce(
          2, 2, 12, 1, 9, repeated(32, (byte) 1), value -> records.add(bytes(value)));
      codec.sealAndForce(
          2, 3, 13, 1, 9, repeated(32, (byte) 1), value -> records.add(bytes(value)));

      ByteBuffer input =
          ByteBuffer.allocate(records.size() * EpochReservationCodec.RECORD_SIZE + 7);
      for (byte[] record : records) {
        input.put(record);
      }
      input.put(new byte[7]).flip();
      List<EpochReservationV1> restored = codec.scanCompleteRecords(input);
      assertEquals(3, restored.size());
      assertEquals(7, input.remaining());
      assertEquals(4, EpochReservationCodec.nextRecoveryKeyEpoch(restored));

      assertError(
          SecureFormatError.ROLLBACK_DETECTED,
          () ->
              EpochReservationCodec.nextRecoveryKeyEpoch(
                  List.of(restored.get(1), restored.get(0))));
    }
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
}
