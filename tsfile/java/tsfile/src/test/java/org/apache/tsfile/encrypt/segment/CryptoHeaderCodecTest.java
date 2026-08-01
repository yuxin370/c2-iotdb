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
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;

public class CryptoHeaderCodecTest {

  private static final byte[] FILE_ID = hex("00112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] KEY_ID = "kms://tenant/key-7".getBytes(StandardCharsets.UTF_8);
  private static final byte[] METADATA = hex("1020304050");
  private static final byte[] WRAPPED = repeated(48, (byte) 0x6C);

  @Test
  public void testHeapAndDirectHeaderParseVerifyRoundTrip() {
    CryptoHeaderV1 sealed = header(1, WRAPPED);
    byte[] encoded = bytes(sealed.getEncoded());
    ByteBuffer direct = ByteBuffer.allocateDirect(encoded.length + 3);
    direct.put(encoded).put(new byte[] {7, 8, 9}).flip();

    UnverifiedCryptoHeader parsed = CryptoHeaderCodec.parse(direct);
    assertEquals(3, direct.remaining());
    assertEquals(1, parsed.getHeaderKeyEpoch());
    assertEquals(LeakageMode.STRICT, parsed.getLeakageMode());
    assertArrayEquals(KEY_ID, parsed.getKeyId());
    assertArrayEquals(METADATA, parsed.getWrapMetadata());
    assertArrayEquals(WRAPPED, parsed.getWrappedRootDek());

    CryptoHeaderV1 verified = CryptoHeaderCodec.verify(parsed, ROOT_DEK);
    assertArrayEquals(encoded, bytes(verified.getEncoded()));
    assertArrayEquals(
        CryptoHeaderCodec.keyWrapContext(FILE_ID, 42, 1, KEY_ID), verified.getKeyWrapContext());
  }

  @Test
  public void testTamperWrongKeyAndMalformedLengthsFailClosed() {
    byte[] encoded = bytes(header(1, WRAPPED).getEncoded());
    int[] authenticatedOffsets = {16, 30, encoded.length - 17, encoded.length - 1};
    for (int offset : authenticatedOffsets) {
      byte[] tampered = Arrays.copyOf(encoded, encoded.length);
      tampered[offset] ^= 1;
      UnverifiedCryptoHeader parsed = CryptoHeaderCodec.parse(ByteBuffer.wrap(tampered));
      assertError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () -> CryptoHeaderCodec.verify(parsed, ROOT_DEK));
    }

    byte[] wrongRoot = Arrays.copyOf(ROOT_DEK, ROOT_DEK.length);
    wrongRoot[0] ^= 1;
    UnverifiedCryptoHeader parsed = CryptoHeaderCodec.parse(ByteBuffer.wrap(encoded));
    assertError(
        SecureFormatError.AUTHENTICATION_FAILED, () -> CryptoHeaderCodec.verify(parsed, wrongRoot));

    byte[] oversized = Arrays.copyOf(encoded, encoded.length);
    ByteBuffer.wrap(oversized)
        .order(ByteOrder.BIG_ENDIAN)
        .putInt(4, CryptoHeaderCodec.MAX_HEADER_SIZE + 1);
    assertError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () -> CryptoHeaderCodec.parse(ByteBuffer.wrap(oversized)));
    assertError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () -> CryptoHeaderCodec.parse(ByteBuffer.wrap(Arrays.copyOf(encoded, encoded.length - 1))));
  }

  @Test
  public void testRewrapUsesNewHeaderKeyEpochAndContext() {
    byte[] secondWrapped = Arrays.copyOf(WRAPPED, WRAPPED.length);
    secondWrapped[0] ^= 1;
    CryptoHeaderV1 first = header(1, WRAPPED);
    CryptoHeaderV1 second = header(2, secondWrapped);

    assertFalse(Arrays.equals(bytes(first.getEncoded()), bytes(second.getEncoded())));
    assertFalse(Arrays.equals(first.getKeyWrapContext(), second.getKeyWrapContext()));
    assertEquals(1, first.getHeaderKeyEpoch());
    assertEquals(2, second.getHeaderKeyEpoch());
    CryptoHeaderCodec.verify(CryptoHeaderCodec.parse(first.getEncoded()), ROOT_DEK);
    CryptoHeaderCodec.verify(CryptoHeaderCodec.parse(second.getEncoded()), ROOT_DEK);
  }

  @Test
  public void testExternalGenerationFlagAndUtf8AreCanonical() {
    assertError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () ->
            CryptoHeaderCodec.seal(
                0,
                0,
                1,
                FILE_ID,
                42,
                CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE,
                LeakageMode.STRICT,
                KEY_ID,
                METADATA,
                WRAPPED,
                ROOT_DEK));
    assertError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () ->
            CryptoHeaderCodec.seal(
                0,
                CryptoHeaderCodec.OPTIONAL_EXTERNAL_GENERATION_ABSENT,
                1,
                FILE_ID,
                42,
                CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE,
                LeakageMode.STRICT,
                new byte[] {(byte) 0xC3, 0x28},
                METADATA,
                WRAPPED,
                ROOT_DEK));
  }

  private static CryptoHeaderV1 header(int headerKeyEpoch, byte[] wrapped) {
    return CryptoHeaderCodec.seal(
        0,
        CryptoHeaderCodec.OPTIONAL_EXTERNAL_GENERATION_ABSENT,
        headerKeyEpoch,
        FILE_ID,
        42,
        CryptoHeaderCodec.EXTERNAL_GENERATION_UNAVAILABLE,
        LeakageMode.STRICT,
        KEY_ID,
        METADATA,
        wrapped,
        ROOT_DEK);
  }

  private static void assertError(SecureFormatError expected, Runnable action) {
    SecureFormatException failure = assertThrows(SecureFormatException.class, action::run);
    assertEquals(expected, failure.getError());
  }

  private static byte[] bytes(ByteBuffer input) {
    ByteBuffer copy = input.duplicate();
    byte[] value = new byte[copy.remaining()];
    copy.get(value);
    return value;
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
