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
package org.apache.tsfile.encrypt;

import org.apache.tsfile.encrypt.segment.PrototypeFormatGuard;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.exception.encrypt.EncryptException;
import org.apache.tsfile.file.metadata.enums.EncryptionType;

import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;

public class AesGcmTest {

  private static final byte[] KEY = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
  private static String previousPrototypeMode;

  @BeforeClass
  public static void enablePrototypeMigrationMode() {
    previousPrototypeMode =
        System.setProperty(PrototypeFormatGuard.MIGRATION_PROPERTY, Boolean.TRUE.toString());
  }

  @AfterClass
  public static void restorePrototypeMigrationMode() {
    if (previousPrototypeMode == null) {
      System.clearProperty(PrototypeFormatGuard.MIGRATION_PROPERTY);
    } else {
      System.setProperty(PrototypeFormatGuard.MIGRATION_PROPERTY, previousPrototypeMode);
    }
  }

  @Test
  public void testCallerNonceAndExternalAadDirectBuffers() {
    byte[] value = "external-aad-segment".getBytes(StandardCharsets.UTF_8);
    byte[] nonce = new byte[12];
    Arrays.fill(nonce, (byte) 7);
    ByteBuffer aad = ByteBuffer.wrap("canonical-aad".getBytes(StandardCharsets.UTF_8));
    ByteBuffer source = ByteBuffer.allocateDirect(value.length);
    source.put(value).flip();
    ByteBuffer sealed = ByteBuffer.allocateDirect(value.length + 16);
    assertEquals(value.length + 16, AES_GCM.seal(source, sealed, KEY, nonce, aad));
    sealed.flip();

    ByteBuffer opened = ByteBuffer.allocateDirect(value.length);
    assertEquals(value.length, AES_GCM.open(sealed.duplicate(), opened, KEY, nonce, aad));
    opened.flip();
    byte[] actual = new byte[opened.remaining()];
    opened.get(actual);
    assertArrayEquals(value, actual);

    ByteBuffer wrongAad = ByteBuffer.wrap("different-aad".getBytes(StandardCharsets.UTF_8));
    assertThrows(
        EncryptException.class,
        () ->
            AES_GCM.open(
                sealed.duplicate(), ByteBuffer.allocate(value.length), KEY, nonce, wrongAad));
  }

  @Test
  public void testByteBufferRoundTripAndEnvelopeMetadata() {
    byte[] plaintext = "compressed-tsfile-page".getBytes(StandardCharsets.UTF_8);
    IEncryptor encryptor = IEncryptor.getEncryptor("AES_GCM", KEY);
    IDecryptor decryptor = IDecryptor.getDecryptor("AES_GCM", KEY);

    ByteBuffer encrypted = ByteBuffer.allocateDirect(encryptor.getEncryptedSize(plaintext.length));
    assertEquals(EncryptionType.AES_GCM, encryptor.getEncryptionType());
    assertEquals(encrypted.capacity(), encryptor.encrypt(ByteBuffer.wrap(plaintext), encrypted));
    encrypted.flip();

    AesGcmEnvelope.Metadata metadata = AesGcmEnvelope.inspect(encrypted);
    assertEquals(AesGcmEnvelope.VERSION_1, metadata.getEncryptionVersion());
    assertEquals(plaintext.length, metadata.getCiphertextSize());
    assertEquals(AesGcmEnvelope.NONCE_LENGTH, metadata.getNonce().length);
    assertEquals(AesGcmEnvelope.TAG_LENGTH, metadata.getTag().length);

    ByteBuffer decrypted = ByteBuffer.allocateDirect(decryptor.getDecryptedSize(encrypted));
    assertEquals(plaintext.length, decryptor.decrypt(encrypted, decrypted));
    decrypted.flip();
    byte[] actual = new byte[decrypted.remaining()];
    decrypted.get(actual);
    assertArrayEquals(plaintext, actual);
  }

  @Test
  public void testFreshNonceProducesDifferentCiphertext() {
    byte[] plaintext = "same plaintext".getBytes(StandardCharsets.UTF_8);
    IEncryptor encryptor = IEncryptor.getEncryptor("AES_GCM", KEY);
    byte[] first = encryptor.encrypt(plaintext);
    byte[] second = encryptor.encrypt(plaintext);

    assertFalse(Arrays.equals(first, second));
  }

  @Test
  public void testWrongKeyAndTamperingFailAuthentication() {
    byte[] encrypted =
        IEncryptor.getEncryptor("AES_GCM", KEY)
            .encrypt("authenticated".getBytes(StandardCharsets.UTF_8));
    byte[] wrongKey = "fedcba9876543210".getBytes(StandardCharsets.UTF_8);
    assertThrows(
        EncryptException.class,
        () -> IDecryptor.getDecryptor("AES_GCM", wrongKey).decrypt(encrypted));

    AesGcmEnvelope.Metadata metadata = AesGcmEnvelope.inspect(ByteBuffer.wrap(encrypted));
    encrypted[metadata.getSerializedSize() - 1] ^= 1;
    assertThrows(
        EncryptException.class, () -> IDecryptor.getDecryptor("AES_GCM", KEY).decrypt(encrypted));

    byte[] withTrailingByte =
        Arrays.copyOf(
            IEncryptor.getEncryptor("AES_GCM", KEY).encrypt(new byte[] {1, 2, 3}),
            AesGcmEnvelope.serializedSize(3) + 1);
    assertThrows(
        EncryptException.class,
        () -> IDecryptor.getDecryptor("AES_GCM", KEY).decrypt(withTrailingByte));
  }

  @Test
  public void testRetiredPgcmIsRejectedEvenInPrototypeMigrationMode() {
    ByteBuffer pgcm = ByteBuffer.allocate(32).putInt(0x5047434D);
    pgcm.flip();
    SecureFormatException error =
        assertThrows(
            SecureFormatException.class,
            () -> PageDataCrypto.decrypt(pgcm, IDecryptor.getDecryptor("AES_GCM", KEY)));
    assertEquals(SecureFormatError.PROTOTYPE_FORMAT_UNSUPPORTED, error.getError());
  }
}
