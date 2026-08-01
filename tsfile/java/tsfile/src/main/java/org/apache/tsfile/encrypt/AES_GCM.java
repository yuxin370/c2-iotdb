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

import org.apache.tsfile.exception.encrypt.EncryptException;
import org.apache.tsfile.file.metadata.enums.EncryptionType;
import org.apache.tsfile.i18n.Messages;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/** AES-GCM authenticated encryption using a versioned self-contained ciphertext envelope. */
public final class AES_GCM implements IEncrypt {

  private static final String TRANSFORMATION = "AES/GCM/NoPadding";
  private static final int TAG_LENGTH_BITS = AesGcmEnvelope.TAG_LENGTH * Byte.SIZE;
  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

  private final IEncryptor encryptor;
  private final IDecryptor decryptor;

  public AES_GCM(byte[] key) {
    byte[] validatedKey = validateAndCopyKey(key);
    this.encryptor = new AesGcmEncryptor(validatedKey);
    this.decryptor = new AesGcmDecryptor(validatedKey);
  }

  @Override
  public IEncryptor getEncryptor() {
    return encryptor;
  }

  @Override
  public IDecryptor getDecryptor() {
    return decryptor;
  }

  private static byte[] validateAndCopyKey(byte[] key) {
    if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
      throw new EncryptException(Messages.get("error.encrypt.aes_gcm_invalid_key"));
    }
    return Arrays.copyOf(key, key.length);
  }

  private static Cipher newCipher(int mode, byte[] key, byte[] nonce, byte[] authenticatedHeader)
      throws GeneralSecurityException {
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
    cipher.updateAAD(authenticatedHeader);
    return cipher;
  }

  /**
   * Formal primitive API: caller supplies the unique 12-byte nonce and canonical external AAD.
   * Output is ciphertext followed by the 16-byte GCM tag, with no AGCM envelope.
   */
  public static int seal(
      ByteBuffer plaintext,
      ByteBuffer ciphertextAndTag,
      byte[] key,
      byte[] nonce,
      ByteBuffer externalAad) {
    return cryptDetached(Cipher.ENCRYPT_MODE, plaintext, ciphertextAndTag, key, nonce, externalAad);
  }

  /**
   * Formal primitive API matching {@link #seal}; authentication failure never returns plaintext.
   */
  public static int open(
      ByteBuffer ciphertextAndTag,
      ByteBuffer plaintext,
      byte[] key,
      byte[] nonce,
      ByteBuffer externalAad) {
    return cryptDetached(Cipher.DECRYPT_MODE, ciphertextAndTag, plaintext, key, nonce, externalAad);
  }

  private static int cryptDetached(
      int mode,
      ByteBuffer source,
      ByteBuffer destination,
      byte[] suppliedKey,
      byte[] nonce,
      ByteBuffer externalAad) {
    if (source == null
        || destination == null
        || nonce == null
        || nonce.length != AesGcmEnvelope.NONCE_LENGTH
        || externalAad == null) {
      throw new EncryptException(Messages.get("error.encrypt.aes_gcm_invalid_parameters"));
    }
    byte[] key = validateAndCopyKey(suppliedKey);
    long outputSizeLong =
        mode == Cipher.ENCRYPT_MODE
            ? (long) source.remaining() + AesGcmEnvelope.TAG_LENGTH
            : (long) source.remaining() - AesGcmEnvelope.TAG_LENGTH;
    if (outputSizeLong < 0 || outputSizeLong > Integer.MAX_VALUE) {
      Arrays.fill(key, (byte) 0);
      throw new EncryptException(Messages.get("error.encrypt.aes_gcm_invalid_parameters"));
    }
    int outputSize = (int) outputSizeLong;
    if (destination.remaining() < outputSize) {
      Arrays.fill(key, (byte) 0);
      throw new EncryptException(
          Messages.format(
              "error.encrypt.aes_gcm_output_too_small", outputSize, destination.remaining()));
    }
    int start = destination.position();
    try {
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(
          mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
      cipher.updateAAD(externalAad.duplicate());
      cipher.doFinal(source, destination);
      return destination.position() - start;
    } catch (GeneralSecurityException e) {
      throw new EncryptException(
          Messages.get(
              mode == Cipher.ENCRYPT_MODE
                  ? "error.encrypt.aes_gcm_encrypt_failed"
                  : "error.encrypt.aes_gcm_authentication_failed"),
          e);
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  private static final class AesGcmEncryptor implements IEncryptor {
    private final byte[] key;

    private AesGcmEncryptor(byte[] key) {
      this.key = key;
    }

    @Override
    public byte[] encrypt(byte[] data) {
      return encrypt(data, 0, data.length);
    }

    @Override
    public byte[] encrypt(byte[] data, int offset, int size) {
      ByteBuffer destination = ByteBuffer.allocate(getEncryptedSize(size));
      encrypt(ByteBuffer.wrap(data, offset, size), destination);
      return destination.array();
    }

    @Override
    public int encrypt(ByteBuffer source, ByteBuffer destination) {
      int plaintextSize = source.remaining();
      int requiredSize = getEncryptedSize(plaintextSize);
      if (destination.remaining() < requiredSize) {
        throw new EncryptException(
            Messages.format(
                "error.encrypt.aes_gcm_output_too_small", requiredSize, destination.remaining()));
      }
      byte[] nonce = new byte[AesGcmEnvelope.NONCE_LENGTH];
      SECURE_RANDOM.nextBytes(nonce);
      int start = destination.position();
      AesGcmEnvelope.writeHeader(destination, plaintextSize, nonce);
      try {
        Cipher cipher =
            newCipher(
                Cipher.ENCRYPT_MODE,
                key,
                nonce,
                AesGcmEnvelope.authenticatedHeader(plaintextSize, nonce));
        cipher.doFinal(source, destination);
      } catch (GeneralSecurityException e) {
        throw new EncryptException(Messages.get("error.encrypt.aes_gcm_encrypt_failed"), e);
      }
      return destination.position() - start;
    }

    @Override
    public int getEncryptedSize(int plaintextSize) {
      return AesGcmEnvelope.serializedSize(plaintextSize);
    }

    @Override
    public EncryptionType getEncryptionType() {
      return EncryptionType.AES_GCM;
    }
  }

  private static final class AesGcmDecryptor implements IDecryptor {
    private final byte[] key;

    private AesGcmDecryptor(byte[] key) {
      this.key = key;
    }

    @Override
    public byte[] decrypt(byte[] data) {
      return decrypt(data, 0, data.length);
    }

    @Override
    public byte[] decrypt(byte[] data, int offset, int size) {
      ByteBuffer source = ByteBuffer.wrap(data, offset, size);
      ByteBuffer destination = ByteBuffer.allocate(getDecryptedSize(source));
      decrypt(source, destination);
      return destination.array();
    }

    @Override
    public int decrypt(ByteBuffer source, ByteBuffer destination) {
      AesGcmEnvelope.Metadata metadata = AesGcmEnvelope.inspect(source);
      if (metadata.getSerializedSize() != source.remaining()) {
        throw new EncryptException(Messages.get("error.encrypt.aes_gcm_invalid_envelope"));
      }
      if (destination.remaining() < metadata.getCiphertextSize()) {
        throw new EncryptException(
            Messages.format(
                "error.encrypt.aes_gcm_output_too_small",
                metadata.getCiphertextSize(),
                destination.remaining()));
      }
      ByteBuffer encryptedPayload = source.duplicate();
      encryptedPayload.position(metadata.getCiphertextOffset());
      encryptedPayload.limit(metadata.getTagOffset() + AesGcmEnvelope.TAG_LENGTH);
      int start = destination.position();
      try {
        Cipher cipher =
            newCipher(
                Cipher.DECRYPT_MODE,
                key,
                metadata.getNonce(),
                AesGcmEnvelope.authenticatedHeader(
                    metadata.getCiphertextSize(), metadata.getNonce()));
        cipher.doFinal(encryptedPayload, destination);
      } catch (GeneralSecurityException e) {
        throw new EncryptException(Messages.get("error.encrypt.aes_gcm_authentication_failed"), e);
      }
      source.position(metadata.getEnvelopeOffset() + metadata.getSerializedSize());
      return destination.position() - start;
    }

    @Override
    public int getDecryptedSize(ByteBuffer encryptedData) {
      return AesGcmEnvelope.inspect(encryptedData).getCiphertextSize();
    }

    @Override
    public EncryptionType getEncryptionType() {
      return EncryptionType.AES_GCM;
    }
  }
}
