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

import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** CER1 authenticator plus the append-and-force activation boundary. */
public final class EpochReservationCodec {

  public static final int RECORD_SIZE = 84;
  private static final byte[] MAGIC = "CER1".getBytes(StandardCharsets.US_ASCII);
  private static final int PREAMBLE_SIZE = RECORD_SIZE - SegmentDescriptor.GCM_TAG_SIZE;
  private static final int TAG_BITS = SegmentDescriptor.GCM_TAG_SIZE * Byte.SIZE;
  private static final String TRANSFORMATION = "AES/GCM/NoPadding";

  private final FileCryptoContext context;

  public EpochReservationCodec(FileCryptoContext context) {
    this.context = context;
  }

  public NonceAllocator sealAndForce(
      int manifestGeneration,
      int keyEpoch,
      int nonceDomain,
      long firstCounter,
      long counterLimit,
      byte[] previousManifestRoot,
      ForcedEpochSink sink)
      throws IOException {
    return sealAndForceRecord(
            manifestGeneration,
            keyEpoch,
            nonceDomain,
            firstCounter,
            counterLimit,
            previousManifestRoot,
            sink)
        .activate(context);
  }

  /** Persists and authenticates an epoch record without issuing a nonce before force completes. */
  public EpochReservationV1 sealAndForceRecord(
      int manifestGeneration,
      int keyEpoch,
      int nonceDomain,
      long firstCounter,
      long counterLimit,
      byte[] previousManifestRoot,
      ForcedEpochSink sink)
      throws IOException {
    if (sink == null) {
      malformed();
    }
    EpochReservationV1 reservation =
        seal(
            manifestGeneration,
            keyEpoch,
            nonceDomain,
            firstCounter,
            counterLimit,
            previousManifestRoot);
    sink.appendAndForce(reservation.getEncoded());
    context.telemetry().record(SecureTelemetry.Event.EPOCH_RESERVATION_FORCED, 1, RECORD_SIZE);
    return reservation;
  }

  public EpochReservationV1 parseAndVerify(ByteBuffer source) {
    if (source == null || source.remaining() < RECORD_SIZE) {
      malformed();
    }
    byte[] encoded = new byte[RECORD_SIZE];
    ByteBuffer copy = source.duplicate();
    copy.get(encoded);
    ByteBuffer input = ByteBuffer.wrap(encoded).order(ByteOrder.BIG_ENDIAN);
    try {
      if (!MessageDigest.isEqual(readBytes(input, MAGIC.length), MAGIC)
          || input.getInt() != RECORD_SIZE) {
        malformed();
      }
      int manifestGeneration = input.getInt();
      int keyEpoch = input.getInt();
      int nonceDomain = input.getInt();
      long firstCounter = input.getLong();
      long counterLimit = input.getLong();
      byte[] previousManifestRoot = readBytes(input, 32);
      byte[] preamble = Arrays.copyOf(encoded, PREAMBLE_SIZE);
      byte[] tag = Arrays.copyOfRange(encoded, PREAMBLE_SIZE, RECORD_SIZE);
      validate(manifestGeneration, keyEpoch, firstCounter, counterLimit, previousManifestRoot);
      authenticate(Cipher.DECRYPT_MODE, keyEpoch, nonceDomain, preamble, tag);
      source.position(source.position() + RECORD_SIZE);
      return new EpochReservationV1(
          manifestGeneration,
          keyEpoch,
          nonceDomain,
          firstCounter,
          counterLimit,
          previousManifestRoot,
          encoded);
    } catch (BufferUnderflowException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  /**
   * Validates recovery order and returns a new epoch. Every authenticated old epoch is consumed
   * forever, including one without a completed manifest.
   */
  public static int nextRecoveryKeyEpoch(List<EpochReservationV1> reservations) {
    if (reservations == null) {
      malformed();
    }
    int previousEpoch = 0;
    int previousGeneration = 0;
    for (EpochReservationV1 reservation : reservations) {
      if (reservation == null
          || reservation.getKeyEpoch() <= previousEpoch
          || reservation.getManifestGeneration() < previousGeneration) {
        throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
      }
      previousEpoch = reservation.getKeyEpoch();
      previousGeneration = reservation.getManifestGeneration();
    }
    if (previousEpoch == Integer.MAX_VALUE) {
      throw new SecureFormatException(SecureFormatError.NONCE_EXHAUSTED);
    }
    return previousEpoch + 1;
  }

  /** Returns immutable recovery order after authenticating each complete fixed-size record. */
  public List<EpochReservationV1> scanCompleteRecords(ByteBuffer source) {
    if (source == null) {
      malformed();
    }
    List<EpochReservationV1> reservations = new ArrayList<>();
    while (source.remaining() >= RECORD_SIZE) {
      reservations.add(parseAndVerify(source));
    }
    nextRecoveryKeyEpoch(reservations);
    return Collections.unmodifiableList(reservations);
  }

  private EpochReservationV1 seal(
      int manifestGeneration,
      int keyEpoch,
      int nonceDomain,
      long firstCounter,
      long counterLimit,
      byte[] previousManifestRoot) {
    validate(manifestGeneration, keyEpoch, firstCounter, counterLimit, previousManifestRoot);
    byte[] preamble =
        ByteBuffer.allocate(PREAMBLE_SIZE)
            .order(ByteOrder.BIG_ENDIAN)
            .put(MAGIC)
            .putInt(RECORD_SIZE)
            .putInt(manifestGeneration)
            .putInt(keyEpoch)
            .putInt(nonceDomain)
            .putLong(firstCounter)
            .putLong(counterLimit)
            .put(previousManifestRoot)
            .array();
    byte[] tag = authenticate(Cipher.ENCRYPT_MODE, keyEpoch, nonceDomain, preamble, null);
    byte[] encoded = Arrays.copyOf(preamble, RECORD_SIZE);
    System.arraycopy(tag, 0, encoded, preamble.length, tag.length);
    return new EpochReservationV1(
        manifestGeneration,
        keyEpoch,
        nonceDomain,
        firstCounter,
        counterLimit,
        previousManifestRoot,
        encoded);
  }

  private byte[] authenticate(
      int mode, int keyEpoch, int nonceDomain, byte[] preamble, byte[] tag) {
    byte[] key = context.deriveKey(KeyPurpose.RESERVATION, keyEpoch);
    try {
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(
          mode,
          new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(
              TAG_BITS,
              ByteBuffer.allocate(12)
                  .order(ByteOrder.BIG_ENDIAN)
                  .putInt(nonceDomain)
                  .putLong(0)
                  .array()));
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
      Arrays.fill(key, (byte) 0);
    }
  }

  private static void validate(
      int manifestGeneration,
      int keyEpoch,
      long firstCounter,
      long counterLimit,
      byte[] previousManifestRoot) {
    if (manifestGeneration <= 0
        || keyEpoch <= 0
        || firstCounter <= 0
        || counterLimit < firstCounter
        || previousManifestRoot == null
        || previousManifestRoot.length != 32) {
      malformed();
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
