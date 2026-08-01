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

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Per-file root identity, HKDF state and authenticated nonce-domain registry. */
public final class FileCryptoContext implements AutoCloseable {

  private static final byte[] FORMAT_LABEL = "CCDB-AS-1.0".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] INFO_PREFIX = "CCDB-AS-1.0/".getBytes(StandardCharsets.US_ASCII);

  private final byte[] fileId;
  private final long fileEpoch;
  private final byte[] pseudoRandomKey;
  private final SecureTelemetry telemetry;
  private final Map<Integer, Integer> nonceDomains = new HashMap<>();
  private volatile boolean closed;

  public FileCryptoContext(byte[] fileId, long fileEpoch, byte[] rootDek) {
    this(fileId, fileEpoch, rootDek, SecureTelemetry.NONE);
  }

  public FileCryptoContext(
      byte[] fileId, long fileEpoch, byte[] rootDek, SecureTelemetry telemetry) {
    if (fileId == null || fileId.length != 16 || rootDek == null || rootDek.length != 32) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    if (telemetry == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.fileId = Arrays.copyOf(fileId, fileId.length);
    this.fileEpoch = fileEpoch;
    this.telemetry = telemetry;
    byte[] salt = formatSalt(fileId, fileEpoch);
    try {
      pseudoRandomKey = HkdfSha256.extract(salt, rootDek);
    } finally {
      Arrays.fill(salt, (byte) 0);
    }
  }

  public synchronized void registerEpoch(int keyEpoch, int nonceDomain) {
    ensureOpen();
    if (keyEpoch <= 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    Integer existing = nonceDomains.putIfAbsent(keyEpoch, nonceDomain);
    if (existing != null && existing != nonceDomain) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
  }

  /** Verifies that an allocator was created from the persisted reservation for this key epoch. */
  public synchronized void verifyNonceAllocator(NonceAllocator allocator) {
    ensureOpen();
    if (allocator == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    Integer registeredDomain = nonceDomains.get(allocator.getKeyEpoch());
    if (registeredDomain == null || registeredDomain != allocator.getNonceDomain()) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
  }

  byte[] deriveKey(KeyPurpose purpose, int keyEpoch) {
    ensureOpen();
    if (keyEpoch <= 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    byte[] purposeBytes = purpose.getLabel().getBytes(StandardCharsets.US_ASCII);
    ByteBuffer info =
        ByteBuffer.allocate(INFO_PREFIX.length + purposeBytes.length + Integer.BYTES)
            .order(ByteOrder.BIG_ENDIAN);
    info.put(INFO_PREFIX).put(purposeBytes).putInt(keyEpoch);
    return HkdfSha256.expand(pseudoRandomKey, info.array(), 32);
  }

  byte[] nonce(int keyEpoch, long counter) {
    ensureOpen();
    if (counter <= 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    Integer nonceDomain;
    synchronized (this) {
      nonceDomain = nonceDomains.get(keyEpoch);
    }
    if (nonceDomain == null) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    return ByteBuffer.allocate(12)
        .order(ByteOrder.BIG_ENDIAN)
        .putInt(nonceDomain)
        .putLong(counter)
        .array();
  }

  void verifyIdentity(SegmentDescriptor descriptor) {
    ensureOpen();
    if (!MessageDigest.isEqual(fileId, descriptor.getFileId())
        || fileEpoch != descriptor.getFileEpoch()) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
  }

  void verifyIdentity(PageIdentity identity) {
    ensureOpen();
    if (!MessageDigest.isEqual(fileId, identity.getFileId())
        || fileEpoch != identity.getFileEpoch()) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
  }

  public byte[] getFileId() {
    return Arrays.copyOf(fileId, fileId.length);
  }

  public long getFileEpoch() {
    return fileEpoch;
  }

  SecureTelemetry telemetry() {
    return telemetry;
  }

  @Override
  public synchronized void close() {
    if (!closed) {
      Arrays.fill(pseudoRandomKey, (byte) 0);
      nonceDomains.clear();
      closed = true;
    }
  }

  private void ensureOpen() {
    if (closed) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
  }

  private static byte[] formatSalt(byte[] fileId, long fileEpoch) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      digest.update(FORMAT_LABEL);
      digest.update(fileId);
      digest.update(
          ByteBuffer.allocate(Long.BYTES).order(ByteOrder.BIG_ENDIAN).putLong(fileEpoch).array());
      return digest.digest();
    } catch (NoSuchAlgorithmException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    }
  }
}
