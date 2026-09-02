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

import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Per-file root identity, HKDF state and authenticated nonce-domain registry. */
public final class FileCryptoContext implements AutoCloseable {

  private static final byte[] FORMAT_LABEL = "CCDB-AS-1.0".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] INFO_PREFIX = "CCDB-AS-1.0/".getBytes(StandardCharsets.US_ASCII);
  private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
  private static final int MAX_DERIVED_KEYS = 64;
  private static final int MAX_CACHED_CIPHERS = 64;
  private static final int MAX_POOLED_BUFFERS = 256;
  private static final int MAX_POOLED_BUFFER_SIZE = 1024 * 1024;
  private static final long MAX_POOLED_PLAINTEXT_BYTES = 8L * 1024 * 1024;

  private final byte[] fileId;
  private final long fileEpoch;
  private final byte[] pseudoRandomKey;
  private final SecureTelemetry telemetry;
  private final Map<Integer, Integer> nonceDomains = new ConcurrentHashMap<>();
  private final Map<DerivedKeyId, SecretKeySpec> derivedKeys = new ConcurrentHashMap<>();
  private final Map<Thread, Cipher> ciphers = new ConcurrentHashMap<>();
  private final Map<Thread, byte[]> nonceBuffers = new ConcurrentHashMap<>();
  private final Map<Thread, byte[]> segmentAadBuffers = new ConcurrentHashMap<>();
  private final Map<Integer, ArrayDeque<byte[]>> plaintextBuffers = new HashMap<>();
  private final Set<byte[]> borrowedPlaintextBuffers =
      Collections.newSetFromMap(new IdentityHashMap<>());
  private int pooledPlaintextBufferCount;
  private long pooledPlaintextBytes;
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

  public void registerEpoch(int keyEpoch, int nonceDomain) {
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
    SecretKeySpec key = derivedKey(purpose, keyEpoch);
    try {
      return key.getEncoded();
    } finally {
      releaseDerivedKey(purpose, keyEpoch, key);
    }
  }

  SecretKeySpec derivedKey(KeyPurpose purpose, int keyEpoch) {
    return derivedKey(purpose, keyEpoch, QueryExecutionTelemetry.NONE);
  }

  private SecretKeySpec derivedKey(
      KeyPurpose purpose, int keyEpoch, QueryExecutionTelemetry queryTelemetry) {
    ensureOpen();
    if (purpose == null || keyEpoch <= 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    DerivedKeyId id = new DerivedKeyId(purpose, keyEpoch);
    SecretKeySpec cached = derivedKeys.get(id);
    if (cached != null) {
      return cached;
    }
    byte[] purposeBytes = purpose.getLabel().getBytes(StandardCharsets.US_ASCII);
    ByteBuffer info =
        ByteBuffer.allocate(INFO_PREFIX.length + purposeBytes.length + Integer.BYTES)
            .order(ByteOrder.BIG_ENDIAN);
    info.put(INFO_PREFIX).put(purposeBytes).putInt(keyEpoch);
    long startNanos = System.nanoTime();
    byte[] derived;
    try {
      derived = HkdfSha256.expand(pseudoRandomKey, info.array(), 32);
    } finally {
      queryTelemetry.recordKeyDerivation(System.nanoTime() - startNanos);
    }
    try {
      cached = new SecretKeySpec(derived, "AES");
    } finally {
      Arrays.fill(derived, (byte) 0);
    }
    synchronized (derivedKeys) {
      SecretKeySpec existing = derivedKeys.get(id);
      if (existing != null) {
        destroyKey(cached);
        return existing;
      }
      // Do not evict and destroy a key that another thread may still be passing to Cipher.init.
      // Rare epochs beyond the per-file bound use an uncached key for the current operation.
      if (derivedKeys.size() < MAX_DERIVED_KEYS) {
        derivedKeys.put(id, cached);
      }
    }
    return cached;
  }

  void initCipher(
      Cipher cipher, int mode, KeyPurpose purpose, int keyEpoch, GCMParameterSpec parameters)
      throws GeneralSecurityException {
    initCipher(cipher, mode, purpose, keyEpoch, parameters, QueryExecutionTelemetry.NONE);
  }

  void initCipher(
      Cipher cipher,
      int mode,
      KeyPurpose purpose,
      int keyEpoch,
      GCMParameterSpec parameters,
      QueryExecutionTelemetry queryTelemetry)
      throws GeneralSecurityException {
    if (queryTelemetry == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    SecretKeySpec key = derivedKey(purpose, keyEpoch, queryTelemetry);
    try {
      cipher.init(mode, key, parameters);
    } finally {
      // Providers copy key material during init. Keys beyond the bounded per-file cache are
      // operation-owned and can therefore be destroyed immediately after initialization.
      releaseDerivedKey(purpose, keyEpoch, key);
    }
  }

  private void releaseDerivedKey(KeyPurpose purpose, int keyEpoch, SecretKeySpec key) {
    if (derivedKeys.get(new DerivedKeyId(purpose, keyEpoch)) != key) {
      destroyKey(key);
    }
  }

  Cipher cipher() {
    ensureOpen();
    Thread thread = Thread.currentThread();
    Cipher cached = ciphers.get(thread);
    if (cached != null) {
      return cached;
    }
    try {
      Cipher created = Cipher.getInstance(AES_GCM_TRANSFORMATION);
      if (ciphers.size() < MAX_CACHED_CIPHERS) {
        Cipher existing = ciphers.putIfAbsent(thread, created);
        return existing == null ? created : existing;
      }
      return created;
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    }
  }

  synchronized byte[] borrowPlaintextBuffer(int length) {
    ensureOpen();
    if (length < 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ArrayDeque<byte[]> buffers = plaintextBuffers.get(length);
    byte[] result;
    if (buffers == null || buffers.isEmpty()) {
      result = new byte[length];
    } else {
      result = buffers.removeFirst();
      pooledPlaintextBufferCount--;
      pooledPlaintextBytes -= result.length;
      if (buffers.isEmpty()) {
        plaintextBuffers.remove(length);
      }
    }
    if (!borrowedPlaintextBuffers.add(result)) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return result;
  }

  synchronized void releasePlaintextBuffer(byte[] buffer) {
    if (buffer == null) {
      return;
    }
    Arrays.fill(buffer, (byte) 0);
    if (!borrowedPlaintextBuffers.remove(buffer)) {
      return;
    }
    if (closed
        || buffer.length == 0
        || buffer.length > MAX_POOLED_BUFFER_SIZE
        || pooledPlaintextBufferCount >= MAX_POOLED_BUFFERS
        || pooledPlaintextBytes + buffer.length > MAX_POOLED_PLAINTEXT_BYTES) {
      return;
    }
    plaintextBuffers.computeIfAbsent(buffer.length, ignored -> new ArrayDeque<>()).addFirst(buffer);
    pooledPlaintextBufferCount++;
    pooledPlaintextBytes += buffer.length;
  }

  byte[] nonce(int keyEpoch, long counter) {
    ensureOpen();
    if (counter <= 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    Integer nonceDomain = nonceDomains.get(keyEpoch);
    if (nonceDomain == null) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    byte[] nonce = threadBuffer(nonceBuffers, 12);
    ByteBuffer.wrap(nonce).order(ByteOrder.BIG_ENDIAN).putInt(nonceDomain).putLong(counter);
    return nonce;
  }

  byte[] segmentAad(SegmentDescriptor descriptor) {
    ensureOpen();
    byte[] aad = threadBuffer(segmentAadBuffers, AadEncoder.SEGMENT_AAD_SIZE);
    AadEncoder.encodeSegment(descriptor, aad);
    return aad;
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
      for (SecretKeySpec key : derivedKeys.values()) {
        try {
          key.destroy();
        } catch (Exception ignored) {
          // SecretKeySpec.destroy is best effort on older providers; the context PRK is still
          // explicitly wiped below and no key object remains reachable from this context.
        }
      }
      derivedKeys.clear();
      scrubCiphers();
      scrubBuffers(nonceBuffers);
      scrubBuffers(segmentAadBuffers);
      for (ArrayDeque<byte[]> buffers : plaintextBuffers.values()) {
        for (byte[] buffer : buffers) {
          Arrays.fill(buffer, (byte) 0);
        }
      }
      plaintextBuffers.clear();
      pooledPlaintextBufferCount = 0;
      pooledPlaintextBytes = 0;
      for (byte[] buffer : borrowedPlaintextBuffers) {
        Arrays.fill(buffer, (byte) 0);
      }
      borrowedPlaintextBuffers.clear();
      Arrays.fill(pseudoRandomKey, (byte) 0);
      nonceDomains.clear();
      closed = true;
    }
  }

  int derivedKeyCacheSizeForTest() {
    return derivedKeys.size();
  }

  synchronized long pooledPlaintextBytesForTest() {
    return pooledPlaintextBytes;
  }

  private static void destroyKey(SecretKeySpec key) {
    try {
      key.destroy();
    } catch (Exception ignored) {
      // Dropping the context-owned reference is the best available action on older providers.
    }
  }

  private void scrubCiphers() {
    byte[] zeroKey = new byte[32];
    byte[] zeroNonce = new byte[12];
    try {
      SecretKeySpec key = new SecretKeySpec(zeroKey, "AES");
      GCMParameterSpec parameters = new GCMParameterSpec(128, zeroNonce);
      for (Cipher cipher : ciphers.values()) {
        try {
          cipher.init(Cipher.ENCRYPT_MODE, key, parameters);
        } catch (GeneralSecurityException ignored) {
          // Dropping the cipher remains fail-closed; no cipher is returned after close.
        }
      }
    } finally {
      Arrays.fill(zeroKey, (byte) 0);
      Arrays.fill(zeroNonce, (byte) 0);
      ciphers.clear();
    }
  }

  private static byte[] threadBuffer(Map<Thread, byte[]> buffers, int length) {
    Thread thread = Thread.currentThread();
    byte[] cached = buffers.get(thread);
    if (cached != null) {
      return cached;
    }
    byte[] created = new byte[length];
    if (buffers.size() < MAX_CACHED_CIPHERS) {
      byte[] existing = buffers.putIfAbsent(thread, created);
      return existing == null ? created : existing;
    }
    return created;
  }

  private static void scrubBuffers(Map<Thread, byte[]> buffers) {
    for (byte[] buffer : buffers.values()) {
      Arrays.fill(buffer, (byte) 0);
    }
    buffers.clear();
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

  private static final class DerivedKeyId {
    private final KeyPurpose purpose;
    private final int keyEpoch;

    private DerivedKeyId(KeyPurpose purpose, int keyEpoch) {
      this.purpose = purpose;
      this.keyEpoch = keyEpoch;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof DerivedKeyId)) {
        return false;
      }
      DerivedKeyId that = (DerivedKeyId) other;
      return keyEpoch == that.keyEpoch && purpose == that.purpose;
    }

    @Override
    public int hashCode() {
      return Objects.hash(purpose, keyEpoch);
    }
  }
}
