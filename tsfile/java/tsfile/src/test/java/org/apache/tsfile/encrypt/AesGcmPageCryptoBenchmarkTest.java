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

import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Random;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertTrue;

/** Reproducible correctness/performance baseline for whole-page AES-GCM. */
public class AesGcmPageCryptoBenchmarkTest {

  private static final int PAGE_SIZE = 64 * 1024;
  private static final int WARMUP_ITERATIONS = 16;
  private static final int MEASURED_ITERATIONS = 256;

  @Test
  public void benchmarkWholePageRoundTrip() {
    byte[] key = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    byte[] page = new byte[PAGE_SIZE];
    new Random(0).nextBytes(page);
    IEncryptor encryptor = IEncryptor.getEncryptor("AES_GCM", key);
    IDecryptor decryptor = IDecryptor.getDecryptor("AES_GCM", key);

    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
      roundTrip(page, encryptor, decryptor);
    }
    long startNanos = System.nanoTime();
    byte[] lastResult = null;
    for (int i = 0; i < MEASURED_ITERATIONS; i++) {
      lastResult = roundTrip(page, encryptor, decryptor);
    }
    long elapsedNanos = System.nanoTime() - startNanos;

    assertArrayEquals(page, lastResult);
    double processedMiB = (double) PAGE_SIZE * MEASURED_ITERATIONS * 2 / (1024 * 1024);
    double throughputMiBPerSecond = processedMiB * 1_000_000_000 / elapsedNanos;
    assertTrue(throughputMiBPerSecond > 0);
    System.out.printf(
        Locale.ROOT,
        "AES_GCM_PAGE_BASELINE pageBytes=%d iterations=%d roundTripMiBPerSecond=%.2f overheadBytes=%d%n",
        PAGE_SIZE,
        MEASURED_ITERATIONS,
        throughputMiBPerSecond,
        encryptor.getEncryptedSize(PAGE_SIZE) - PAGE_SIZE);
  }

  private static byte[] roundTrip(byte[] page, IEncryptor encryptor, IDecryptor decryptor) {
    ByteBuffer encrypted = ByteBuffer.allocate(encryptor.getEncryptedSize(page.length));
    encryptor.encrypt(ByteBuffer.wrap(page), encrypted);
    encrypted.flip();
    ByteBuffer decrypted = ByteBuffer.allocate(decryptor.getDecryptedSize(encrypted));
    decryptor.decrypt(encrypted, decrypted);
    return decrypted.array();
  }
}
