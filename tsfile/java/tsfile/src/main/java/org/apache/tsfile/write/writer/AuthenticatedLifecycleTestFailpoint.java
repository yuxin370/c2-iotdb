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

package org.apache.tsfile.write.writer;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;

/**
 * Process-local, default-off crash points used only by lifecycle subprocess tests.
 *
 * <p>There is no mutable registry or callback. A point is armed only when the explicit test guard
 * and exact point property are present at process start. The optional external-wait mode writes and
 * forces an observable marker, flushes the process streams, and waits for an external interruption
 * or a test-only continue marker. It never shuts down the operating system or touches a device.
 * Production behavior is unchanged when the guard is absent.
 */
final class AuthenticatedLifecycleTestFailpoint {

  static final String ENABLED_PROPERTY = "confidential.tsfile.test.failpoints.enabled";
  static final String POINT_PROPERTY = "confidential.tsfile.test.failpoint";
  static final String EXIT_CODE_PROPERTY = "confidential.tsfile.test.failpoint.exitCode";
  static final String MODE_PROPERTY = "confidential.tsfile.test.failpoint.mode";
  static final String REACHED_MARKER_PROPERTY = "confidential.tsfile.test.failpoint.reachedMarker";
  static final String CONTINUE_MARKER_PROPERTY =
      "confidential.tsfile.test.failpoint.continueMarker";
  static final String STATE_LOG_PROPERTY = "confidential.tsfile.test.failpoint.stateLog";
  static final String CASE_ID_PROPERTY = "confidential.tsfile.test.failpoint.caseId";
  static final String SOURCE_IDENTITY_PROPERTY =
      "confidential.tsfile.test.failpoint.sourceIdentity";
  static final String WAIT_EXTERNAL_MODE = "WAIT_EXTERNAL";

  enum Point {
    BEFORE_CRYPTO_HEADER_FORCE,
    AFTER_CRYPTO_HEADER_FORCE,
    BEFORE_EPOCH_RESERVATION_FORCE,
    AFTER_EPOCH_RESERVATION_FORCE,
    BEFORE_PAGE_CONTAINER_FORCE,
    AFTER_PAGE_CONTAINER_FORCE,
    BEFORE_STANDARD_METADATA_FORCE,
    AFTER_STANDARD_METADATA_FORCE,
    BEFORE_MANIFEST_FORCE,
    AFTER_MANIFEST_FORCE,
    BEFORE_ATOMIC_REPLACEMENT,
    AFTER_ATOMIC_REPLACEMENT
  }

  private AuthenticatedLifecycleTestFailpoint() {}

  static void hit(Point point) {
    if (!isArmed(point)) {
      return;
    }
    if (WAIT_EXTERNAL_MODE.equals(System.getProperty(MODE_PROPERTY, ""))) {
      waitForExternalInterruption(point);
      return;
    }
    int exitCode = Integer.getInteger(EXIT_CODE_PROPERTY, 91);
    if (exitCode < 1 || exitCode > 125) {
      exitCode = 91;
    }
    System.err.println("CCDB_TEST_FAILPOINT=" + point.name());
    System.err.flush();
    Runtime.getRuntime().halt(exitCode);
  }

  static boolean pageContainerForceRequired() {
    return isArmed(Point.BEFORE_PAGE_CONTAINER_FORCE) || isArmed(Point.AFTER_PAGE_CONTAINER_FORCE);
  }

  private static boolean isArmed(Point point) {
    return Boolean.getBoolean(ENABLED_PROPERTY)
        && point.name().equals(System.getProperty(POINT_PROPERTY, ""));
  }

  private static void waitForExternalInterruption(Point point) {
    try {
      Path reachedMarker = requiredAbsolutePath(REACHED_MARKER_PROPERTY);
      Path continueMarker = requiredAbsolutePath(CONTINUE_MARKER_PROPERTY);
      Path stateLog = requiredAbsolutePath(STATE_LOG_PROPERTY);
      String caseId = requiredToken(CASE_ID_PROPERTY);
      String sourceIdentity = requiredToken(SOURCE_IDENTITY_PROPERTY);
      String reachedUtc = Instant.now().toString();
      String json =
          String.format(
              java.util.Locale.ROOT,
              "{\"schema\":\"ccdb-m7-powerloss-reached-v1\","
                  + "\"case_id\":\"%s\",\"force_boundary\":\"%s\","
                  + "\"source_identity\":\"%s\",\"pid\":%d,"
                  + "\"reached_utc\":\"%s\"}%n",
              caseId,
              point.name(),
              sourceIdentity,
              ProcessHandle.current().pid(),
              reachedUtc);
      forceNewFile(reachedMarker, json);
      forceNewFile(
          stateLog,
          "CCDB_POWERLOSS_BOUNDARY_REACHED="
              + point.name()
              + "\ncase_id="
              + caseId
              + "\nsource_identity="
              + sourceIdentity
              + "\nreached_utc="
              + reachedUtc
              + "\nlogs_flushed=true\n");
      System.out.println("CCDB_POWERLOSS_BOUNDARY_REACHED=" + point.name());
      System.out.println("CCDB_POWERLOSS_CASE_ID=" + caseId);
      System.out.flush();
      System.err.flush();
      while (!Files.isRegularFile(continueMarker)) {
        Thread.sleep(100L);
      }
      System.out.println("CCDB_POWERLOSS_TEST_CONTINUE=" + point.name());
      System.out.flush();
    } catch (IOException error) {
      throw new UncheckedIOException(error);
    } catch (InterruptedException error) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(error);
    }
  }

  private static Path requiredAbsolutePath(String property) {
    String configured = System.getProperty(property, "").trim();
    if (configured.isEmpty()) {
      throw new IllegalStateException();
    }
    Path path = Path.of(configured);
    if (!path.isAbsolute() || path.getParent() == null || !Files.isDirectory(path.getParent())) {
      throw new IllegalStateException();
    }
    return path.normalize();
  }

  private static String requiredToken(String property) {
    String value = System.getProperty(property, "").trim();
    if (value.isEmpty()
        || value.indexOf('"') >= 0
        || value.indexOf('\n') >= 0
        || value.indexOf('\r') >= 0) {
      throw new IllegalStateException();
    }
    return value;
  }

  private static void forceNewFile(Path path, String content) throws IOException {
    byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
    try (FileChannel channel =
        FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
      ByteBuffer buffer = ByteBuffer.wrap(bytes);
      while (buffer.hasRemaining()) {
        channel.write(buffer);
      }
      channel.force(true);
    }
  }
}
