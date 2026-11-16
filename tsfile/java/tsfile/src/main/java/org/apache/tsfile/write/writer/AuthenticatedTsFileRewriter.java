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

import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.exception.write.WriteProcessException;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.write.TsFileWriter;

import java.io.File;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Atomic authenticated rewrite/compaction boundary that always creates a fresh file identity. */
public final class AuthenticatedTsFileRewriter {

  private AuthenticatedTsFileRewriter() {}

  public static AuthenticatedTsFileInspector.Report rewriteAtomically(
      List<Source> sources,
      File target,
      AuthenticatedTsFileConfig targetConfig,
      RewriteAction action)
      throws IOException, WriteProcessException {
    if (sources == null
        || sources.isEmpty()
        || target == null
        || targetConfig == null
        || action == null) {
      throw new IllegalArgumentException();
    }

    List<TsFileSequenceReader> readers = new ArrayList<>(sources.size());
    List<byte[]> sourceFileIds = new ArrayList<>(sources.size());
    File staging = null;
    try {
      for (Source source : sources) {
        if (source == null || source.file == null || source.config == null) {
          throw new IllegalArgumentException();
        }
        TsFileSequenceReader reader =
            new TsFileSequenceReader(source.file.getAbsolutePath(), source.config);
        try {
          reader.verifyAllAuthenticatedPages();
          sourceFileIds.add(reader.getAuthenticatedCryptoHeader().getFileId());
          readers.add(reader);
        } catch (IOException | RuntimeException e) {
          reader.close();
          throw e;
        }
      }

      File absoluteTarget = target.getAbsoluteFile();
      staging =
          Files.createTempFile(
                  absoluteTarget.toPath().getParent(),
                  "." + absoluteTarget.getName() + ".authenticated-rewrite-",
                  ".tmp")
              .toFile();
      try (TsFileWriter writer = new TsFileWriter(staging, targetConfig)) {
        action.rewrite(Collections.unmodifiableList(readers), writer);
      }

      AuthenticatedTsFileInspector.Report report =
          AuthenticatedTsFileInspector.inspect(staging, targetConfig);
      if (!report.isCompleteAndVerified()) {
        throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
      }
      for (byte[] sourceFileId : sourceFileIds) {
        if (MessageDigest.isEqual(sourceFileId, report.getFileId())) {
          throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
        }
      }

      closeReaders(readers);
      readers.clear();
      AuthenticatedLifecycleTestFailpoint.hit(
          AuthenticatedLifecycleTestFailpoint.Point.BEFORE_ATOMIC_REPLACEMENT);
      try {
        Files.move(
            staging.toPath(),
            absoluteTarget.toPath(),
            StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING);
      } catch (AtomicMoveNotSupportedException e) {
        throw new IOException(e);
      }
      try (FileChannel directory =
          FileChannel.open(absoluteTarget.toPath().getParent(), StandardOpenOption.READ)) {
        directory.force(true);
      }
      AuthenticatedLifecycleTestFailpoint.hit(
          AuthenticatedLifecycleTestFailpoint.Point.AFTER_ATOMIC_REPLACEMENT);
      staging = null;
      return report;
    } finally {
      closeReaders(readers);
      if (staging != null) {
        Files.deleteIfExists(staging.toPath());
      }
    }
  }

  private static void closeReaders(List<TsFileSequenceReader> readers) throws IOException {
    IOException failure = null;
    for (TsFileSequenceReader reader : readers) {
      try {
        reader.close();
      } catch (IOException e) {
        if (failure == null) {
          failure = e;
        } else {
          failure.addSuppressed(e);
        }
      }
    }
    if (failure != null) {
      throw failure;
    }
  }

  /** One authenticated input and its explicit key-provider configuration. */
  public static final class Source {
    private final File file;
    private final AuthenticatedTsFileConfig config;

    public Source(File file, AuthenticatedTsFileConfig config) {
      if (file == null || config == null) {
        throw new IllegalArgumentException();
      }
      this.file = file;
      this.config = config;
    }
  }

  @FunctionalInterface
  public interface RewriteAction {
    void rewrite(List<TsFileSequenceReader> verifiedSources, TsFileWriter target)
        throws IOException, WriteProcessException;
  }
}
