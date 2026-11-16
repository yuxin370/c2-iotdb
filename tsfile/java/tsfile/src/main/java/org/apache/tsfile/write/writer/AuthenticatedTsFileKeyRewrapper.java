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

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.encrypt.segment.AuthenticatedFileManifest;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileWriterSession;
import org.apache.tsfile.encrypt.segment.CryptoHeaderCodec;
import org.apache.tsfile.encrypt.segment.CryptoHeaderV1;
import org.apache.tsfile.encrypt.segment.EpochReservationV1;
import org.apache.tsfile.encrypt.segment.RootDekKeyWrap;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.file.MetaMarker;
import org.apache.tsfile.read.TsFileSequenceReader;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

/** Atomic metadata-only root-DEK rewrap for a complete CCDB-AS-1.0 TsFile. */
public final class AuthenticatedTsFileKeyRewrapper {

  private AuthenticatedTsFileKeyRewrapper() {}

  public static void rewrap(
      File target,
      AuthenticatedTsFileConfig currentConfig,
      AuthenticatedTsFileConfig replacementConfig)
      throws IOException {
    if (target == null || currentConfig == null || replacementConfig == null) {
      throw new IllegalArgumentException("target and both key configurations are required");
    }

    CryptoHeaderV1 oldHeader;
    EpochReservationV1 oldEpoch;
    AuthenticatedFileManifest oldManifest;
    byte[] exactMetadata;
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(target.getAbsolutePath(), currentConfig)) {
      oldHeader = reader.getAuthenticatedCryptoHeader();
      oldEpoch = reader.getAuthenticatedEpochReservation();
      oldManifest = reader.getAuthenticatedFileManifest();
      long metadataOffset = oldManifest.getManifest().getStandardMetadataOffset();
      long metadataLength = oldManifest.getManifest().getStandardMetadataLength();
      if (metadataLength > Integer.MAX_VALUE) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      exactMetadata = readExact(target, metadataOffset, (int) metadataLength);
    }

    validateReplacement(oldHeader, replacementConfig);
    byte[] currentMasterKey = currentConfig.getMasterKey();
    byte[] rootDek;
    try {
      rootDek =
          RootDekKeyWrap.unwrap(
              oldHeader.getWrappedRootDek(),
              currentMasterKey,
              oldHeader.getKeyId(),
              oldHeader.getKeyWrapContext());
    } finally {
      Arrays.fill(currentMasterKey, (byte) 0);
    }
    File staging = null;
    try {
      int nextHeaderEpoch = Math.addExact(oldHeader.getHeaderKeyEpoch(), 1);
      byte[] replacementKeyId = replacementConfig.getKeyId();
      byte[] wrapContext =
          CryptoHeaderCodec.keyWrapContext(
              oldHeader.getFileId(), oldHeader.getFileEpoch(), nextHeaderEpoch, replacementKeyId);
      byte[] replacementMasterKey = replacementConfig.getMasterKey();
      byte[] wrappedRoot;
      try {
        wrappedRoot =
            RootDekKeyWrap.wrap(rootDek, replacementMasterKey, replacementKeyId, wrapContext);
      } finally {
        Arrays.fill(replacementMasterKey, (byte) 0);
      }
      CryptoHeaderV1 replacementHeader =
          CryptoHeaderCodec.seal(
              oldHeader.getRequiredFlags(),
              oldHeader.getOptionalFlags(),
              nextHeaderEpoch,
              oldHeader.getFileId(),
              oldHeader.getFileEpoch(),
              oldHeader.getExternalGeneration(),
              oldHeader.getLeakageMode(),
              replacementKeyId,
              oldHeader.getWrapMetadata(),
              wrappedRoot,
              rootDek);
      if (replacementHeader.getEncoded().remaining() != oldHeader.getEncoded().remaining()) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }

      java.nio.file.Path parent = target.getAbsoluteFile().toPath().getParent();
      staging =
          Files.createTempFile(parent, "." + target.getName() + ".key-rewrap-", ".tmp").toFile();
      Files.copy(
          target.toPath(),
          staging.toPath(),
          StandardCopyOption.REPLACE_EXISTING,
          StandardCopyOption.COPY_ATTRIBUTES);

      rewriteTail(
          staging, replacementConfig, replacementHeader, oldEpoch, oldManifest, exactMetadata);
      AuthenticatedLifecycleTestFailpoint.hit(
          AuthenticatedLifecycleTestFailpoint.Point.BEFORE_ATOMIC_REPLACEMENT);
      try {
        Files.move(
            staging.toPath(),
            target.toPath(),
            StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING);
      } catch (AtomicMoveNotSupportedException e) {
        throw new IOException("atomic authenticated key rewrap is not supported", e);
      }
      try (FileChannel directory =
          FileChannel.open(target.toPath().toAbsolutePath().getParent(), StandardOpenOption.READ)) {
        directory.force(true);
      }
      AuthenticatedLifecycleTestFailpoint.hit(
          AuthenticatedLifecycleTestFailpoint.Point.AFTER_ATOMIC_REPLACEMENT);
      staging = null;
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.NONCE_EXHAUSTED, e);
    } finally {
      Arrays.fill(rootDek, (byte) 0);
      if (staging != null) {
        Files.deleteIfExists(staging.toPath());
      }
    }
  }

  private static void rewriteTail(
      File staging,
      AuthenticatedTsFileConfig replacementConfig,
      CryptoHeaderV1 replacementHeader,
      EpochReservationV1 oldEpoch,
      AuthenticatedFileManifest oldManifest,
      byte[] exactMetadata)
      throws IOException {
    long oldMetadataOffset = oldManifest.getManifest().getStandardMetadataOffset();
    long oldManifestOffset = Math.addExact(oldMetadataOffset, exactMetadata.length);
    long oldEpochRecordOffset =
        findEpochRecordOffset(staging, oldEpoch.getEncoded(), oldMetadataOffset);
    try (RandomAccessFile output = new RandomAccessFile(staging, "rw")) {
      output.seek(TSFileConfig.MAGIC_STRING.length() + Byte.BYTES);
      output.write(bytes(replacementHeader.getEncoded()));
      AuthenticatedLifecycleTestFailpoint.hit(
          AuthenticatedLifecycleTestFailpoint.Point.BEFORE_CRYPTO_HEADER_FORCE);
      output.getChannel().force(true);
      AuthenticatedLifecycleTestFailpoint.hit(
          AuthenticatedLifecycleTestFailpoint.Point.AFTER_CRYPTO_HEADER_FORCE);
      try (AuthenticatedTsFileWriterSession session =
          AuthenticatedTsFileWriterSession.resumeForRewrap(
              replacementConfig,
              replacementHeader,
              oldEpoch,
              oldManifest,
              encodedEpoch -> {
                if (encodedEpoch.remaining() != oldEpoch.getEncoded().remaining()) {
                  throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
                }
                output.seek(oldEpochRecordOffset);
                output.write(bytes(encodedEpoch));
                AuthenticatedLifecycleTestFailpoint.hit(
                    AuthenticatedLifecycleTestFailpoint.Point.BEFORE_EPOCH_RESERVATION_FORCE);
                output.getChannel().force(true);
                AuthenticatedLifecycleTestFailpoint.hit(
                    AuthenticatedLifecycleTestFailpoint.Point.AFTER_EPOCH_RESERVATION_FORCE);
              })) {
        output.setLength(oldManifestOffset);
        output.seek(oldManifestOffset);
        AuthenticatedFileManifest replacementManifest =
            session.sealManifest(oldMetadataOffset, ByteBuffer.wrap(exactMetadata));
        byte[] encodedManifest = bytes(replacementManifest.getEncoded());
        output.write(encodedManifest);
        output.write(
            ByteBuffer.allocate(Integer.BYTES)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(encodedManifest.length)
                .array());
        output.write(TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET));
        AuthenticatedLifecycleTestFailpoint.hit(
            AuthenticatedLifecycleTestFailpoint.Point.BEFORE_MANIFEST_FORCE);
        output.getChannel().force(true);
        AuthenticatedLifecycleTestFailpoint.hit(
            AuthenticatedLifecycleTestFailpoint.Point.AFTER_MANIFEST_FORCE);
      }
    }
  }

  private static long findEpochRecordOffset(File file, ByteBuffer encodedEpoch, long upperBound)
      throws IOException {
    byte[] record = bytes(encodedEpoch);
    byte[] target = new byte[Byte.BYTES + record.length];
    target[0] = MetaMarker.CRYPTO_EPOCH;
    System.arraycopy(record, 0, target, Byte.BYTES, record.length);

    final int blockSize = 64 * 1024;
    byte[] block = new byte[blockSize + target.length - 1];
    int carry = 0;
    long consumed = 0;
    long found = -1;
    try (RandomAccessFile input = new RandomAccessFile(file, "r")) {
      while (consumed < upperBound) {
        int requested = (int) Math.min(blockSize, upperBound - consumed);
        int read = input.read(block, carry, requested);
        if (read < 0) {
          break;
        }
        int available = carry + read;
        long blockOffset = consumed - carry;
        for (int i = 0; i <= available - target.length; i++) {
          int j = 0;
          while (j < target.length && block[i + j] == target[j]) {
            j++;
          }
          if (j == target.length) {
            found = Math.addExact(blockOffset + i, Byte.BYTES);
          }
        }
        carry = Math.min(target.length - 1, available);
        System.arraycopy(block, available - carry, block, 0, carry);
        consumed += read;
      }
    }
    if (found < 0) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    return found;
  }

  private static void validateReplacement(
      CryptoHeaderV1 oldHeader, AuthenticatedTsFileConfig replacementConfig) {
    if (oldHeader.getHeaderKeyEpoch() == Integer.MAX_VALUE
        || oldHeader.getLeakageMode() != replacementConfig.getLeakageMode()
        || oldHeader.getExternalGeneration() != replacementConfig.getExternalGeneration()
        || oldHeader.getKeyId().length != replacementConfig.getKeyId().length) {
      throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
    }
  }

  private static byte[] readExact(File file, long offset, int length) throws IOException {
    byte[] result = new byte[length];
    try (RandomAccessFile input = new RandomAccessFile(file, "r")) {
      input.seek(offset);
      input.readFully(result);
    }
    return result;
  }

  private static byte[] bytes(ByteBuffer source) {
    ByteBuffer copy = source.duplicate();
    byte[] result = new byte[copy.remaining()];
    copy.get(result);
    return result;
  }
}
