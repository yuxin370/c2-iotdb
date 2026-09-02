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

import org.apache.tsfile.encoding.segment.AuthenticatedEncodingPageCodec;
import org.apache.tsfile.encoding.segment.EncodingAnalysis;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Owns the forced header/epoch boundary, nonce allocator, page records and completed manifest. */
public final class AuthenticatedTsFileWriterSession implements AutoCloseable {

  private static final int INITIAL_KEY_EPOCH = 1;
  private static final int INITIAL_GENERATION = 1;
  private static final long FIRST_COUNTER = 1;
  private static final SecureRandom RANDOM = new SecureRandom();

  private final AuthenticatedTsFileConfig config;
  private final FileCryptoContext context;
  private final CryptoHeaderV1 cryptoHeader;
  private final EpochReservationV1 epochReservation;
  private final NonceAllocator nonceAllocator;
  private final AuthenticatedEncodingPageCodec pageCodec;
  private final List<FileManifestV1.PageRecord> pages = new ArrayList<>();
  private final int manifestGeneration;
  private final int keyEpoch;
  private final byte[] previousManifestRoot;
  private long totalLogicalEnd;
  private boolean manifestSealed;

  private AuthenticatedTsFileWriterSession(
      AuthenticatedTsFileConfig config,
      FileCryptoContext context,
      CryptoHeaderV1 cryptoHeader,
      EpochReservationV1 epochReservation,
      NonceAllocator nonceAllocator,
      int manifestGeneration,
      int keyEpoch,
      byte[] previousManifestRoot,
      List<FileManifestV1.PageRecord> existingPages,
      long totalLogicalEnd) {
    this.config = config;
    this.context = context;
    this.cryptoHeader = cryptoHeader;
    this.epochReservation = epochReservation;
    this.nonceAllocator = nonceAllocator;
    this.manifestGeneration = manifestGeneration;
    this.keyEpoch = keyEpoch;
    this.previousManifestRoot = Arrays.copyOf(previousManifestRoot, previousManifestRoot.length);
    pages.addAll(existingPages);
    this.totalLogicalEnd = totalLogicalEnd;
    pageCodec = new AuthenticatedEncodingPageCodec(context);
  }

  public static AuthenticatedTsFileWriterSession create(
      AuthenticatedTsFileConfig config, HeaderSink headerSink, ForcedEpochSink epochSink)
      throws IOException {
    if (config == null || headerSink == null || epochSink == null) {
      malformed();
    }
    byte[] fileId = new byte[16];
    byte[] rootDek = new byte[32];
    RANDOM.nextBytes(fileId);
    RANDOM.nextBytes(rootDek);
    long fileEpoch = config.getFileEpoch() == null ? RANDOM.nextLong() : config.getFileEpoch();
    FileCryptoContext context =
        new FileCryptoContext(fileId, fileEpoch, rootDek, config.getTelemetry());
    try {
      byte[] keyId = config.getKeyId();
      byte[] wrapContext =
          CryptoHeaderCodec.keyWrapContext(fileId, fileEpoch, INITIAL_KEY_EPOCH, keyId);
      byte[] masterKey = config.getMasterKey();
      byte[] wrappedRootDek;
      try {
        wrappedRootDek = RootDekKeyWrap.wrap(rootDek, masterKey, keyId, wrapContext);
      } finally {
        Arrays.fill(masterKey, (byte) 0);
      }
      int optionalFlags =
          config.hasExternalGeneration()
              ? 0
              : CryptoHeaderCodec.OPTIONAL_EXTERNAL_GENERATION_ABSENT;
      CryptoHeaderV1 header =
          CryptoHeaderCodec.seal(
              0,
              optionalFlags,
              INITIAL_KEY_EPOCH,
              fileId,
              fileEpoch,
              config.getExternalGeneration(),
              config.getLeakageMode(),
              keyId,
              new byte[0],
              wrappedRootDek,
              rootDek);
      headerSink.writeAndForce(header.getEncoded());

      int nonceDomain = RANDOM.nextInt();
      EpochReservationCodec epochCodec = new EpochReservationCodec(context);
      EpochReservationV1 epoch =
          epochCodec.sealAndForceRecord(
              INITIAL_GENERATION,
              INITIAL_KEY_EPOCH,
              nonceDomain,
              FIRST_COUNTER,
              Long.MAX_VALUE,
              new byte[32],
              epochSink);
      NonceAllocator allocator = epoch.activate(context);
      return new AuthenticatedTsFileWriterSession(
          config,
          context,
          header,
          epoch,
          allocator,
          INITIAL_GENERATION,
          INITIAL_KEY_EPOCH,
          new byte[32],
          java.util.Collections.emptyList(),
          0);
    } catch (Throwable t) {
      context.close();
      throw t;
    } finally {
      Arrays.fill(rootDek, (byte) 0);
    }
  }

  /**
   * Resumes a verified complete file with a fresh manifest generation and key epoch. The new epoch
   * record is forced before this method returns and before any page nonce can be allocated.
   */
  public static AuthenticatedTsFileWriterSession resume(
      AuthenticatedTsFileConfig config,
      CryptoHeaderV1 cryptoHeader,
      EpochReservationV1 previousEpoch,
      AuthenticatedFileManifest previousManifest,
      ForcedEpochSink epochSink)
      throws IOException {
    return resumeWithNonceDomain(
        config, cryptoHeader, previousEpoch, previousManifest, RANDOM.nextInt(), epochSink);
  }

  /**
   * Reseals metadata after a root-DEK rewrap while replacing the latest fixed-size epoch record in
   * place. Reusing its nonce domain is safe because the replacement uses a fresh key epoch.
   */
  public static AuthenticatedTsFileWriterSession resumeForRewrap(
      AuthenticatedTsFileConfig config,
      CryptoHeaderV1 cryptoHeader,
      EpochReservationV1 previousEpoch,
      AuthenticatedFileManifest previousManifest,
      ForcedEpochSink epochSink)
      throws IOException {
    return resumeWithNonceDomain(
        config,
        cryptoHeader,
        previousEpoch,
        previousManifest,
        previousEpoch == null ? 0 : previousEpoch.getNonceDomain(),
        epochSink);
  }

  private static AuthenticatedTsFileWriterSession resumeWithNonceDomain(
      AuthenticatedTsFileConfig config,
      CryptoHeaderV1 cryptoHeader,
      EpochReservationV1 previousEpoch,
      AuthenticatedFileManifest previousManifest,
      int nextNonceDomain,
      ForcedEpochSink epochSink)
      throws IOException {
    if (config == null
        || cryptoHeader == null
        || previousEpoch == null
        || previousManifest == null
        || epochSink == null) {
      malformed();
    }
    FileManifestV1 old = previousManifest.getManifest();
    if (old.getGeneration() != previousEpoch.getManifestGeneration()
        || previousManifest.getKeyEpoch() != previousEpoch.getKeyEpoch()
        || !java.security.MessageDigest.isEqual(config.getKeyId(), cryptoHeader.getKeyId())
        || old.getLeakageMode() != config.getLeakageMode()
        || (config.hasExternalGeneration()
            && old.getExternalGeneration() != config.getExternalGeneration())
        || old.getGeneration() == Integer.MAX_VALUE
        || previousEpoch.getKeyEpoch() == Integer.MAX_VALUE) {
      throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
    }
    byte[] masterKey = config.getMasterKey();
    byte[] rootDek;
    try {
      rootDek =
          RootDekKeyWrap.unwrap(
              cryptoHeader.getWrappedRootDek(),
              masterKey,
              cryptoHeader.getKeyId(),
              cryptoHeader.getKeyWrapContext());
    } finally {
      Arrays.fill(masterKey, (byte) 0);
    }
    FileCryptoContext context =
        new FileCryptoContext(
            cryptoHeader.getFileId(), cryptoHeader.getFileEpoch(), rootDek, config.getTelemetry());
    try {
      CryptoHeaderCodec.verify(CryptoHeaderCodec.parse(cryptoHeader.getEncoded()), rootDek);
      int nextGeneration = old.getGeneration() + 1;
      int nextKeyEpoch = previousEpoch.getKeyEpoch() + 1;
      EpochReservationV1 epoch =
          new EpochReservationCodec(context)
              .sealAndForceRecord(
                  nextGeneration,
                  nextKeyEpoch,
                  nextNonceDomain,
                  FIRST_COUNTER,
                  Long.MAX_VALUE,
                  previousManifest.getManifestRoot(),
                  epochSink);
      NonceAllocator allocator = epoch.activate(context);
      return new AuthenticatedTsFileWriterSession(
          config,
          context,
          cryptoHeader,
          epoch,
          allocator,
          nextGeneration,
          nextKeyEpoch,
          previousManifest.getManifestRoot(),
          old.getPages(),
          old.getTotalLogicalEnd());
    } catch (Throwable t) {
      context.close();
      throw t;
    } finally {
      Arrays.fill(rootDek, (byte) 0);
    }
  }

  public AuthenticatedEncodingPageCodec.SealedPage sealPage(
      EncodingAnalysis analysis,
      PageIdentity identity,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags) {
    ensureActive();
    return pageCodec.seal(
        analysis,
        identity,
        nonceAllocator,
        encodingId,
        dataTypeId,
        compressionId,
        featureFlags,
        config.getLeakageMode());
  }

  public void recordPage(
      AuthenticatedEncodingPageCodec.SealedPage sealedPage,
      PageIdentity identity,
      long bodyOffset,
      ByteBuffer exactPageHeader) {
    ensureActive();
    if (sealedPage == null || identity == null || exactPageHeader == null) {
      malformed();
    }
    AuthenticatedSegmentContainer opened = pageCodec.open(sealedPage.getContainer(), identity);
    SegmentDirectory directory = opened.getDirectory();
    pages.add(
        new FileManifestV1.PageRecord(
            identity,
            bodyOffset,
            sealedPage.getContainer().remaining(),
            SegmentHashes.sha256(exactPageHeader),
            SegmentHashes.sha256(opened.getAuthenticatedDirectoryRecord()),
            directory.getLogicalStart(),
            directory.getLogicalCount(),
            directory.getSelectionFlags(),
            directory.getTimeMin(),
            directory.getTimeMax(),
            directory.getEntries().size()));
    totalLogicalEnd =
        Math.addExact(totalLogicalEnd, Integer.toUnsignedLong(directory.getLogicalCount()));
  }

  public AuthenticatedFileManifest sealManifest(
      long standardMetadataOffset, ByteBuffer exactStandardMetadata) {
    ensureActive();
    if (standardMetadataOffset < 0 || exactStandardMetadata == null) {
      malformed();
    }
    ByteBuffer metadata = exactStandardMetadata.asReadOnlyBuffer();
    FileManifestV1.Builder builder =
        FileManifestV1.builder(
                context.getFileId(),
                context.getFileEpoch(),
                config.getExternalGeneration(),
                manifestGeneration,
                config.getLeakageMode())
            .cryptoHeaderDigest(SegmentHashes.sha256(cryptoHeader.getEncoded()))
            .latestEpochRecordDigest(SegmentHashes.sha256(epochReservation.getEncoded()))
            .previousManifestRoot(previousManifestRoot)
            .standardMetadata(
                standardMetadataOffset, metadata.remaining(), SegmentHashes.sha256(metadata))
            .totalLogicalEnd(totalLogicalEnd)
            .approvedFlags(0);
    for (FileManifestV1.PageRecord page : pages) {
      builder.addPage(page);
    }
    AuthenticatedFileManifest result =
        new FileManifestCodec(context)
            .seal(builder.build(), cryptoHeader, keyEpoch, nonceAllocator.allocate());
    manifestSealed = true;
    return result;
  }

  public PageIdentity pageIdentity(
      int chunkGroupOrdinal,
      int chunkOrdinal,
      int pageOrdinal,
      int columnOrdinal,
      byte[] measurementCommitment) {
    ensureActive();
    return new PageIdentity(
        context.getFileId(),
        context.getFileEpoch(),
        manifestGeneration,
        chunkGroupOrdinal,
        chunkOrdinal,
        pageOrdinal,
        columnOrdinal,
        measurementCommitment);
  }

  public CryptoHeaderV1 getCryptoHeader() {
    return cryptoHeader;
  }

  public EpochReservationV1 getEpochReservation() {
    return epochReservation;
  }

  public boolean isManifestSealed() {
    return manifestSealed;
  }

  public SegmentLayoutMode getSegmentLayoutMode() {
    return config.getSegmentLayoutMode();
  }

  public int getSegmentTargetLogicalPositions() {
    return config.getSegmentTargetLogicalPositions();
  }

  private void ensureActive() {
    if (manifestSealed) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
  }

  @Override
  public void close() {
    context.close();
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  @FunctionalInterface
  public interface HeaderSink {
    void writeAndForce(ByteBuffer authenticatedHeader) throws IOException;
  }
}
