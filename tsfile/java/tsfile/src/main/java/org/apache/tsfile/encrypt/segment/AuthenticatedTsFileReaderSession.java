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
import org.apache.tsfile.encoding.segment.AuthenticatedPageQueryExecutor;
import org.apache.tsfile.encoding.segment.EncodingSegmentAdapter;
import org.apache.tsfile.encoding.segment.QueryIntent;
import org.apache.tsfile.encoding.segment.VerifiedWholePage;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Verified v5 file context used to authenticate the manifest before opening any page. */
public final class AuthenticatedTsFileReaderSession implements AutoCloseable {

  private final AuthenticatedTsFileConfig config;
  private final FileCryptoContext context;
  private final CryptoHeaderV1 cryptoHeader;
  private EpochReservationV1 epochReservation;
  private final List<EpochReservationV1> epochReservations = new ArrayList<>();
  private final AuthenticatedEncodingPageCodec pageCodec;
  private final AuthenticatedPageQueryExecutor queryExecutor;
  private AuthenticatedFileManifest manifest;

  private AuthenticatedTsFileReaderSession(
      AuthenticatedTsFileConfig config,
      FileCryptoContext context,
      CryptoHeaderV1 cryptoHeader,
      EpochReservationV1 epochReservation) {
    this.config = config;
    this.context = context;
    this.cryptoHeader = cryptoHeader;
    this.epochReservation = epochReservation;
    epochReservations.add(epochReservation);
    pageCodec = new AuthenticatedEncodingPageCodec(context);
    queryExecutor = new AuthenticatedPageQueryExecutor(context, config.getTelemetry());
  }

  public static AuthenticatedTsFileReaderSession openPrefix(
      AuthenticatedTsFileConfig config, ByteBuffer encodedHeader, ByteBuffer encodedEpoch) {
    if (config == null || encodedHeader == null || encodedEpoch == null) {
      malformed();
    }
    UnverifiedCryptoHeader unverified = CryptoHeaderCodec.parse(encodedHeader.duplicate());
    if (!MessageDigest.isEqual(config.getKeyId(), unverified.getKeyId())) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    byte[] masterKey = config.getMasterKey();
    byte[] rootDek;
    try {
      rootDek =
          RootDekKeyWrap.unwrap(
              unverified.getWrappedRootDek(),
              masterKey,
              unverified.getKeyId(),
              unverified.getKeyWrapContext());
    } finally {
      Arrays.fill(masterKey, (byte) 0);
    }
    FileCryptoContext context =
        new FileCryptoContext(
            unverified.getFileId(), unverified.getFileEpoch(), rootDek, config.getTelemetry());
    try {
      CryptoHeaderV1 header = CryptoHeaderCodec.verify(unverified, rootDek);
      verifyConfiguration(config, header);
      EpochReservationV1 epoch =
          new EpochReservationCodec(context).parseAndVerify(encodedEpoch.duplicate());
      registerRewrappedHistoricalEpochs(context, 1, epoch);
      epoch.activate(context);
      return new AuthenticatedTsFileReaderSession(config, context, header, epoch);
    } catch (Throwable t) {
      context.close();
      throw t;
    } finally {
      Arrays.fill(rootDek, (byte) 0);
    }
  }

  AuthenticatedModificationCodec modificationCodec(boolean compaction) {
    return new AuthenticatedModificationCodec(
        context.deriveKey(KeyPurpose.MODIFICATION, 1), compaction);
  }

  public AuthenticatedFileManifest openManifest(ByteBuffer encodedManifest) {
    if (manifest != null || encodedManifest == null) {
      malformed();
    }
    FileManifestCodec codec = new FileManifestCodec(context);
    manifest =
        config.hasExternalGeneration()
            ? codec.open(encodedManifest, cryptoHeader, config.getExternalGeneration())
            : codec.open(encodedManifest, cryptoHeader);
    if (!MessageDigest.isEqual(
            manifest.getManifest().getLatestEpochRecordDigest(),
            SegmentHashes.sha256(epochReservation.getEncoded()))
        || !MessageDigest.isEqual(
            manifest.getManifest().getPreviousManifestRoot(),
            epochReservation.getPreviousManifestRoot())
        || manifest.getManifest().getGeneration() != epochReservation.getManifestGeneration()) {
      throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
    }
    return manifest;
  }

  /** Authenticates and activates the next persisted append/recovery epoch in physical order. */
  public EpochReservationV1 acceptEpoch(ByteBuffer encodedEpoch) {
    if (manifest != null || encodedEpoch == null) {
      malformed();
    }
    EpochReservationV1 next =
        new EpochReservationCodec(context).parseAndVerify(encodedEpoch.duplicate());
    if (next.getKeyEpoch() <= epochReservation.getKeyEpoch()
        || next.getManifestGeneration() < epochReservation.getManifestGeneration()) {
      throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
    }
    registerRewrappedHistoricalEpochs(context, epochReservation.getKeyEpoch() + 1, next);
    next.activate(context);
    epochReservation = next;
    epochReservations.add(next);
    return next;
  }

  public ByteBuffer openPage(
      ByteBuffer encodedContainer,
      PageIdentity identity,
      long bodyOffset,
      ByteBuffer exactPageHeader) {
    return openPage(
        encodedContainer, identity, bodyOffset, exactPageHeader, QueryExecutionTelemetry.NONE);
  }

  public ByteBuffer openPage(
      ByteBuffer encodedContainer,
      PageIdentity identity,
      long bodyOffset,
      ByteBuffer exactPageHeader,
      QueryExecutionTelemetry queryTelemetry) {
    if (manifest == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    int encodedLength = encodedContainer.remaining();
    AuthenticatedSegmentContainer container =
        pageCodec.open(encodedContainer, identity, queryTelemetry);
    manifest.verifyPage(identity, bodyOffset, encodedLength, exactPageHeader, container);
    return pageCodec.openExactEncodedPage(container, identity, queryTelemetry);
  }

  /**
   * Authenticates a committed on-disk page directory, then executes a query-derived segment
   * selection. The caller supplies page identity from the authenticated manifest, never a segment
   * ordinal.
   */
  public AuthenticatedPageQueryExecutor.QueryResult queryPage(
      ByteBuffer encodedContainer,
      PageIdentity identity,
      long bodyOffset,
      ByteBuffer exactPageHeader,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType)
      throws IOException {
    AuthenticatedSegmentContainer container =
        openAndVerifyContainer(encodedContainer, identity, bodyOffset, exactPageHeader);
    return queryExecutor.executeStoredPage(
        container,
        intent,
        adapter,
        dataType,
        ReadWriteForEncodingUtils.readUnsignedVarInt(exactPageHeader.duplicate()));
  }

  /**
   * Executes a direct query after authenticating the directory prefix and reading only selected
   * segment frames from the caller's positional source.
   */
  public AuthenticatedPageQueryExecutor.QueryResult queryPageSelective(
      ByteBuffer authenticatedDirectoryRecord,
      PageIdentity identity,
      long bodyOffset,
      long totalBodyLength,
      ByteBuffer exactPageHeader,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType,
      AuthenticatedSegmentFrameSource frameSource)
      throws IOException {
    try (SelectivePage page =
        openSelectivePage(
            authenticatedDirectoryRecord,
            identity,
            bodyOffset,
            totalBodyLength,
            exactPageHeader,
            frameSource)) {
      return page.query(intent, adapter, dataType);
    }
  }

  /** Opens one query-scoped page whose verified directory and ciphertext frames can be reused. */
  public SelectivePage openSelectivePage(
      ByteBuffer authenticatedDirectoryRecord,
      PageIdentity identity,
      long bodyOffset,
      long totalBodyLength,
      ByteBuffer exactPageHeader,
      AuthenticatedSegmentFrameSource frameSource) {
    return openSelectivePage(
        authenticatedDirectoryRecord,
        identity,
        bodyOffset,
        totalBodyLength,
        exactPageHeader,
        frameSource,
        QueryExecutionTelemetry.NONE);
  }

  /** Opens one query-scoped page with explicit read policy and query-local telemetry. */
  public SelectivePage openSelectivePage(
      ByteBuffer authenticatedDirectoryRecord,
      PageIdentity identity,
      long bodyOffset,
      long totalBodyLength,
      ByteBuffer exactPageHeader,
      AuthenticatedSegmentFrameSource frameSource,
      QueryExecutionTelemetry queryTelemetry) {
    if (frameSource == null) {
      malformed();
    }
    AuthenticatedSegmentContainer container =
        openAndVerifyDirectory(
            authenticatedDirectoryRecord,
            identity,
            bodyOffset,
            totalBodyLength,
            exactPageHeader,
            queryTelemetry);
    return new SelectivePage(
        container,
        frameSource,
        segmentExecutionMode(),
        queryTelemetry,
        ReadWriteForEncodingUtils.readUnsignedVarInt(exactPageHeader.duplicate()));
  }

  /** Opens a page for nonce/format inspection without exposing plaintext or key material. */
  public AuthenticatedSegmentContainer verifyPageContainer(
      ByteBuffer encodedContainer,
      PageIdentity identity,
      long bodyOffset,
      ByteBuffer exactPageHeader) {
    return openAndVerifyContainer(encodedContainer, identity, bodyOffset, exactPageHeader);
  }

  /** Executes an aligned time/value page pair as one publish-or-abort query unit. */
  public AuthenticatedPageQueryExecutor.PairedQueryResult queryPairedPages(
      ByteBuffer encodedTimeContainer,
      PageIdentity timeIdentity,
      long timeBodyOffset,
      ByteBuffer exactTimePageHeader,
      QueryIntent timeIntent,
      EncodingSegmentAdapter timeAdapter,
      ByteBuffer encodedValueContainer,
      PageIdentity valueIdentity,
      long valueBodyOffset,
      ByteBuffer exactValuePageHeader,
      QueryIntent valueIntent,
      EncodingSegmentAdapter valueAdapter,
      TSDataType valueDataType)
      throws IOException {
    AuthenticatedSegmentContainer timeContainer =
        openAndVerifyContainer(
            encodedTimeContainer, timeIdentity, timeBodyOffset, exactTimePageHeader);
    AuthenticatedSegmentContainer valueContainer =
        openAndVerifyContainer(
            encodedValueContainer, valueIdentity, valueBodyOffset, exactValuePageHeader);
    return queryExecutor.executePaired(
        timeContainer,
        timeIntent,
        timeAdapter,
        valueContainer,
        valueIntent,
        valueAdapter,
        valueDataType,
        ReadWriteForEncodingUtils.readUnsignedVarInt(exactTimePageHeader.duplicate()),
        ReadWriteForEncodingUtils.readUnsignedVarInt(exactValuePageHeader.duplicate()));
  }

  private AuthenticatedSegmentContainer openAndVerifyDirectory(
      ByteBuffer authenticatedDirectoryRecord,
      PageIdentity identity,
      long bodyOffset,
      long totalBodyLength,
      ByteBuffer exactPageHeader,
      QueryExecutionTelemetry queryTelemetry) {
    if (manifest == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    AuthenticatedSegmentContainer container =
        pageCodec.openDirectory(
            authenticatedDirectoryRecord, identity, totalBodyLength, queryTelemetry);
    manifest.verifyPage(identity, bodyOffset, totalBodyLength, exactPageHeader, container);
    return container;
  }

  private void installSelection(
      AuthenticatedSegmentContainer container,
      SegmentSelection selection,
      AuthenticatedSegmentFrameSource frameSource,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (selection == null || frameSource == null) {
      malformed();
    }
    List<SegmentDirectory.Entry> missing = new ArrayList<>();
    for (SegmentDirectory.Entry entry : selection.getSelectedEntries()) {
      if (!container.hasSegment(entry.getDescriptor().getSegmentOrdinal())) {
        missing.add(entry);
      }
    }
    if (missing.isEmpty()) {
      return;
    }
    SegmentSelection missingSelection = new SegmentSelection(missing, Collections.emptyList());
    List<EncryptedSegment> loaded = new ArrayList<>(missing.size());
    int entryIndex = 0;
    for (SegmentSelection.PhysicalRange range : missingSelection.getPhysicalRanges()) {
      long length = Math.subtractExact(range.getEndExclusive(), range.getStartInclusive());
      ByteBuffer ciphertext = frameSource.read(range.getStartInclusive(), Math.toIntExact(length));
      if (ciphertext == null || ciphertext.remaining() != length) {
        throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
      }
      queryTelemetry.recordBytesRead(length);
      while (entryIndex < missing.size()) {
        SegmentDescriptor descriptor = missing.get(entryIndex).getDescriptor();
        long frameStart = descriptor.getCiphertextOffset();
        long frameEnd = Math.addExact(frameStart, descriptor.getCiphertextLength());
        if (frameStart < range.getStartInclusive() || frameEnd > range.getEndExclusive()) {
          break;
        }
        int relativeStart = Math.toIntExact(frameStart - range.getStartInclusive());
        ByteBuffer frame = ciphertext.asReadOnlyBuffer();
        frame.position(relativeStart).limit(relativeStart + descriptor.getCiphertextLength());
        loaded.add(new EncryptedSegment(descriptor, frame.slice().asReadOnlyBuffer()));
        entryIndex++;
      }
    }
    if (entryIndex != missing.size()) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    pageCodec.installSelectedFrames(container, loaded);
  }

  public final class SelectivePage implements AutoCloseable {
    private final AuthenticatedSegmentContainer container;
    private final AuthenticatedSegmentFrameSource frameSource;
    private final AuthenticatedQueryExecutionMode executionMode;
    private final QueryExecutionTelemetry queryTelemetry;
    private final int uncompressedSize;
    private VerifiedWholePage wholePage;

    private SelectivePage(
        AuthenticatedSegmentContainer container,
        AuthenticatedSegmentFrameSource frameSource,
        AuthenticatedQueryExecutionMode executionMode,
        QueryExecutionTelemetry queryTelemetry,
        int uncompressedSize) {
      this.container = container;
      this.frameSource = frameSource;
      this.executionMode = executionMode;
      this.queryTelemetry = queryTelemetry;
      this.uncompressedSize = uncompressedSize;
    }

    public boolean isWholePage() {
      return container.getDirectory().getEntries().size() == 1
          && container.getDirectory().getEntries().get(0).getDescriptor().getSegmentKind()
              == SegmentKind.WHOLE_PAGE;
    }

    public AuthenticatedPageQueryExecutor.QueryResult query(
        QueryIntent intent, EncodingSegmentAdapter adapter, TSDataType dataType)
        throws IOException {
      int loadedBefore = container.getLoadedSegmentCount();
      try {
        if (isWholePage()) {
          SegmentSelection opened =
              new SegmentSelection(Collections.emptyList(), Collections.emptyList());
          if (wholePage == null) {
            opened = new AuthenticatedSegmentSelector().selectAll(container.getDirectory());
            installSelection(container, opened, frameSource, queryTelemetry);
            wholePage = pageCodec.openWholePage(container, uncompressedSize, queryTelemetry);
          }
          return queryExecutor.executeWholePage(container, wholePage, intent, dataType, opened);
        }
        return queryExecutor.executeSegmented(
            container,
            intent,
            adapter,
            dataType,
            selection -> installSelection(container, selection, frameSource, queryTelemetry),
            executionMode,
            queryTelemetry);
      } finally {
        long loaded = container.getLoadedSegmentCount() - loadedBefore;
        queryTelemetry.recordSegmentSelection(container.getDirectory().getEntries().size(), loaded);
        queryTelemetry.recordCryptoUnitSelection(
            container.getDirectory().getEntries().size(), loaded);
      }
    }

    @Override
    public void close() {
      if (wholePage != null) {
        wholePage.close();
      }
    }
  }

  private AuthenticatedQueryExecutionMode segmentExecutionMode() {
    AuthenticatedQueryExecutionMode configured = config.getQueryExecutionMode();
    return configured == AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL
        ? configured
        : AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE;
  }

  private AuthenticatedSegmentContainer openAndVerifyContainer(
      ByteBuffer encodedContainer,
      PageIdentity identity,
      long bodyOffset,
      ByteBuffer exactPageHeader) {
    if (manifest == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    int encodedLength = encodedContainer.remaining();
    AuthenticatedSegmentContainer container = pageCodec.open(encodedContainer, identity);
    manifest.verifyPage(identity, bodyOffset, encodedLength, exactPageHeader, container);
    return container;
  }

  public AuthenticatedFileManifest getManifest() {
    if (manifest == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    return manifest;
  }

  public CryptoHeaderV1 getCryptoHeader() {
    return cryptoHeader;
  }

  public EpochReservationV1 getEpochReservation() {
    return epochReservation;
  }

  public List<EpochReservationV1> getEpochReservations() {
    return Collections.unmodifiableList(new ArrayList<>(epochReservations));
  }

  private static void verifyConfiguration(AuthenticatedTsFileConfig config, CryptoHeaderV1 header) {
    if (header.getLeakageMode() != config.getLeakageMode()) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
    if (config.hasExternalGeneration()
        && header.getExternalGeneration() != config.getExternalGeneration()) {
      throw new SecureFormatException(SecureFormatError.ROLLBACK_DETECTED);
    }
  }

  /**
   * A metadata-only rewrap replaces the latest epoch record at the same physical offset. Any key
   * epochs skipped by that authenticated replacement used the replaced record's nonce domain.
   */
  private static void registerRewrappedHistoricalEpochs(
      FileCryptoContext context, int firstMissingKeyEpoch, EpochReservationV1 replacement) {
    for (int keyEpoch = firstMissingKeyEpoch; keyEpoch < replacement.getKeyEpoch(); keyEpoch++) {
      context.registerEpoch(keyEpoch, replacement.getNonceDomain());
    }
  }

  @Override
  public void close() {
    context.close();
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
