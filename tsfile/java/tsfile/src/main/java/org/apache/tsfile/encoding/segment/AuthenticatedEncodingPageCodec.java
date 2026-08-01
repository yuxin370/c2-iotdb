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

package org.apache.tsfile.encoding.segment;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainerCodec;
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.EncryptedSegment;
import org.apache.tsfile.encrypt.segment.FileCryptoContext;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.NonceAllocator;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentDirectory;
import org.apache.tsfile.encrypt.segment.SegmentHashes;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.SegmentSelection;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Shared writer/reader bridge from encoding analysis to the common ASC1 container. */
public final class AuthenticatedEncodingPageCodec {

  private final FileCryptoContext context;
  private final AuthenticatedSegmentCodec segmentCodec;
  private final AuthenticatedSegmentContainerCodec containerCodec;

  public AuthenticatedEncodingPageCodec(FileCryptoContext context) {
    if (context == null) {
      malformed();
    }
    this.context = context;
    segmentCodec = new AuthenticatedSegmentCodec(context);
    containerCodec = new AuthenticatedSegmentContainerCodec(context);
  }

  public SealedPage seal(
      EncodingAnalysis analysis,
      PageIdentity identity,
      NonceAllocator nonceAllocator,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags,
      LeakageMode leakageMode) {
    if (analysis == null
        || identity == null
        || nonceAllocator == null
        || leakageMode == null
        || encodingId < 0
        || encodingId > 0xFFFF
        || dataTypeId < 0
        || dataTypeId > 0xFFFF
        || compressionId < 0
        || compressionId > 0xFFFF) {
      malformed();
    }
    context.verifyNonceAllocator(nonceAllocator);

    List<EncryptedSegment> encryptedSegments = new ArrayList<>();
    List<SegmentDirectory.Entry> entries = new ArrayList<>();
    long ciphertextOffset = 0;
    List<PlaintextSegmentSpec> specs = analysis.getSegments();
    for (int ordinal = 0; ordinal < specs.size(); ordinal++) {
      PlaintextSegmentSpec spec = specs.get(ordinal);
      ByteBuffer plaintext = spec.getPlaintext();
      int selectionFlags = spec.hasTimeRange() ? SegmentDescriptor.TIME_RANGE_PRESENT : 0;
      SegmentDescriptor.Builder descriptorBuilder =
          SegmentDescriptor.builder()
              .segmentKind(spec.getKind())
              .featureFlags(featureFlags)
              .fileId(identity.getFileId())
              .fileEpoch(identity.getFileEpoch())
              .manifestGeneration(identity.getManifestGeneration())
              .keyEpoch(nonceAllocator.getKeyEpoch())
              .chunkGroupOrdinal(identity.getChunkGroupOrdinal())
              .chunkOrdinal(identity.getChunkOrdinal())
              .pageOrdinal(identity.getPageOrdinal())
              .columnOrdinal(identity.getColumnOrdinal())
              .measurementIdentityCommitment(identity.getMeasurementCommitment())
              .encodingId(encodingId)
              .dataTypeId(dataTypeId)
              .compressionId(compressionId)
              .segmentOrdinal(ordinal)
              .logicalStart(spec.getLogicalStart())
              .logicalCount(spec.getLogicalCount())
              .selectionFlags(selectionFlags)
              .timeRange(spec.getTimeMin(), spec.getTimeMax())
              .ciphertextOffset(ciphertextOffset)
              .ciphertextLength(
                  Math.addExact(plaintext.remaining(), SegmentDescriptor.GCM_TAG_SIZE))
              .plaintextLength(plaintext.remaining())
              .nonceCounter(nonceAllocator.allocate())
              .codecParameters(spec.getCodecParameter0(), spec.getCodecParameter1());
      if (spec.getDependency() != null) {
        DirectoryDependency dependency = spec.getDependency().getDirectoryRecord();
        descriptorBuilder
            .dependencyId(dependency.getId())
            .dependencyVersion(dependency.getVersion())
            .dependencyRoot(dependency.getRoot());
      }
      SegmentDescriptor descriptor = descriptorBuilder.build();
      EncryptedSegment encrypted = segmentCodec.seal(descriptor, plaintext);
      encryptedSegments.add(encrypted);
      entries.add(
          new SegmentDirectory.Entry(descriptor, SegmentHashes.sha256(encrypted.getCiphertext())));
      ciphertextOffset = Math.addExact(ciphertextOffset, descriptor.getCiphertextLength());
    }

    int pageSelectionFlags = analysis.hasTimeRange() ? SegmentDescriptor.TIME_RANGE_PRESENT : 0;
    SegmentDirectory.Builder directoryBuilder =
        SegmentDirectory.builder(identity)
            .logicalRange(0, analysis.getDirectoryLogicalCount())
            .selectionFlags(pageSelectionFlags)
            .timeRange(analysis.getTimeMin(), analysis.getTimeMax())
            .ciphertextAreaLength(ciphertextOffset);
    for (DirectoryDependency dependency : analysis.getDependencies()) {
      directoryBuilder.addDependency(dependency);
    }
    for (SegmentDirectory.Entry entry : entries) {
      directoryBuilder.addEntry(entry);
    }
    SegmentDirectory directory = directoryBuilder.build();
    ByteBuffer container =
        containerCodec.seal(
            directory,
            encryptedSegments,
            leakageMode,
            nonceAllocator.getKeyEpoch(),
            nonceAllocator.allocate());
    return new SealedPage(directory, container);
  }

  public AuthenticatedSegmentContainer open(ByteBuffer container, PageIdentity identity) {
    return containerCodec.open(container, identity);
  }

  /**
   * Authenticates every slice and reconstructs the exact pre-segmentation byte sequence. This is
   * the compatibility bridge for ordinary page decompressors and whole-page fallback readers.
   */
  public ByteBuffer openExactEncodedPage(
      AuthenticatedSegmentContainer container, PageIdentity expectedIdentity) {
    if (container == null || expectedIdentity == null) {
      malformed();
    }
    if (!MessageDigest.isEqual(
        expectedIdentity.serialize(), container.getDirectory().getPageIdentity().serialize())) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
    long totalLength = 0;
    for (EncryptedSegment segment : container.getSegments()) {
      totalLength = Math.addExact(totalLength, segment.getDescriptor().getPlaintextLength());
    }
    if (totalLength > Integer.MAX_VALUE) {
      malformed();
    }
    ByteBuffer encodedPage = ByteBuffer.allocate((int) totalLength);
    for (EncryptedSegment segment : container.getSegments()) {
      try (VerifiedCompressedSegment verified = segmentCodec.open(segment)) {
        encodedPage.put(verified.getPlaintext());
      }
    }
    encodedPage.flip();
    return encodedPage.asReadOnlyBuffer();
  }

  /** Opens one dependency selected by authenticated kind, never by a caller-supplied ordinal. */
  public ByteBuffer openDependency(
      AuthenticatedSegmentContainer container,
      SegmentSelection selection,
      SegmentKind dependencyKind) {
    try (VerifiedDependencySet dependencies = new VerifiedDependencySet()) {
      openDependencyInto(container, selection, dependencyKind, dependencies);
      ByteBuffer plaintext = dependencies.requireKind(dependencyKind);
      ByteBuffer result = ByteBuffer.allocate(plaintext.remaining());
      result.put(plaintext).flip();
      return result.asReadOnlyBuffer();
    }
  }

  /** Authenticates one selected dependency into a query-scoped cache. */
  public void openDependencyInto(
      AuthenticatedSegmentContainer container,
      SegmentSelection selection,
      SegmentKind dependencyKind,
      VerifiedDependencySet dependencies) {
    if (container == null || selection == null || dependencyKind == null) {
      malformed();
    }
    if (dependencies == null || dependencies.containsKind(dependencyKind)) {
      malformed();
    }
    VerifiedCompressedSegment opened = null;
    for (SegmentDirectory.Entry selected : selection.getSelectedEntries()) {
      if (selected.getDescriptor().getSegmentKind() != dependencyKind) {
        continue;
      }
      if (opened != null) {
        opened.close();
        throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
      }
      int ordinal = selected.getDescriptor().getSegmentOrdinal();
      if (ordinal < 0 || ordinal >= container.getSegments().size()) {
        malformed();
      }
      opened = segmentCodec.open(container.getSegments().get(ordinal));
    }
    if (opened == null) {
      throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
    }
    try (VerifiedCompressedSegment verified = opened) {
      DirectoryDependency dependency = dependencyProducedBy(container.getDirectory(), verified);
      dependencies.add(dependency, verified);
    }
  }

  /** Opens only a dependency-closed selection and returns existing compressed column segments. */
  public Column openColumns(
      AuthenticatedSegmentContainer container,
      SegmentSelection selection,
      EncodingSegmentAdapter adapter,
      TSDataType dataType)
      throws IOException {
    try (VerifiedDependencySet dependencies = new VerifiedDependencySet()) {
      return openColumns(container, selection, adapter, dataType, dependencies);
    }
  }

  /** Opens columns while reusing dependencies authenticated earlier in the same query. */
  public Column openColumns(
      AuthenticatedSegmentContainer container,
      SegmentSelection selection,
      EncodingSegmentAdapter adapter,
      TSDataType dataType,
      VerifiedDependencySet dependencies)
      throws IOException {
    if (container == null || selection == null || adapter == null || dataType == null) {
      malformed();
    }
    if (dependencies == null) {
      malformed();
    }
    List<EncryptedSegment> frames = container.getSegments();
    SegmentedColumnBuilder columns = new SegmentedColumnBuilder(null, 1, dataType);
    for (SegmentDirectory.Entry selected : selection.getSelectedEntries()) {
      int ordinal = selected.getDescriptor().getSegmentOrdinal();
      if (ordinal < 0 || ordinal >= frames.size()) {
        malformed();
      }
      EncryptedSegment frame = frames.get(ordinal);
      if (!MessageDigest.isEqual(
          frame.getDescriptor().serialize(), selected.getDescriptor().serialize())) {
        throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
      }
      SegmentKind kind = selected.getDescriptor().getSegmentKind();
      if (!isDataSegment(kind) && dependencies.containsKind(kind)) {
        continue;
      }
      try (VerifiedCompressedSegment verified = segmentCodec.open(frame)) {
        if (isDataSegment(kind)) {
          columns.appendSegment(adapter.toColumn(verified, dependencies));
        } else {
          DirectoryDependency dependency = dependencyProducedBy(container.getDirectory(), verified);
          dependencies.add(dependency, verified);
        }
      }
    }
    return columns.build();
  }

  private static DirectoryDependency dependencyProducedBy(
      SegmentDirectory directory, VerifiedCompressedSegment producer) {
    byte[] root = SegmentHashes.sha256(producer.getPlaintext());
    for (DirectoryDependency dependency : directory.getDependencies()) {
      if (dependency.getKind() == producer.getDescriptor().getSegmentKind()
          && MessageDigest.isEqual(dependency.getRoot(), root)) {
        return dependency;
      }
    }
    throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
  }

  private static boolean isDataSegment(SegmentKind kind) {
    return kind == SegmentKind.WHOLE_PAGE
        || kind == SegmentKind.RLE_RUNS
        || kind == SegmentKind.DICT_IDS
        || kind == SegmentKind.TS2DIFF_PACKS;
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  public static final class SealedPage {
    private final SegmentDirectory directory;
    private final ByteBuffer container;

    private SealedPage(SegmentDirectory directory, ByteBuffer container) {
      this.directory = directory;
      this.container = container.asReadOnlyBuffer();
    }

    public SegmentDirectory getDirectory() {
      return directory;
    }

    public ByteBuffer getContainer() {
      return container.asReadOnlyBuffer();
    }
  }
}
