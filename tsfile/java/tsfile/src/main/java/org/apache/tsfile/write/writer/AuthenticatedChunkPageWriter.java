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

import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.common.constant.TsFileConstant;
import org.apache.tsfile.compress.IUnCompressor;
import org.apache.tsfile.encoding.segment.AuthenticatedEncodingPageCodec;
import org.apache.tsfile.encoding.segment.AuthenticatedSegmentCostModel;
import org.apache.tsfile.encoding.segment.EncodingAnalysis;
import org.apache.tsfile.encoding.segment.EncodingSegmentAdapter;
import org.apache.tsfile.encoding.segment.EncodingSegmentAdapters;
import org.apache.tsfile.encoding.segment.NonAlignedPageSegmentAdapter;
import org.apache.tsfile.encoding.segment.PlaintextSegmentSpec;
import org.apache.tsfile.encoding.segment.SegmentPolicy;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileWriterSession;
import org.apache.tsfile.encrypt.segment.MeasurementIdentity;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentCompressionFrame;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.utils.PublicBAOS;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import java.io.IOException;
import java.io.Serializable;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Rewrites buffered legacy page bodies as identity-bound ASC1 containers at chunk flush time. */
public final class AuthenticatedChunkPageWriter {

  private final AuthenticatedTsFileWriterSession session;
  private final AuthenticatedSegmentCostModel costModel = AuthenticatedSegmentCostModel.defaults();
  private int chunkGroupOrdinal = -1;
  private int chunkOrdinal;
  private int alignedValueOrdinal;
  private IDeviceID deviceId;

  AuthenticatedChunkPageWriter(AuthenticatedTsFileWriterSession session) {
    this.session = session;
  }

  void startChunkGroup(IDeviceID value) {
    if (value == null || chunkGroupOrdinal == Integer.MAX_VALUE) {
      malformed();
    }
    deviceId = value;
    chunkGroupOrdinal++;
    chunkOrdinal = 0;
    alignedValueOrdinal = 0;
  }

  PreparedChunk prepare(
      String measurement,
      CompressionType compression,
      TSDataType chunkDataType,
      TSEncoding encoding,
      Statistics<? extends Serializable> chunkStatistics,
      PublicBAOS pageBuffer,
      int pageCount,
      int mask)
      throws IOException {
    if (deviceId == null
        || measurement == null
        || compression == null
        || chunkDataType == null
        || encoding == null
        || chunkStatistics == null
        || pageBuffer == null
        || pageCount <= 0) {
      malformed();
    }
    int currentChunkOrdinal = chunkOrdinal++;
    boolean timeColumn = mask == TsFileConstant.TIME_COLUMN_MASK;
    boolean valueColumn = mask == TsFileConstant.VALUE_COLUMN_MASK;
    int columnOrdinal;
    if (timeColumn) {
      alignedValueOrdinal = 0;
      columnOrdinal = 0;
    } else if (valueColumn) {
      columnOrdinal = ++alignedValueOrdinal;
    } else {
      columnOrdinal = 0;
    }
    boolean aligned = timeColumn || valueColumn;
    TSDataType physicalDataType = timeColumn ? TSDataType.INT64 : chunkDataType;
    byte[] measurementCommitment =
        MeasurementIdentity.commitment(
            deviceId.isTableModel() ? deviceId.getTableName() : null,
            deviceId.getBytes(),
            measurement,
            Byte.toUnsignedInt(physicalDataType.serialize()),
            Byte.toUnsignedInt(encoding.serialize()),
            aligned);

    ByteBuffer input = ByteBuffer.wrap(pageBuffer.toByteArray());
    PublicBAOS output = new PublicBAOS();
    List<PendingPage> pendingPages = new ArrayList<>();
    for (int pageOrdinal = 0; pageOrdinal < pageCount; pageOrdinal++) {
      PageHeader header =
          pageCount == 1
              ? PageHeader.deserializeFrom(input, chunkStatistics)
              : PageHeader.deserializeFrom(input, chunkDataType);
      if (header.getUncompressedSize() == 0) {
        ReadWriteForEncodingUtils.writeUnsignedVarInt(0, output);
        continue;
      }
      if (header.getCompressedSize() <= 0 || header.getCompressedSize() > input.remaining()) {
        malformed();
      }
      ByteBuffer storedBody = input.slice();
      storedBody.limit(header.getCompressedSize());
      input.position(input.position() + header.getCompressedSize());

      PageIdentity identity =
          session.pageIdentity(
              chunkGroupOrdinal,
              currentChunkOrdinal,
              pageOrdinal,
              columnOrdinal,
              measurementCommitment);
      EncodingAnalysis analysis =
          analyzePage(
              storedBody,
              identity,
              compression,
              physicalDataType,
              encoding,
              aligned,
              timeColumn,
              header);
      AuthenticatedEncodingPageCodec.SealedPage sealed =
          session.sealPage(
              analysis,
              identity,
              Byte.toUnsignedInt(encoding.serialize()),
              Byte.toUnsignedInt(physicalDataType.serialize()),
              Byte.toUnsignedInt(compression.serialize()),
              0);

      int headerStart = output.size();
      ReadWriteForEncodingUtils.writeUnsignedVarInt(header.getUncompressedSize(), output);
      ReadWriteForEncodingUtils.writeUnsignedVarInt(sealed.getContainer().remaining(), output);
      if (pageCount > 1) {
        header.getStatistics().serialize(output);
      }
      int headerEnd = output.size();
      int relativeBodyOffset = headerEnd;
      ByteBuffer container = sealed.getContainer();
      byte[] containerBytes = new byte[container.remaining()];
      container.get(containerBytes);
      output.write(containerBytes, 0, containerBytes.length);
      byte[] outputBytes = output.getBuf();
      pendingPages.add(
          new PendingPage(
              sealed,
              identity,
              relativeBodyOffset,
              ByteBuffer.wrap(Arrays.copyOfRange(outputBytes, headerStart, headerEnd))));
    }
    if (input.hasRemaining()) {
      malformed();
    }
    return new PreparedChunk(output, pendingPages);
  }

  private EncodingAnalysis analyzePage(
      ByteBuffer storedBody,
      PageIdentity identity,
      CompressionType compression,
      TSDataType dataType,
      TSEncoding encoding,
      boolean aligned,
      boolean timeColumn,
      PageHeader header)
      throws IOException {
    SegmentLayoutMode layoutMode = session.getSegmentLayoutMode();
    if (layoutMode != SegmentLayoutMode.FORCE_WHOLE_PAGE) {
      EncodingSegmentAdapter adapter;
      if (aligned) {
        adapter = EncodingSegmentAdapters.create(encoding, dataType, !timeColumn, timeColumn);
      } else {
        TSEncoding timeEncoding =
            TSEncoding.valueOf(TSFileDescriptor.getInstance().getConfig().getTimeEncoder());
        EncodingSegmentAdapter timeAdapter =
            EncodingSegmentAdapters.create(timeEncoding, TSDataType.INT64, false, true);
        EncodingSegmentAdapter valueAdapter =
            EncodingSegmentAdapters.create(encoding, dataType, false, false);
        adapter =
            timeAdapter == null || valueAdapter == null
                ? null
                : new NonAlignedPageSegmentAdapter(timeEncoding, encoding, dataType);
      }
      if (adapter != null) {
        ByteBuffer encodedBody = decodeStoredPage(storedBody, compression, header);
        try {
          SegmentPolicy segmentPolicy =
              costModel.policyForPage(
                  encodedBody.remaining(), session.getSegmentTargetLogicalPositions());
          EncodingAnalysis segmented = adapter.analyze(encodedBody, identity, segmentPolicy);
          if (compression != CompressionType.UNCOMPRESSED) {
            segmented = compressSegments(segmented, compression);
          }
          if (layoutMode == SegmentLayoutMode.FORCE_SEGMENTED
              || costModel.useSegmentedLayout(
                  segmented,
                  Byte.toUnsignedInt(encoding.serialize()),
                  Byte.toUnsignedInt(dataType.serialize()),
                  Byte.toUnsignedInt(compression.serialize()),
                  0)) {
            return segmented;
          }
        } finally {
          if (compression != CompressionType.UNCOMPRESSED && encodedBody.hasArray()) {
            Arrays.fill(encodedBody.array(), (byte) 0);
          }
        }
      }
    }
    return wholePageAnalysis(storedBody, header);
  }

  private static ByteBuffer decodeStoredPage(
      ByteBuffer storedBody, CompressionType compression, PageHeader header) throws IOException {
    if (compression == CompressionType.UNCOMPRESSED) {
      if (storedBody.remaining() != header.getUncompressedSize()) {
        malformed();
      }
      return storedBody.duplicate();
    }
    byte[] compressed = new byte[storedBody.remaining()];
    storedBody.duplicate().get(compressed);
    byte[] encoded = new byte[header.getUncompressedSize()];
    int produced =
        IUnCompressor.getUnCompressor(compression)
            .uncompress(compressed, 0, compressed.length, encoded, 0);
    Arrays.fill(compressed, (byte) 0);
    if (produced != encoded.length) {
      Arrays.fill(encoded, (byte) 0);
      malformed();
    }
    return ByteBuffer.wrap(encoded);
  }

  private static EncodingAnalysis compressSegments(
      EncodingAnalysis analysis, CompressionType compression) throws IOException {
    List<PlaintextSegmentSpec> compressedSpecs = new ArrayList<>(analysis.getSegments().size());
    long totalBytes = 0;
    for (PlaintextSegmentSpec spec : analysis.getSegments()) {
      ByteBuffer compressed =
          SegmentCompressionFrame.compressIfBeneficial(spec.getPlaintext(), compression);
      ByteBuffer stored = compressed == null ? spec.getPlaintext() : compressed;
      int flags = spec.getFeatureFlags() | SegmentDescriptor.SEGMENT_LOCAL_COMPRESSION_LAYOUT;
      if (compressed != null) {
        flags |= SegmentDescriptor.SEGMENT_PAYLOAD_COMPRESSED;
      }
      compressedSpecs.add(
          new PlaintextSegmentSpec(
              spec.getKind(),
              stored,
              spec.getLogicalStart(),
              spec.getLogicalCount(),
              spec.hasTimeRange(),
              spec.getTimeMin(),
              spec.getTimeMax(),
              spec.getCodecParameter0(),
              spec.getCodecParameter1(),
              spec.getDependency(),
              flags,
              spec.getEncodingId(),
              spec.getDataTypeId()));
      totalBytes = Math.addExact(totalBytes, stored.remaining());
    }
    if (totalBytes > Integer.MAX_VALUE) {
      malformed();
    }
    ByteBuffer storedPage = ByteBuffer.allocate((int) totalBytes);
    for (PlaintextSegmentSpec spec : compressedSpecs) {
      storedPage.put(spec.getPlaintext());
    }
    storedPage.flip();
    return new EncodingAnalysis(
        storedPage,
        compressedSpecs,
        analysis.getDependencies(),
        analysis.getDirectoryLogicalCount(),
        analysis.hasTimeRange(),
        analysis.getTimeMin(),
        analysis.getTimeMax());
  }

  private static EncodingAnalysis wholePageAnalysis(ByteBuffer storedBody, PageHeader header) {
    Statistics<? extends Serializable> statistics = header.getStatistics();
    int logicalCount = Math.toIntExact(statistics.getCount());
    boolean hasTimeRange = logicalCount > 0;
    long timeMin = hasTimeRange ? statistics.getStartTime() : 0;
    long timeMax = hasTimeRange ? statistics.getEndTime() : 0;
    PlaintextSegmentSpec wholePage =
        new PlaintextSegmentSpec(
            SegmentKind.WHOLE_PAGE,
            storedBody,
            0,
            logicalCount,
            hasTimeRange,
            timeMin,
            timeMax,
            0,
            0,
            null);
    return new EncodingAnalysis(
        storedBody,
        Collections.singletonList(wholePage),
        Collections.emptyList(),
        logicalCount,
        hasTimeRange,
        timeMin,
        timeMax);
  }

  void write(PreparedChunk prepared, TsFileOutput output) throws IOException {
    long chunkDataOffset = output.getPosition();
    prepared.bytes.writeTo(output.wrapAsStream());
    for (PendingPage pending : prepared.pendingPages) {
      session.recordPage(
          pending.sealedPage,
          pending.identity,
          Math.addExact(chunkDataOffset, pending.relativeBodyOffset),
          pending.exactHeader);
    }
  }

  public static final class PreparedChunk {
    private final PublicBAOS bytes;
    private final List<PendingPage> pendingPages;

    private PreparedChunk(PublicBAOS bytes, List<PendingPage> pendingPages) {
      this.bytes = bytes;
      this.pendingPages = pendingPages;
    }

    public int size() {
      return bytes.size();
    }
  }

  private static final class PendingPage {
    private final AuthenticatedEncodingPageCodec.SealedPage sealedPage;
    private final PageIdentity identity;
    private final int relativeBodyOffset;
    private final ByteBuffer exactHeader;

    private PendingPage(
        AuthenticatedEncodingPageCodec.SealedPage sealedPage,
        PageIdentity identity,
        int relativeBodyOffset,
        ByteBuffer exactHeader) {
      this.sealedPage = sealedPage;
      this.identity = identity;
      this.relativeBodyOffset = relativeBodyOffset;
      this.exactHeader = exactHeader.asReadOnlyBuffer();
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
