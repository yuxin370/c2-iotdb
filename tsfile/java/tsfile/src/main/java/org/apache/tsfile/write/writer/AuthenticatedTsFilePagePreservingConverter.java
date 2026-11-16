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
import org.apache.tsfile.common.constant.TsFileConstant;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.file.MetaMarker;
import org.apache.tsfile.file.header.ChunkHeader;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.IChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.TimeseriesMetadata;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Chunk;
import org.apache.tsfile.utils.PublicBAOS;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Adds authentication to a version-3 or version-4 TsFile without decoding logical values or
 * recompressing page payloads. Existing compressed page bodies become single authenticated page
 * segments.
 */
public final class AuthenticatedTsFilePagePreservingConverter {

  private AuthenticatedTsFilePagePreservingConverter() {}

  public static AuthenticatedTsFileInspector.Report convert(
      File source, File target, AuthenticatedTsFileConfig targetConfig) throws IOException {
    return convertEncodedPages(source, target, targetConfig, SegmentLayoutMode.FORCE_WHOLE_PAGE);
  }

  static AuthenticatedTsFileInspector.Report convertEncodedPages(
      File source,
      File target,
      AuthenticatedTsFileConfig targetConfig,
      SegmentLayoutMode requiredLayout)
      throws IOException {
    if (source == null || target == null || targetConfig == null) {
      throw new IllegalArgumentException();
    }
    if (requiredLayout == null || targetConfig.getSegmentLayoutMode() != requiredLayout) {
      throw new IllegalArgumentException("conversion configuration has the wrong segment layout");
    }
    Path sourcePath = source.toPath().toAbsolutePath().normalize();
    Path targetPath = target.toPath().toAbsolutePath().normalize();
    if (sourcePath.equals(targetPath)
        || !Files.isRegularFile(sourcePath)
        || Files.exists(targetPath)) {
      throw new IllegalArgumentException("source must exist and target must be a new file");
    }
    Path targetDirectory = targetPath.getParent();
    if (targetDirectory == null || !Files.isDirectory(targetDirectory)) {
      throw new IllegalArgumentException("target directory must exist");
    }

    Path staging =
        Files.createTempFile(
            targetDirectory, "." + targetPath.getFileName() + ".page-preserving-", ".tmp");
    try {
      convertToStaging(sourcePath, staging, targetConfig);
      AuthenticatedTsFileInspector.Report report =
          AuthenticatedTsFileInspector.inspect(staging.toFile(), targetConfig);
      if (!report.isCompleteAndVerified()) {
        throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
      }
      try {
        Files.move(staging, targetPath, StandardCopyOption.ATOMIC_MOVE);
      } catch (AtomicMoveNotSupportedException e) {
        throw new IOException("atomic target publication is required", e);
      }
      try (FileChannel directory =
          FileChannel.open(targetPath.getParent(), StandardOpenOption.READ)) {
        directory.force(true);
      }
      staging = null;
      return report;
    } finally {
      if (staging != null) {
        Files.deleteIfExists(staging);
      }
    }
  }

  private static void convertToStaging(
      Path source, Path staging, AuthenticatedTsFileConfig targetConfig) throws IOException {
    try (TsFileSequenceReader reader = new TsFileSequenceReader(source.toString());
        TsFileIOWriter writer =
            new TsFileIOWriter(staging.toFile(), new TSFileConfig(), targetConfig)) {
      byte sourceVersion = reader.readVersionNumber();
      if (sourceVersion != TSFileConfig.VERSION_NUMBER_V3
          && sourceVersion != TSFileConfig.VERSION_NUMBER) {
        throw new IllegalArgumentException("only a version-3 or version-4 source can be converted");
      }
      TreeMap<Long, SourceChunk> chunks = collectChunks(reader);
      IDeviceID currentDevice = null;
      for (SourceChunk sourceChunk : chunks.values()) {
        if (!sourceChunk.device.equals(currentDevice)) {
          if (currentDevice != null) {
            writer.endChunkGroup();
          }
          writer.startChunkGroup(sourceChunk.device);
          currentDevice = sourceChunk.device;
        }
        writeChunk(reader, writer, sourceChunk.metadata);
      }
      if (currentDevice != null) {
        writer.endChunkGroup();
      }
      writer.setMinPlanIndex(reader.getMinPlanIndex());
      writer.setMaxPlanIndex(reader.getMaxPlanIndex());
      writer.endFile();
    }
  }

  private static TreeMap<Long, SourceChunk> collectChunks(TsFileSequenceReader reader)
      throws IOException {
    TreeMap<Long, SourceChunk> chunks = new TreeMap<>();
    for (Map.Entry<IDeviceID, List<TimeseriesMetadata>> deviceEntry :
        reader.getAllTimeseriesMetadata(true).entrySet()) {
      for (TimeseriesMetadata timeseries : deviceEntry.getValue()) {
        for (IChunkMetadata metadata : timeseries.getChunkMetadataList()) {
          if (!(metadata instanceof ChunkMetadata)) {
            throw new IOException("unsupported chunk metadata implementation");
          }
          ChunkMetadata chunkMetadata = (ChunkMetadata) metadata;
          SourceChunk previous =
              chunks.put(
                  chunkMetadata.getOffsetOfChunkHeader(),
                  new SourceChunk(deviceEntry.getKey(), chunkMetadata));
          if (previous != null) {
            throw new IOException("duplicate physical chunk offset");
          }
        }
      }
    }
    return chunks;
  }

  private static void writeChunk(
      TsFileSequenceReader reader, TsFileIOWriter writer, ChunkMetadata metadata)
      throws IOException {
    Chunk chunk = reader.readMemChunk(metadata);
    ChunkHeader header = chunk.getHeader();
    int mask =
        header.getChunkType()
            & (TsFileConstant.TIME_COLUMN_MASK | TsFileConstant.VALUE_COLUMN_MASK);
    if (header.getDataSize() == 0) {
      writer.startFlushChunk(
          header.getMeasurementID(),
          header.getCompressionType(),
          header.getDataType(),
          header.getEncodingType(),
          metadata.getStatistics(),
          0,
          0,
          mask);
      writer.endCurrentChunk();
      return;
    }

    int pageCount = countPages(chunk.getData(), header, metadata);
    PublicBAOS rawPages = copyPages(chunk.getData());
    AuthenticatedChunkPageWriter.PreparedChunk prepared =
        writer.prepareChunkPages(
            header.getMeasurementID(),
            header.getCompressionType(),
            header.getDataType(),
            header.getEncodingType(),
            metadata.getStatistics(),
            rawPages,
            pageCount,
            mask);
    writer.startFlushChunk(
        header.getMeasurementID(),
        header.getCompressionType(),
        header.getDataType(),
        header.getEncodingType(),
        metadata.getStatistics(),
        prepared.size(),
        pageCount,
        mask);
    writer.writePreparedChunk(prepared);
    writer.endCurrentChunk();
  }

  private static int countPages(
      ByteBuffer chunkData, ChunkHeader chunkHeader, ChunkMetadata metadata) throws IOException {
    ByteBuffer input = chunkData.duplicate();
    boolean singlePage =
        (chunkHeader.getChunkType() & 0x3F) == MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER;
    int pageCount = 0;
    while (input.hasRemaining()) {
      PageHeader pageHeader =
          singlePage
              ? PageHeader.deserializeFrom(input, metadata.getStatistics())
              : PageHeader.deserializeFrom(input, chunkHeader.getDataType());
      if (pageHeader.getCompressedSize() < 0
          || pageHeader.getCompressedSize() > input.remaining()) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      input.position(input.position() + pageHeader.getCompressedSize());
      pageCount++;
    }
    if (pageCount == 0 || (singlePage && pageCount != 1)) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return pageCount;
  }

  private static PublicBAOS copyPages(ByteBuffer chunkData) {
    ByteBuffer input = chunkData.duplicate();
    PublicBAOS output = new PublicBAOS(input.remaining());
    if (input.hasArray()) {
      output.write(input.array(), input.arrayOffset() + input.position(), input.remaining());
      return output;
    }
    byte[] buffer = new byte[Math.min(8192, input.remaining())];
    try {
      while (input.hasRemaining()) {
        int length = Math.min(buffer.length, input.remaining());
        input.get(buffer, 0, length);
        output.write(buffer, 0, length);
      }
      return output;
    } finally {
      Arrays.fill(buffer, (byte) 0);
    }
  }

  private static final class SourceChunk {
    private final IDeviceID device;
    private final ChunkMetadata metadata;

    private SourceChunk(IDeviceID device, ChunkMetadata metadata) {
      this.device = device;
      this.metadata = metadata;
    }
  }
}
