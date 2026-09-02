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

package org.apache.tsfile.read.reader.chunk;

import org.apache.tsfile.compress.IUnCompressor;
import org.apache.tsfile.encrypt.EncryptParameter;
import org.apache.tsfile.encrypt.IDecryptor;
import org.apache.tsfile.encrypt.PageDataCrypto;
import org.apache.tsfile.file.MetaMarker;
import org.apache.tsfile.file.header.ChunkHeader;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.enums.EncryptionType;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.CompressedDomainReadConfig;
import org.apache.tsfile.read.common.Chunk;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.filter.basic.Filter;
import org.apache.tsfile.read.reader.page.LazyLoadPageData;
import org.apache.tsfile.read.reader.page.PageReader;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.io.IOException;
import java.io.Serializable;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Objects;
import java.util.function.LongConsumer;

public class ChunkReader extends AbstractChunkReader {

  private final ChunkHeader chunkHeader;
  private final ByteBuffer chunkDataBuffer;
  private final List<TimeRange> deleteIntervalList;

  private final EncryptParameter encryptParam;

  private final QueryExecutionTelemetry queryTelemetry;

  @SuppressWarnings("unchecked")
  public ChunkReader(
      Chunk chunk, long readStopTime, Filter queryFilter, LongConsumer filterRowsRecorder) {
    this(chunk, readStopTime, queryFilter, filterRowsRecorder, QueryExecutionTelemetry.NONE);
  }

  @SuppressWarnings("unchecked")
  public ChunkReader(
      Chunk chunk,
      long readStopTime,
      Filter queryFilter,
      LongConsumer filterRowsRecorder,
      QueryExecutionTelemetry queryTelemetry) {
    super(readStopTime, queryFilter, filterRowsRecorder);
    this.chunkHeader = chunk.getHeader();
    this.chunkDataBuffer = chunk.getData();
    this.deleteIntervalList = chunk.getDeleteIntervalList();
    this.encryptParam = chunk.getEncryptParam();
    this.queryTelemetry = Objects.requireNonNull(queryTelemetry, "queryTelemetry");
    initAllPageReaders(chunk.getChunkStatistic());
  }

  public ChunkReader(Chunk chunk) throws IOException {
    this(chunk, Long.MIN_VALUE, null, null);
  }

  public ChunkReader(Chunk chunk, Filter queryFilter) {
    this(chunk, Long.MIN_VALUE, queryFilter, null);
  }

  public ChunkReader(Chunk chunk, Filter queryFilter, LongConsumer filterRowsRecorder) {
    this(chunk, Long.MIN_VALUE, queryFilter, filterRowsRecorder);
  }

  /**
   * Constructor of ChunkReader by timestamp. This constructor is used to accelerate queries by
   * filtering out pages whose endTime is less than current timestamp.
   */
  public ChunkReader(Chunk chunk, long readStopTime) {
    this(chunk, readStopTime, null, null);
  }

  private void initAllPageReaders(Statistics<? extends Serializable> chunkStatistic) {
    // construct next satisfied page header
    while (chunkDataBuffer.remaining() > 0) {
      queryTelemetry.recordPageSelection(1, 0);
      // deserialize a PageHeader from chunkDataBuffer
      PageHeader pageHeader;
      if (((byte) (chunkHeader.getChunkType() & 0x3F)) == MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER) {
        pageHeader = PageHeader.deserializeFrom(chunkDataBuffer, chunkStatistic);
        // when there is only one page in the chunk, the page statistic is the same as the chunk, so
        // we needn't filter the page again
      } else {
        pageHeader = PageHeader.deserializeFrom(chunkDataBuffer, chunkHeader.getDataType());
        // if the current page satisfies
        if (pageCanSkip(pageHeader)) {
          skipCurrentPage(pageHeader);
          continue;
        }
      }

      if (pageDeleted(pageHeader)) {
        skipCurrentPage(pageHeader);
      } else {
        queryTelemetry.recordPageSelection(0, 1);
        queryTelemetry.recordPageReaderOpen();
        pageReaderList.add(constructPageReader(pageHeader));
      }
    }
  }

  private boolean pageCanSkip(PageHeader pageHeader) {
    if (queryFilter != null
        && !queryFilter.satisfyStartEndTime(pageHeader.getStartTime(), pageHeader.getEndTime())) {
      if (filterRowsRecorder != null) {
        this.filterRowsRecorder.accept(pageHeader.getStatistics().getCount());
      }
      return true;
    }
    return false;
  }

  protected boolean pageDeleted(PageHeader pageHeader) {
    if (readStopTime > pageHeader.getEndTime()) {
      // used for chunk reader by timestamp
      return true;
    }

    long startTime = pageHeader.getStartTime();
    long endTime = pageHeader.getEndTime();
    if (deleteIntervalList != null) {
      for (TimeRange range : deleteIntervalList) {
        if (range.contains(startTime, endTime)) {
          return true;
        }
        if (range.overlaps(new TimeRange(startTime, endTime))) {
          pageHeader.setModified(true);
        }
      }
    }
    return false;
  }

  private void skipCurrentPage(PageHeader pageHeader) {
    chunkDataBuffer.position(chunkDataBuffer.position() + pageHeader.getCompressedSize());
  }

  private PageReader constructPageReader(PageHeader pageHeader) {
    IUnCompressor unCompressor = IUnCompressor.getUnCompressor(chunkHeader.getCompressionType());
    // record the current position of chunkDataBuffer, use this to get the page data in PageReader
    // through directly accessing the buffer array
    int currentPagePosition = chunkDataBuffer.position();
    skipCurrentPage(pageHeader);
    LazyLoadPageData pageData =
        new LazyLoadPageData(
            chunkDataBuffer.array(),
            currentPagePosition,
            unCompressor,
            encryptParam,
            queryTelemetry);
    if (!CompressedDomainReadConfig.isLateDecompressionEnabled()) {
      try {
        pageData.preload(pageHeader);
      } catch (IOException e) {
        throw new UncheckedIOException("Failed to eagerly decompress page data", e);
      }
    }
    PageReader reader =
        new PageReader(
            pageHeader,
            pageData,
            chunkHeader.getDataType(),
            chunkHeader.calculateDecoderForNonTimeChunk(),
            getConfiguredTimeDecoder(),
            queryFilter);
    reader.setQueryExecutionTelemetry(queryTelemetry);
    reader.setDeleteIntervalList(deleteIntervalList);
    return reader;
  }

  /////////////////////////////////////////////////////////////////////////////////////////////////
  // util methods
  /////////////////////////////////////////////////////////////////////////////////////////////////

  public static ByteBuffer readCompressedPageData(PageHeader pageHeader, ByteBuffer chunkBuffer)
      throws IOException {
    int compressedPageBodyLength = pageHeader.getCompressedSize();
    byte[] compressedPageBody = new byte[compressedPageBodyLength];
    // doesn't have a complete page body
    if (compressedPageBodyLength > chunkBuffer.remaining()) {
      throw new IOException(
          Messages.format(
              "error.read.chunk_incomplete_page_body",
              compressedPageBodyLength,
              chunkBuffer.remaining()));
    }
    chunkBuffer.get(compressedPageBody);
    return ByteBuffer.wrap(compressedPageBody);
  }

  public static ByteBuffer uncompressPageData(
      PageHeader pageHeader, IUnCompressor unCompressor, ByteBuffer compressedPageData)
      throws IOException {
    return uncompressPageData(
        pageHeader, unCompressor, compressedPageData, QueryExecutionTelemetry.NONE);
  }

  public static ByteBuffer uncompressPageData(
      PageHeader pageHeader,
      IUnCompressor unCompressor,
      ByteBuffer compressedPageData,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    int compressedPageBodyLength = pageHeader.getCompressedSize();
    byte[] uncompressedPageData = new byte[pageHeader.getUncompressedSize()];
    long startNanos = System.nanoTime();
    try {
      unCompressor.uncompress(
          compressedPageData.array(),
          compressedPageData.arrayOffset() + compressedPageData.position(),
          compressedPageBodyLength,
          uncompressedPageData,
          0);
    } catch (Exception e) {
      throw new IOException(
          Messages.format(
              "error.read.uncompress_error_with_header",
              pageHeader.getUncompressedSize(),
              pageHeader.getCompressedSize(),
              pageHeader,
              e.getMessage()),
          e);
    } finally {
      queryTelemetry.recordOuterDecompression(
          compressedPageBodyLength,
          pageHeader.getUncompressedSize(),
          System.nanoTime() - startNanos,
          true);
    }
    compressedPageData.position(compressedPageData.position() + compressedPageBodyLength);
    return ByteBuffer.wrap(uncompressedPageData);
  }

  public static ByteBuffer decryptAndUncompressPageData(
      PageHeader pageHeader,
      IUnCompressor unCompressor,
      ByteBuffer compressedPageData,
      IDecryptor decryptor)
      throws IOException {
    return decryptAndUncompressPageData(
        pageHeader, unCompressor, compressedPageData, decryptor, QueryExecutionTelemetry.NONE);
  }

  public static ByteBuffer decryptAndUncompressPageData(
      PageHeader pageHeader,
      IUnCompressor unCompressor,
      ByteBuffer compressedPageData,
      IDecryptor decryptor,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    int compressedPageBodyLength = pageHeader.getCompressedSize();
    byte[] uncompressedPageData = new byte[pageHeader.getUncompressedSize()];
    long startNanos = System.nanoTime();
    try {
      ByteBuffer decryptedPageData = PageDataCrypto.decrypt(compressedPageData, decryptor);
      unCompressor.uncompress(
          decryptedPageData.array(),
          decryptedPageData.arrayOffset() + decryptedPageData.position(),
          decryptedPageData.remaining(),
          uncompressedPageData,
          0);
    } catch (Exception e) {
      throw new IOException(
          Messages.format(
              "error.read.uncompress_error_with_header",
              pageHeader.getUncompressedSize(),
              pageHeader.getCompressedSize(),
              pageHeader,
              e.getMessage()),
          e);
    } finally {
      queryTelemetry.recordOuterDecompression(
          compressedPageBodyLength,
          pageHeader.getUncompressedSize(),
          System.nanoTime() - startNanos,
          true);
    }
    compressedPageData.position(compressedPageData.position() + compressedPageBodyLength);
    return ByteBuffer.wrap(uncompressedPageData);
  }

  public static ByteBuffer deserializePageData(
      PageHeader pageHeader, ByteBuffer chunkBuffer, ChunkHeader chunkHeader, IDecryptor decryptor)
      throws IOException {
    return deserializePageData(
        pageHeader, chunkBuffer, chunkHeader, decryptor, QueryExecutionTelemetry.NONE);
  }

  public static ByteBuffer deserializePageData(
      PageHeader pageHeader,
      ByteBuffer chunkBuffer,
      ChunkHeader chunkHeader,
      IDecryptor decryptor,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    IUnCompressor unCompressor = IUnCompressor.getUnCompressor(chunkHeader.getCompressionType());
    ByteBuffer compressedPageBody = readCompressedPageData(pageHeader, chunkBuffer);
    if (decryptor == null || decryptor.getEncryptionType() == EncryptionType.UNENCRYPTED) {
      return uncompressPageData(pageHeader, unCompressor, compressedPageBody, queryTelemetry);
    } else {
      return decryptAndUncompressPageData(
          pageHeader, unCompressor, compressedPageBody, decryptor, queryTelemetry);
    }
  }

  public static ByteBuffer deserializePageData(
      PageHeader pageHeader, ByteBuffer chunkBuffer, ChunkHeader chunkHeader) throws IOException {
    IUnCompressor unCompressor = IUnCompressor.getUnCompressor(chunkHeader.getCompressionType());
    ByteBuffer compressedPageBody = readCompressedPageData(pageHeader, chunkBuffer);
    return uncompressPageData(pageHeader, unCompressor, compressedPageBody);
  }
}
