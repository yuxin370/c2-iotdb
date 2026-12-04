/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 * <p>
 * http://www.apache.org/licenses/LICENSE-2.0
 * <p>
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.tsfile.read;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.common.constant.TsFileConstant;
import org.apache.tsfile.compatibility.BufferDeserializer;
import org.apache.tsfile.compatibility.CompatibilityUtils;
import org.apache.tsfile.compatibility.DeserializeConfig;
import org.apache.tsfile.compress.IUnCompressor;
import org.apache.tsfile.encoding.decoder.Decoder;
import org.apache.tsfile.encoding.segment.AuthenticatedPageQueryExecutor;
import org.apache.tsfile.encoding.segment.EncodingSegmentAdapter;
import org.apache.tsfile.encoding.segment.EncodingSegmentAdapters;
import org.apache.tsfile.encoding.segment.QueryIntent;
import org.apache.tsfile.encrypt.EncryptParameter;
import org.apache.tsfile.encrypt.EncryptUtils;
import org.apache.tsfile.encrypt.IDecryptor;
import org.apache.tsfile.encrypt.PageDataCrypto;
import org.apache.tsfile.encrypt.segment.AuthenticatedFileManifest;
import org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileReaderSession;
import org.apache.tsfile.encrypt.segment.CryptoHeaderCodec;
import org.apache.tsfile.encrypt.segment.CryptoHeaderV1;
import org.apache.tsfile.encrypt.segment.EncryptedSegment;
import org.apache.tsfile.encrypt.segment.EpochReservationCodec;
import org.apache.tsfile.encrypt.segment.EpochReservationV1;
import org.apache.tsfile.encrypt.segment.FileManifestCodec;
import org.apache.tsfile.encrypt.segment.FileManifestV1;
import org.apache.tsfile.encrypt.segment.PrototypeFormatGuard;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.exception.NotCompatibleTsFileException;
import org.apache.tsfile.exception.StopReadTsFileByInterruptException;
import org.apache.tsfile.exception.TsFileRuntimeException;
import org.apache.tsfile.exception.TsFileStatisticsMistakesException;
import org.apache.tsfile.exception.read.FileVersionTooOldException;
import org.apache.tsfile.file.IMetadataIndexEntry;
import org.apache.tsfile.file.MetaMarker;
import org.apache.tsfile.file.header.ChunkGroupHeader;
import org.apache.tsfile.file.header.ChunkHeader;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.AbstractAlignedChunkMetadata;
import org.apache.tsfile.file.metadata.AbstractAlignedTimeSeriesMetadata;
import org.apache.tsfile.file.metadata.AlignedTimeSeriesMetadata;
import org.apache.tsfile.file.metadata.ChunkGroupMetadata;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.DeviceMetadataIndexEntry;
import org.apache.tsfile.file.metadata.IChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.ITimeSeriesMetadata;
import org.apache.tsfile.file.metadata.MeasurementMetadataIndexEntry;
import org.apache.tsfile.file.metadata.MetadataIndexNode;
import org.apache.tsfile.file.metadata.TableDeviceTimeSeriesMetadata;
import org.apache.tsfile.file.metadata.TableSchema;
import org.apache.tsfile.file.metadata.TimeseriesMetadata;
import org.apache.tsfile.file.metadata.TsFileMetadata;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.MetadataIndexNodeType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.fileSystem.FSFactoryProducer;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.common.BatchData;
import org.apache.tsfile.read.common.Chunk;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.controller.CachedChunkLoaderImpl;
import org.apache.tsfile.read.controller.MetadataQuerierByFileImpl;
import org.apache.tsfile.read.filter.basic.EncodedColumnFilterUtils.ColumnValuePredicate;
import org.apache.tsfile.read.filter.basic.Filter;
import org.apache.tsfile.read.filter.basic.ValueFilter;
import org.apache.tsfile.read.reader.AuthenticatedMetadataInput;
import org.apache.tsfile.read.reader.IChunkReader;
import org.apache.tsfile.read.reader.IPageReader;
import org.apache.tsfile.read.reader.TsFileInput;
import org.apache.tsfile.read.reader.chunk.EncodedColumnChunkReader;
import org.apache.tsfile.read.reader.page.EncodedColumnPageReader;
import org.apache.tsfile.read.reader.page.LazyEncodedColumnPageReader;
import org.apache.tsfile.read.reader.page.PageReader;
import org.apache.tsfile.read.reader.page.TimePageReader;
import org.apache.tsfile.read.reader.page.ValuePageReader;
import org.apache.tsfile.read.reader.series.PaginationController;
import org.apache.tsfile.read.telemetry.ColumnEncodingClassifier;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.BloomFilter;
import org.apache.tsfile.utils.Pair;
import org.apache.tsfile.utils.PublicBAOS;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;
import org.apache.tsfile.utils.ReadWriteIOUtils;
import org.apache.tsfile.utils.TsPrimitiveType;
import org.apache.tsfile.write.schema.IMeasurementSchema;
import org.apache.tsfile.write.schema.MeasurementSchema;
import org.apache.tsfile.write.schema.Schema;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.Serializable;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Queue;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.LongConsumer;
import java.util.stream.Collectors;

public class TsFileSequenceReader implements AutoCloseable {

  private static final Logger logger = LoggerFactory.getLogger(TsFileSequenceReader.class);
  private static final Logger resourceLogger = LoggerFactory.getLogger("FileMonitor");
  protected static final TSFileConfig config = TSFileDescriptor.getInstance().getConfig();
  private static final String METADATA_INDEX_NODE_DESERIALIZE_ERROR =
      Messages.get("log.read.sequence_reader_metadata_index_node_error");
  private static final int MAX_READ_BUFFER_SIZE = 4 * 1024 * 1024;
  protected String file;
  protected TsFileInput tsFileInput;
  protected long fileMetadataPos;
  protected int fileMetadataSize;
  private ByteBuffer markerBuffer = ByteBuffer.allocate(Byte.BYTES);

  @SuppressWarnings("squid:S3077")
  protected volatile TsFileMetadata tsFileMetaData;

  // device -> measurement -> TimeseriesMetadata
  private Map<IDeviceID, Map<String, TimeseriesMetadata>> cachedDeviceMetadata =
      new ConcurrentHashMap<>();
  private static final ReadWriteLock cacheLock = new ReentrantReadWriteLock();
  private boolean cacheDeviceMetadata;
  private long minPlanIndex = Long.MAX_VALUE;
  private long maxPlanIndex = Long.MIN_VALUE;

  private byte fileVersion;

  private long dataStartOffset =
      TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET).length + Byte.BYTES;

  private AuthenticatedTsFileConfig authenticatedTsFileConfig;

  private AuthenticatedTsFileReaderSession authenticatedSession;

  private AuthenticatedSelectiveQueryEngine authenticatedSelectiveQueryEngine;

  private long lastPageHeaderOffset = -1;

  private ByteBuffer lastExactPageHeader;

  private final Set<Long> authenticatedPageBodiesOpened = new HashSet<>();

  private AuthenticatedSelectivePageSource authenticatedSelectivePageSource;

  private boolean authenticatedGenerationFullyVerified;

  private long authenticatedSelectivePhysicalBytesRead;
  private AuthenticatedQueryExecutionReport.StorageLayout authenticatedReadLayout;

  private DeserializeConfig deserializeConfig = new DeserializeConfig();
  private volatile boolean cacheTableSchemaMap = false;

  private EncryptParameter firstEncryptParam =
      new EncryptParameter(config.getEncryptType(), config.getEncryptKey());

  private EncryptParameter dataEncryptParam = null;

  /**
   * Create a file reader of the given file. The reader will read the tail of the file to get the
   * file metadata size.Then the reader will skip the first
   * TSFileConfig.MAGIC_STRING.getBytes().length + TSFileConfig.NUMBER_VERSION.getBytes().length
   * bytes of the file for preparing reading real data.
   *
   * @param file the data file
   * @throws IOException If some I/O error occurs
   */
  public TsFileSequenceReader(String file) throws IOException {
    this(file, true, null);
  }

  /** Opens an explicit feature-on TsFile version-5 CCDB-AS-1.0 reader. */
  public TsFileSequenceReader(String file, AuthenticatedTsFileConfig secureConfig)
      throws IOException {
    this(file, null, null, secureConfig);
  }

  /** Opens an authenticated reader while retaining the DataNode I/O and legacy encryption hooks. */
  public TsFileSequenceReader(
      String file,
      LongConsumer ioSizeRecorder,
      EncryptParameter firstEncryptParam,
      AuthenticatedTsFileConfig secureConfig)
      throws IOException {
    if (secureConfig == null) {
      throw new IllegalArgumentException("secureConfig must be non-null");
    }
    if (resourceLogger.isDebugEnabled()) {
      resourceLogger.debug("{} secure reader is opened. {}", file, getClass().getName());
    }
    this.file = file;
    if (firstEncryptParam != null) {
      this.firstEncryptParam = firstEncryptParam;
    }
    this.authenticatedTsFileConfig = secureConfig;
    tsFileInput = FSFactoryProducer.getFileInputFactory().getTsFileInput(file);
    try {
      loadFileVersion(ioSizeRecorder);
      loadMetadataSize(ioSizeRecorder);
    } catch (Throwable e) {
      tsFileInput.close();
      throw e;
    }
  }

  public Map<IDeviceID, Integer> countChunksPerChunkGroup() throws IOException {
    Map<IDeviceID, Integer> result = new LinkedHashMap<>();

    File checkFile = FSFactoryProducer.getFSFactory().getFile(this.file);
    if (!checkFile.exists()) {
      return result;
    }

    int headerLength = TSFileConfig.MAGIC_STRING.getBytes().length + Byte.BYTES;
    if (checkFile.length() < headerLength) {
      return result;
    }

    if (!TSFileConfig.MAGIC_STRING.equals(readHeadMagic())) {
      return result;
    }

    readVersionNumber();
    checkFileVersion();

    tsFileInput.position(dataStartOffset);

    IDeviceID currentDevice = null;
    int currentChunkCount = 0;

    try {
      byte marker;
      while ((marker = readMarker()) != MetaMarker.SEPARATOR) {
        switch (marker) {
          case MetaMarker.CHUNK_GROUP_HEADER:
            // finish last chunk group
            if (currentDevice != null) {
              result.put(currentDevice, currentChunkCount);
            }

            // start new chunk group
            ChunkGroupHeader chunkGroupHeader = readChunkGroupHeader();
            currentDevice = chunkGroupHeader.getDeviceID();
            currentChunkCount = 0;
            break;

          case MetaMarker.CHUNK_HEADER:
          case MetaMarker.TIME_CHUNK_HEADER:
          case MetaMarker.VALUE_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_TIME_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_VALUE_CHUNK_HEADER:
            // count chunk
            currentChunkCount++;

            // skip chunk content safely
            ChunkHeader chunkHeader = readChunkHeader(marker);
            skipChunkData(chunkHeader, marker);
            break;

          case MetaMarker.OPERATION_INDEX_RANGE:
            readPlanIndex();
            break;

          default:
            throw new IOException(Messages.format("error.read.unexpected_marker", marker));
        }
      }

      // last chunk group
      if (currentDevice != null) {
        result.put(currentDevice, currentChunkCount);
      }
    } catch (Exception e) {
    }

    return result;
  }

  private void skipChunkData(ChunkHeader chunkHeader, byte marker) throws IOException {
    int dataSize = chunkHeader.getDataSize();

    if (dataSize <= 0) {
      return;
    }

    if (((byte) (chunkHeader.getChunkType() & 0x3F)) == MetaMarker.CHUNK_HEADER) {
      // multi-page chunk
      while (dataSize > 0) {
        PageHeader pageHeader = readPageHeader(chunkHeader.getDataType(), true);
        skipPageData(pageHeader);
        dataSize -= pageHeader.getSerializedPageSize();
      }
    } else {
      // single-page chunk
      PageHeader pageHeader = readPageHeader(chunkHeader.getDataType(), false);
      skipPageData(pageHeader);
    }
  }

  public TsFileSequenceReader(String file, EncryptParameter firstEncryptParam) throws IOException {
    this(file, true, null);
    this.firstEncryptParam = firstEncryptParam;
  }

  /**
   * Create a file reader of the given file. The reader will read the tail of the file to get the
   * file metadata size.Then the reader will skip the first
   * TSFileConfig.MAGIC_STRING.getBytes().length + TSFileConfig.NUMBER_VERSION.getBytes().length
   * bytes of the file for preparing reading real data.
   *
   * @param file the data file
   * @param ioSizeRecorder can be null
   * @throws IOException If some I/O error occurs
   */
  public TsFileSequenceReader(String file, LongConsumer ioSizeRecorder) throws IOException {
    this(file, true, ioSizeRecorder);
  }

  public TsFileSequenceReader(
      String file, LongConsumer ioSizeRecorder, EncryptParameter firstEncryptParam)
      throws IOException {
    this(file, true, ioSizeRecorder);
    this.firstEncryptParam = firstEncryptParam;
  }

  /**
   * construct function for TsFileSequenceReader.
   *
   * @param file -given file name
   * @param loadMetadataSize -whether load meta data size
   */
  public TsFileSequenceReader(String file, boolean loadMetadataSize) throws IOException {
    this(file, loadMetadataSize, null);
  }

  public TsFileSequenceReader(
      String file, EncryptParameter firstEncryptParam, boolean loadMetadataSize)
      throws IOException {
    this(file, loadMetadataSize, null);
    this.firstEncryptParam = firstEncryptParam;
  }

  /**
   * construct function for TsFileSequenceReader.
   *
   * @param file -given file name
   * @param loadMetadataSize -whether load meta data size
   * @param ioSizeRecorder can be null
   */
  public TsFileSequenceReader(String file, boolean loadMetadataSize, LongConsumer ioSizeRecorder)
      throws IOException {
    if (resourceLogger.isDebugEnabled()) {
      resourceLogger.debug("{} reader is opened. {}", file, getClass().getName());
    }
    this.file = file;
    tsFileInput = FSFactoryProducer.getFileInputFactory().getTsFileInput(file);

    try {
      loadFileVersion(ioSizeRecorder);
      if (loadMetadataSize) {
        loadMetadataSize(ioSizeRecorder);
      }
    } catch (Throwable e) {
      tsFileInput.close();
      throw e;
    }
  }

  public TsFileSequenceReader(
      String file,
      boolean loadMetadataSize,
      LongConsumer ioSizeRecorder,
      EncryptParameter firstEncryptParam)
      throws IOException {
    this(file, loadMetadataSize, ioSizeRecorder);
    this.firstEncryptParam = firstEncryptParam;
  }

  // used in merge resource
  public TsFileSequenceReader(String file, boolean loadMetadata, boolean cacheDeviceMetadata)
      throws IOException {
    this(file, loadMetadata);
    this.cacheDeviceMetadata = cacheDeviceMetadata;
  }

  public TsFileSequenceReader(
      String file,
      boolean loadMetadata,
      boolean cacheDeviceMetadata,
      EncryptParameter firstEncryptParam)
      throws IOException {
    this(file, loadMetadata, cacheDeviceMetadata);
    this.firstEncryptParam = firstEncryptParam;
  }

  /**
   * Create a file reader of the given file. The reader will read the tail of the file to get the
   * file metadata size.Then the reader will skip the first
   * TSFileConfig.MAGIC_STRING.getBytes().length + TSFileConfig.NUMBER_VERSION.getBytes().length
   * bytes of the file for preparing reading real data.
   *
   * @param input given input
   */
  public TsFileSequenceReader(TsFileInput input) throws IOException {
    this(input, true);
  }

  public TsFileSequenceReader(TsFileInput input, EncryptParameter firstEncryptParam)
      throws IOException {
    this(input, true);
    this.firstEncryptParam = firstEncryptParam;
  }

  /**
   * construct function for TsFileSequenceReader.
   *
   * @param input -given input
   * @param loadMetadataSize -load meta data size
   */
  public TsFileSequenceReader(TsFileInput input, boolean loadMetadataSize) throws IOException {
    this.tsFileInput = input;
    this.file = input.getFilePath();
    try {
      if (loadMetadataSize) { // NOTE no autoRepair here
        loadMetadataSize();
      }
    } catch (Throwable e) {
      tsFileInput.close();
      throw e;
    }
  }

  public TsFileSequenceReader(
      TsFileInput input, boolean loadMetadataSize, EncryptParameter firstEncryptParam)
      throws IOException {
    this(input, loadMetadataSize);
    this.firstEncryptParam = firstEncryptParam;
  }

  /**
   * construct function for TsFileSequenceReader.
   *
   * @param input the input of a tsfile. The current position should be a marker and then a chunk
   *     Header, rather than the magic number
   * @param fileMetadataPos the position of the file metadata in the TsFileInput from the beginning
   *     of the input to the current position
   * @param fileMetadataSize the byte size of the file metadata in the input
   */
  public TsFileSequenceReader(TsFileInput input, long fileMetadataPos, int fileMetadataSize) {
    this.tsFileInput = input;
    this.fileMetadataPos = fileMetadataPos;
    this.fileMetadataSize = fileMetadataSize;
  }

  public TsFileSequenceReader(
      TsFileInput input,
      long fileMetadataPos,
      int fileMetadataSize,
      EncryptParameter firstEncryptParam) {
    this(input, fileMetadataPos, fileMetadataSize);
    this.firstEncryptParam = firstEncryptParam;
  }

  // ioSizeRecorder can be null
  private void loadFileVersion(LongConsumer ioSizeRecorder) throws IOException {
    try {
      tsFileInput.position(TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET).length);
      final ByteBuffer buffer = ByteBuffer.allocate(Byte.BYTES);
      if (ioSizeRecorder != null) {
        ioSizeRecorder.accept(Byte.BYTES);
      }
      tsFileInput.read(buffer);
      buffer.flip();
      fileVersion = buffer.get();

      checkFileVersion();
      configDeserializer();

      if (fileVersion == TSFileConfig.VERSION_NUMBER_V5) {
        loadAuthenticatedPrefix();
      }

      tsFileInput.position(0);
    } catch (Exception e) {
      tsFileInput.close();
      throw new NotCompatibleTsFileException(e);
    }
  }

  private void configDeserializer() {
    if (fileVersion == TSFileConfig.VERSION_NUMBER_V3) {
      deserializeConfig = CompatibilityUtils.v3DeserializeConfig;
    }
  }

  private void checkFileVersion() throws FileVersionTooOldException {
    if (fileVersion < TSFileConfig.VERSION_NUMBER_V3
        || fileVersion > TSFileConfig.VERSION_NUMBER_V5) {
      throw new FileVersionTooOldException(
          fileVersion, TSFileConfig.VERSION_NUMBER_V3, TSFileConfig.VERSION_NUMBER_V5);
    }
  }

  private void loadAuthenticatedPrefix() throws IOException {
    if (authenticatedTsFileConfig == null) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    long headerOffset = dataStartOffset;
    ByteBuffer headerPreamble = readExact(headerOffset, 8);
    PrototypeFormatGuard.rejectProductionPrototype(headerPreamble.duplicate());
    headerPreamble.position(Integer.BYTES);
    int headerLength = headerPreamble.getInt();
    if (headerLength <= 0 || headerLength > CryptoHeaderCodec.MAX_HEADER_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer encodedHeader = readExact(headerOffset, headerLength);
    long epochMarkerOffset = Math.addExact(headerOffset, headerLength);
    ByteBuffer epochMarker = readExact(epochMarkerOffset, Byte.BYTES);
    if (epochMarker.get() != MetaMarker.CRYPTO_EPOCH) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer encodedEpoch =
        readExact(epochMarkerOffset + Byte.BYTES, EpochReservationCodec.RECORD_SIZE);
    authenticatedSession =
        AuthenticatedTsFileReaderSession.openPrefix(
            authenticatedTsFileConfig, encodedHeader, encodedEpoch);
    dataStartOffset =
        Math.addExact(
            epochMarkerOffset, Math.addExact(Byte.BYTES, EpochReservationCodec.RECORD_SIZE));
    dataEncryptParam = new EncryptParameter("org.apache.tsfile.encrypt.UNENCRYPTED", null);
  }

  public void setEnableCacheTableSchemaMap() {
    this.cacheTableSchemaMap = true;
  }

  public void loadMetadataSize() throws IOException {
    loadMetadataSize(null);
  }

  /**
   * @param ioSizeRecorder can be null
   */
  public void loadMetadataSize(LongConsumer ioSizeRecorder) throws IOException {
    if (fileVersion == TSFileConfig.VERSION_NUMBER_V5) {
      loadAuthenticatedMetadataSize(ioSizeRecorder);
      return;
    }
    int readSize = Integer.BYTES;
    ByteBuffer metadataSize = ByteBuffer.allocate(readSize);
    if (readTailMagic().equals(TSFileConfig.MAGIC_STRING)) {
      if (ioSizeRecorder != null) {
        ioSizeRecorder.accept(readSize);
      }
      tsFileInput.read(
          metadataSize,
          tsFileInput.size() - TSFileConfig.MAGIC_STRING.getBytes().length - Integer.BYTES);
      metadataSize.flip();
      // read file metadata size and position
      fileMetadataSize = ReadWriteIOUtils.readInt(metadataSize);
      fileMetadataPos =
          tsFileInput.size()
              - TSFileConfig.MAGIC_STRING.getBytes().length
              - Integer.BYTES
              - fileMetadataSize;
    }
  }

  private void loadAuthenticatedMetadataSize(LongConsumer ioSizeRecorder) throws IOException {
    if (!readTailMagic().equals(TSFileConfig.MAGIC_STRING) || authenticatedSession == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    long fileSize = tsFileInput.size();
    int magicLength = TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET).length;
    long manifestLengthOffset = fileSize - magicLength - Integer.BYTES;
    ByteBuffer manifestLengthBuffer = readExact(manifestLengthOffset, Integer.BYTES);
    int manifestLength = manifestLengthBuffer.getInt();
    if (manifestLength < FileManifestCodec.CONTAINER_PREAMBLE_SIZE
        || manifestLength > FileManifestCodec.MAX_MANIFEST_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    long manifestOffset = manifestLengthOffset - manifestLength;
    if (manifestOffset <= dataStartOffset) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    loadAuthenticatedAppendEpochs(manifestOffset);
    AuthenticatedFileManifest authenticatedManifest =
        authenticatedSession.openManifest(readExact(manifestOffset, manifestLength));
    FileManifestV1 manifest = authenticatedManifest.getManifest();
    authenticatedGenerationFullyVerified = false;
    authenticatedSelectivePageSource =
        new AuthenticatedSelectivePageSource(this, authenticatedSession, manifest);
    long metadataOffset = manifest.getStandardMetadataOffset();
    long metadataLength = manifest.getStandardMetadataLength();
    if (metadataOffset < dataStartOffset
        || metadataLength < Integer.BYTES
        || Math.addExact(metadataOffset, metadataLength) != manifestOffset
        || metadataLength > Integer.MAX_VALUE) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    ByteBuffer exactMetadata = readExact(metadataOffset, (int) metadataLength);
    authenticatedManifest.verifyStandardMetadata(metadataOffset, exactMetadata);
    tsFileInput = new AuthenticatedMetadataInput(tsFileInput, metadataOffset, exactMetadata);
    fileMetadataSize = exactMetadata.getInt(exactMetadata.limit() - Integer.BYTES);
    fileMetadataPos = manifestOffset - Integer.BYTES - fileMetadataSize;
    if (fileMetadataSize < 0 || fileMetadataPos < metadataOffset) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    if (ioSizeRecorder != null) {
      ioSizeRecorder.accept(
          Integer.BYTES + Integer.toUnsignedLong(manifestLength) + metadataLength);
    }
  }

  private void loadAuthenticatedAppendEpochs(long manifestOffset) throws IOException {
    long savedPosition = tsFileInput.position();
    try {
      tsFileInput.position(dataStartOffset);
      while (tsFileInput.position() < manifestOffset) {
        byte marker = readMarker();
        switch (marker) {
          case MetaMarker.CHUNK_GROUP_HEADER:
            readChunkGroupHeader();
            break;
          case MetaMarker.CHUNK_HEADER:
          case MetaMarker.TIME_CHUNK_HEADER:
          case MetaMarker.VALUE_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_TIME_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_VALUE_CHUNK_HEADER:
            ChunkHeader header = readChunkHeader(marker);
            tsFileInput.position(Math.addExact(tsFileInput.position(), header.getDataSize()));
            break;
          case MetaMarker.OPERATION_INDEX_RANGE:
            readPlanIndex();
            break;
          case MetaMarker.CRYPTO_EPOCH:
            long epochOffset = tsFileInput.position();
            authenticatedSession.acceptEpoch(
                readExact(epochOffset, EpochReservationCodec.RECORD_SIZE));
            tsFileInput.position(Math.addExact(epochOffset, EpochReservationCodec.RECORD_SIZE));
            break;
          case MetaMarker.SEPARATOR:
            return;
          default:
            throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
        }
      }
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    } finally {
      tsFileInput.position(savedPosition);
    }
  }

  public AuthenticatedFileManifest getAuthenticatedFileManifest() {
    if (authenticatedSession == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    return authenticatedSession.getManifest();
  }

  public CryptoHeaderV1 getAuthenticatedCryptoHeader() {
    if (authenticatedSession == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    return authenticatedSession.getCryptoHeader();
  }

  public EpochReservationV1 getAuthenticatedEpochReservation() {
    if (authenticatedSession == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    return authenticatedSession.getEpochReservation();
  }

  public boolean isAuthenticatedSegmentsEnabled() {
    return authenticatedSession != null;
  }

  AuthenticatedQueryExecutionMode getAuthenticatedQueryExecutionMode() {
    return authenticatedTsFileConfig == null
        ? AuthenticatedQueryExecutionMode.AUTO
        : authenticatedTsFileConfig.getQueryExecutionMode();
  }

  /**
   * Builds the standard chunk-reader bridge for the two same-layout segmented AEAD policies.
   * Returns {@code null} when the configured reader is not in a segmented experiment mode.
   */
  public IChunkReader createAuthenticatedSegmentChunkReader(
      ChunkMetadata chunkMetadata, Filter globalTimeFilter, QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    AuthenticatedQueryExecutionMode mode = getAuthenticatedQueryExecutionMode();
    if (authenticatedSession == null
        || (mode != AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL
            && mode != AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE)) {
      return null;
    }
    if (chunkMetadata == null || queryTelemetry == null) {
      throw new IllegalArgumentException();
    }
    QueryIntent.Builder timeIntent =
        QueryIntent.builder(0)
            .timeColumn()
            .segmentFeatureFlags(
                SegmentDescriptor.STREAM_ROLE_MASK, SegmentDescriptor.STREAM_ROLE_TIME);
    if (globalTimeFilter != null) {
      for (TimeRange range : globalTimeFilter.getTimeRanges()) {
        timeIntent.addTimeRange(range.getMin(), range.getMax());
      }
    }
    queryTelemetry.recordChunkRead(file, chunkMetadata.getOffsetOfChunkHeader());
    queryTelemetry.recordChunkSelection(1, 1);
    QueryIntent unresolvedTimeIntent = timeIntent.build();
    StoredAuthenticatedChunk chunk =
        readStoredAuthenticatedChunk(
            chunkMetadata,
            page ->
                AuthenticatedSelectiveQueryEngine.manifestPageMatchesTime(
                    page, unresolvedTimeIntent.getTimeRanges()),
            queryTelemetry);
    if (chunk.pages.isEmpty()) {
      return new EncodedColumnChunkReader(Collections.emptyList());
    }
    StoredAuthenticatedPage identityPage = chunk.pages.get(0);
    int columnOrdinal = identityPage.manifestPage.getPageIdentity().getColumnOrdinal();
    QueryIntent resolvedTimeIntent = unresolvedTimeIntent.forColumnOrdinal(columnOrdinal);
    QueryIntent valueIntent =
        QueryIntent.builder(columnOrdinal)
            .segmentFeatureFlags(
                SegmentDescriptor.STREAM_ROLE_MASK, SegmentDescriptor.STREAM_ROLE_VALUE)
            .build();
    EncodingSegmentAdapter timeAdapter =
        EncodingSegmentAdapters.create(authenticatedTimeEncoding(), TSDataType.INT64, false, true);
    EncodingSegmentAdapter valueAdapter =
        EncodingSegmentAdapters.create(
            chunk.header.getEncodingType(), chunk.header.getDataType(), false, false);
    if (timeAdapter == null || valueAdapter == null) {
      throw new UnsupportedOperationException(
          "segmented authenticated query requires supported time and value encodings");
    }
    List<TSDataType> valueTypes = Collections.singletonList(chunkMetadata.getDataType());
    List<IPageReader> pages = new ArrayList<>(chunk.pages.size());
    for (StoredAuthenticatedPage storedPage : chunk.pages) {
      Statistics<? extends Serializable> pageStatistics =
          manifestPageStatistics(storedPage.manifestPage, chunkMetadata);
      LazyEncodedColumnPageReader page =
          new LazyEncodedColumnPageReader(
              valueTypes,
              pageStatistics,
              pageStatistics,
              Collections.singletonList(pageStatistics),
              (recordFilter, pagination, ascending, filterRowsRecorder, telemetry) ->
                  loadAuthenticatedNonAlignedPage(
                      storedPage,
                      resolvedTimeIntent,
                      valueIntent,
                      timeAdapter,
                      valueAdapter,
                      chunk.header.getDataType(),
                      normalizedDeletionIntervals(chunkMetadata.getDeleteIntervalList()),
                      recordFilter,
                      pagination,
                      ascending,
                      filterRowsRecorder,
                      telemetry));
      page.setQueryExecutionTelemetry(queryTelemetry);
      pages.add(page);
      queryTelemetry.recordPageReaderOpen();
    }
    return new EncodedColumnChunkReader(pages);
  }

  static List<TimeRange> normalizedDeletionIntervals(List<TimeRange> deletionIntervals) {
    return deletionIntervals == null ? Collections.emptyList() : deletionIntervals;
  }

  private TsBlock loadAuthenticatedNonAlignedPage(
      StoredAuthenticatedPage storedPage,
      QueryIntent timeIntent,
      QueryIntent valueIntent,
      EncodingSegmentAdapter timeAdapter,
      EncodingSegmentAdapter valueAdapter,
      TSDataType valueDataType,
      List<TimeRange> deletionIntervals,
      Filter recordFilter,
      PaginationController pagination,
      boolean ascending,
      LongConsumer filterRowsRecorder,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    boolean preApplyWindow = recordFilter == null;
    long initialOffset = preApplyWindow ? pagination.getCurOffset() : 0;
    long initialLimit =
        preApplyWindow && pagination.hasSetLimit() ? pagination.getCurLimit() : Long.MAX_VALUE;
    AuthenticatedQueryWindow queryWindow =
        new AuthenticatedQueryWindow(initialOffset, initialLimit);
    AuthenticatedSelectiveQueryEngine.PageResult result =
        authenticatedSelectiveQueryEngine()
            .queryNonAlignedPage(
                storedPage,
                timeIntent,
                valueIntent,
                timeAdapter,
                valueAdapter,
                valueDataType,
                ascending,
                queryWindow,
                deletionIntervals,
                queryTelemetry);
    if (!result.isCommitted()) {
      throw new UnsupportedOperationException(
          "segmented authenticated query requires a supported direct page layout");
    }
    if (preApplyWindow) {
      long consumedOffset = initialOffset - queryWindow.getRemainingOffset();
      if (consumedOffset > 0) {
        pagination.consumeOffset(consumedOffset);
      }
      if (pagination.hasSetLimit() && result.getPositionCount() > 0) {
        pagination.consumeLimit(result.getPositionCount());
      }
    }
    if (result.getPositionCount() == 0) {
      return new TsBlockBuilder(Collections.singletonList(valueDataType)).build();
    }
    List<org.apache.tsfile.block.column.Column> values = result.getValueColumns();
    if (values.size() != 1) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
    recordDirectSlice(queryTelemetry, values, initialOffset, initialLimit);
    if (recordFilter == null) {
      // The authenticated query already applied visibility and pagination. A temporary page
      // reader would only rebuild statistics by scanning these encoded columns again.
      return new TsBlock(result.getTimeColumn(), new Column[] {values.get(0)});
    }
    EncodedColumnPageReader delegate =
        new EncodedColumnPageReader(result.getTimeColumn(), values.get(0), valueDataType);
    delegate.setQueryExecutionTelemetry(queryTelemetry);
    delegate.addRecordFilter(recordFilter);
    delegate.setLimitOffset(pagination);
    return delegate.getAllSatisfiedData(filterRowsRecorder);
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static Statistics<? extends Serializable> manifestPageStatistics(
      FileManifestV1.PageRecord page, ChunkMetadata chunkMetadata) {
    Statistics statistics = Statistics.getStatsByType(chunkMetadata.getDataType());
    long startTime =
        (page.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) == 0
            ? chunkMetadata.getStartTime()
            : page.getTimeMin();
    long endTime =
        (page.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) == 0
            ? chunkMetadata.getEndTime()
            : page.getTimeMax();
    statistics.setStartTime(startTime);
    statistics.setEndTime(endTime);
    statistics.setCount(page.getLogicalCount());
    return statistics;
  }

  /** Builds the standard aligned chunk-reader bridge over authenticated encoded columns. */
  public IChunkReader createAuthenticatedAlignedSegmentChunkReader(
      AbstractAlignedChunkMetadata alignedChunkMetadata,
      Filter globalTimeFilter,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    AuthenticatedQueryExecutionMode mode = getAuthenticatedQueryExecutionMode();
    if (authenticatedSession == null
        || (mode != AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL
            && mode != AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE)) {
      return null;
    }
    if (alignedChunkMetadata == null || queryTelemetry == null) {
      throw new IllegalArgumentException();
    }
    ChunkMetadata timeMetadata = (ChunkMetadata) alignedChunkMetadata.getTimeChunkMetadata();
    List<ChunkMetadata> valueMetadata = new ArrayList<>();
    List<TSDataType> valueTypes = new ArrayList<>();
    List<List<TimeRange>> valueDeletions = new ArrayList<>();
    for (IChunkMetadata metadata : alignedChunkMetadata.getValueChunkMetadataList()) {
      if (!(metadata instanceof ChunkMetadata)) {
        queryTelemetry.recordOperatorMode(
            "authenticated-segment-aligned-reader",
            "Scan",
            "ALIGNED",
            "PARTIAL",
            "missing_aligned_value_chunk",
            0,
            0);
        return null;
      }
      ChunkMetadata value = (ChunkMetadata) metadata;
      valueMetadata.add(value);
      valueTypes.add(value.getDataType());
      valueDeletions.add(deleteIntervalsOrEmpty(value));
    }
    QueryIntent.Builder timeIntent = QueryIntent.builder(0).timeColumn();
    if (globalTimeFilter != null) {
      for (TimeRange range : globalTimeFilter.getTimeRanges()) {
        timeIntent.addTimeRange(range.getMin(), range.getMax());
      }
    }
    List<QueryIntent> valueIntents = new ArrayList<>(valueMetadata.size());
    for (int index = 0; index < valueMetadata.size(); index++) {
      valueIntents.add(QueryIntent.builder(index).aligned().build());
    }
    queryTelemetry.recordChunkSelection(valueMetadata.size() + 1L, valueMetadata.size() + 1L);
    queryTelemetry.recordChunkRead(file, timeMetadata.getOffsetOfChunkHeader());
    for (ChunkMetadata metadata : valueMetadata) {
      queryTelemetry.recordChunkRead(file, metadata.getOffsetOfChunkHeader());
    }
    List<Statistics<? extends Serializable>> valueStatistics = new ArrayList<>();
    for (ChunkMetadata metadata : valueMetadata) {
      valueStatistics.add(metadata.getStatistics());
    }
    LazyEncodedColumnPageReader page =
        new LazyEncodedColumnPageReader(
            valueTypes,
            timeMetadata.getStatistics(),
            timeMetadata.getStatistics(),
            valueStatistics,
            (recordFilter, pagination, ascending, filterRowsRecorder, telemetry) ->
                loadAuthenticatedAlignedChunk(
                    timeMetadata,
                    valueMetadata,
                    timeIntent.build(),
                    valueIntents,
                    valueTypes,
                    deleteIntervalsOrEmpty(timeMetadata),
                    valueDeletions,
                    recordFilter,
                    pagination,
                    ascending,
                    filterRowsRecorder,
                    telemetry));
    page.setQueryExecutionTelemetry(queryTelemetry);
    queryTelemetry.recordPageReaderOpen();
    return new EncodedColumnChunkReader(Collections.singletonList(page));
  }

  private static List<TimeRange> deleteIntervalsOrEmpty(ChunkMetadata metadata) {
    List<TimeRange> intervals = metadata.getDeleteIntervalList();
    return intervals == null ? Collections.emptyList() : intervals;
  }

  private TsBlock loadAuthenticatedAlignedChunk(
      ChunkMetadata timeMetadata,
      List<ChunkMetadata> valueMetadata,
      QueryIntent timeIntent,
      List<QueryIntent> valueIntents,
      List<TSDataType> valueTypes,
      List<TimeRange> rowDeletionIntervals,
      List<List<TimeRange>> valueDeletionIntervals,
      Filter recordFilter,
      PaginationController pagination,
      boolean ascending,
      LongConsumer filterRowsRecorder,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    // IoTDB attaches the row filter after overlap resolution. Only consume an exact typed
    // predicate here; merged pages, residual filters and verbose row accounting keep their path.
    if (getAuthenticatedQueryExecutionMode()
            == AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE
        && filterRowsRecorder == null
        && recordFilter instanceof ValueFilter) {
      ValueFilter filter = (ValueFilter) recordFilter;
      int index = filter.getMeasurementIndex();
      ColumnValuePredicate predicate = filter.getEncodedValuePredicate();
      if (predicate != null && index >= 0 && index < valueIntents.size()) {
        valueIntents = new ArrayList<>(valueIntents);
        valueIntents.set(
            index,
            QueryIntent.builder(index)
                .aligned()
                .valuePredicate(QueryIntent.ValuePredicateCapability.ENCODED_COLUMN, predicate)
                .build());
        recordFilter = null;
      }
    }
    boolean preApplyWindow = recordFilter == null;
    long initialOffset = preApplyWindow ? pagination.getCurOffset() : 0;
    long initialLimit =
        preApplyWindow && pagination.hasSetLimit() ? pagination.getCurLimit() : Long.MAX_VALUE;
    AuthenticatedQueryWindow queryWindow =
        new AuthenticatedQueryWindow(initialOffset, initialLimit);
    List<AuthenticatedSelectiveQueryEngine.PageResult> results =
        authenticatedSelectiveQueryEngine()
            .queryAligned(
                timeMetadata,
                valueMetadata,
                timeIntent,
                valueIntents,
                ascending,
                queryWindow,
                rowDeletionIntervals,
                valueDeletionIntervals,
                queryTelemetry);
    int positionCount = 0;
    for (AuthenticatedSelectiveQueryEngine.PageResult result : results) {
      if (!result.isCommitted()) {
        throw new UnsupportedOperationException(
            "segmented authenticated query requires a supported aligned page layout");
      }
      positionCount = Math.addExact(positionCount, result.getPositionCount());
    }
    if (preApplyWindow) {
      long consumedOffset = initialOffset - queryWindow.getRemainingOffset();
      if (consumedOffset > 0) {
        pagination.consumeOffset(consumedOffset);
      }
      if (pagination.hasSetLimit() && positionCount > 0) {
        pagination.consumeLimit(positionCount);
      }
    }
    if (positionCount == 0) {
      return new TsBlockBuilder(valueTypes).build();
    }
    SegmentedColumnBuilder timeBuilder =
        new SegmentedColumnBuilder(null, positionCount, TSDataType.TIMESTAMP);
    List<SegmentedColumnBuilder> valueBuilders = new ArrayList<>(valueTypes.size());
    for (TSDataType valueType : valueTypes) {
      valueBuilders.add(new SegmentedColumnBuilder(null, positionCount, valueType));
    }
    int resultIndex = ascending ? 0 : results.size() - 1;
    while (resultIndex >= 0 && resultIndex < results.size()) {
      AuthenticatedSelectiveQueryEngine.PageResult result = results.get(resultIndex);
      if (result.getPositionCount() == 0) {
        resultIndex += ascending ? 1 : -1;
        continue;
      }
      timeBuilder.appendRange(result.getTimeColumn(), 0, result.getPositionCount());
      List<Column> values = result.getValueColumns();
      if (values.size() != valueBuilders.size()) {
        throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
      }
      for (int index = 0; index < values.size(); index++) {
        valueBuilders.get(index).appendRange(values.get(index), 0, result.getPositionCount());
      }
      resultIndex += ascending ? 1 : -1;
    }
    Column[] values = new Column[valueBuilders.size()];
    for (int index = 0; index < valueBuilders.size(); index++) {
      values[index] = valueBuilders.get(index).build();
    }
    recordDirectSlice(queryTelemetry, Arrays.asList(values), initialOffset, initialLimit);
    if (recordFilter == null) {
      return new TsBlock(timeBuilder.build(), values);
    }
    EncodedColumnPageReader delegate =
        new EncodedColumnPageReader(timeBuilder.build(), Arrays.asList(values), valueTypes);
    delegate.setQueryExecutionTelemetry(queryTelemetry);
    delegate.addRecordFilter(recordFilter);
    delegate.setLimitOffset(pagination);
    return delegate.getAllSatisfiedData(filterRowsRecorder);
  }

  private static void recordDirectSlice(
      QueryExecutionTelemetry telemetry,
      List<Column> values,
      long initialOffset,
      long initialLimit) {
    if (initialOffset == 0 && initialLimit == Long.MAX_VALUE) {
      return;
    }
    Set<String> encodings = new HashSet<>();
    for (Column value : values) {
      encodings.addAll(ColumnEncodingClassifier.encodedTypes(value));
    }
    for (String encoding : encodings) {
      telemetry.recordOperatorMode(
          "authenticated-segment-slice", "Slice", encoding, "DIRECT", "", 0, 0);
    }
  }

  void beginAuthenticatedSelectiveIo() {
    authenticatedSelectivePhysicalBytesRead = 0;
    authenticatedReadLayout = null;
  }

  AuthenticatedQueryExecutionReport.StorageLayout getAuthenticatedReadLayout() {
    return authenticatedReadLayout;
  }

  long getAuthenticatedSelectivePhysicalBytesRead() {
    return authenticatedSelectivePhysicalBytesRead;
  }

  void recordAuthenticatedSelectiveIo(long bytes) {
    authenticatedSelectivePhysicalBytesRead =
        Math.addExact(authenticatedSelectivePhysicalBytesRead, bytes);
  }

  void recordAuthenticatedPageBodyOpened(long bodyOffset) {
    authenticatedPageBodiesOpened.add(bodyOffset);
  }

  ByteBuffer readAuthenticatedExact(long offset, int length) throws IOException {
    return readExact(offset, length);
  }

  ChunkHeader readAuthenticatedChunkHeader(long offset) throws IOException {
    return readChunkHeader(offset, null);
  }

  /**
   * Records one authenticated query that must continue through the fail-closed materialized path.
   */
  void recordAuthenticatedQueryFallback() {
    if (authenticatedTsFileConfig != null) {
      authenticatedTsFileConfig
          .getTelemetry()
          .record(org.apache.tsfile.encrypt.segment.SecureTelemetry.Event.QUERY_FALLBACK, 1, 0);
    }
  }

  /**
   * Executes query-derived selective authentication over persisted aligned time/value pages.
   * Segment ordinals and page identities are resolved internally from authenticated on-disk
   * metadata. Results are published per page only after both the time and value selections have
   * completed successfully.
   */
  public List<AuthenticatedPageQueryExecutor.PairedQueryResult> queryAuthenticatedAlignedPages(
      ChunkMetadata timeChunkMetadata,
      ChunkMetadata valueChunkMetadata,
      QueryIntent timeIntent,
      QueryIntent valueIntent)
      throws IOException {
    if (authenticatedSession == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    if (timeChunkMetadata == null
        || valueChunkMetadata == null
        || timeIntent == null
        || valueIntent == null
        || !timeIntent.isTimeColumn()
        || !valueIntent.isAligned()) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }

    StoredAuthenticatedChunk timeChunk = readStoredAuthenticatedChunk(timeChunkMetadata);
    StoredAuthenticatedChunk valueChunk = readStoredAuthenticatedChunk(valueChunkMetadata);
    if (timeChunk.pages.size() != valueChunk.pages.size()) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
    if (!timeChunk.pages.isEmpty() && timeChunk.pages.get(0).manifestPage != null) {
      timeIntent =
          timeIntent.forColumnOrdinal(
              timeChunk.pages.get(0).manifestPage.getPageIdentity().getColumnOrdinal());
    }
    if (!valueChunk.pages.isEmpty() && valueChunk.pages.get(0).manifestPage != null) {
      valueIntent =
          valueIntent.forColumnOrdinal(
              valueChunk.pages.get(0).manifestPage.getPageIdentity().getColumnOrdinal());
    }
    EncodingSegmentAdapter timeAdapter =
        EncodingSegmentAdapters.create(
            timeChunk.header.getEncodingType(), TSDataType.INT64, false, true);
    EncodingSegmentAdapter valueAdapter =
        EncodingSegmentAdapters.create(
            valueChunk.header.getEncodingType(), valueChunk.header.getDataType(), true, false);
    if (timeAdapter == null || valueAdapter == null) {
      throw new UnsupportedOperationException("Authenticated segment adapter is unavailable");
    }

    List<AuthenticatedPageQueryExecutor.PairedQueryResult> results =
        new ArrayList<>(timeChunk.pages.size());
    for (int pageIndex = 0; pageIndex < timeChunk.pages.size(); pageIndex++) {
      StoredAuthenticatedPage timePage = timeChunk.pages.get(pageIndex);
      StoredAuthenticatedPage valuePage = valueChunk.pages.get(pageIndex);
      if (timePage.container == null || valuePage.container == null) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      results.add(
          authenticatedSession.queryPairedPages(
              timePage.container.duplicate(),
              timePage.manifestPage.getPageIdentity(),
              timePage.bodyOffset,
              timePage.exactHeader.duplicate(),
              timeIntent,
              timeAdapter,
              valuePage.container.duplicate(),
              valuePage.manifestPage.getPageIdentity(),
              valuePage.bodyOffset,
              valuePage.exactHeader.duplicate(),
              valueIntent,
              valueAdapter,
              valueChunk.header.getDataType()));
    }
    return Collections.unmodifiableList(results);
  }

  /**
   * Executes one persisted aligned time chunk and multiple value chunks while sharing the exact
   * authenticated time selection across all projected columns.
   */
  List<AuthenticatedSelectiveQueryEngine.PageResult> queryAuthenticatedAlignedColumns(
      ChunkMetadata timeChunkMetadata,
      List<ChunkMetadata> valueChunkMetadata,
      QueryIntent timeIntent,
      QueryIntent valueIntent)
      throws IOException {
    return queryAuthenticatedAlignedColumns(
        timeChunkMetadata,
        valueChunkMetadata,
        timeIntent,
        valueIntent,
        true,
        new AuthenticatedQueryWindow(0, Long.MAX_VALUE),
        Collections.emptyList(),
        Collections.emptyList());
  }

  /**
   * Reads only manifest-authenticated pages that can satisfy the time predicate and stops after
   * enough publishable rows exist to cover the caller's remaining OFFSET/LIMIT window.
   */
  List<AuthenticatedSelectiveQueryEngine.PageResult> queryAuthenticatedAlignedColumns(
      ChunkMetadata timeChunkMetadata,
      List<ChunkMetadata> valueChunkMetadata,
      QueryIntent timeIntent,
      QueryIntent valueIntent,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> rowDeletionIntervals,
      List<List<TimeRange>> valueDeletionIntervals)
      throws IOException {
    List<QueryIntent> valueIntents = new ArrayList<>(valueChunkMetadata.size());
    for (int index = 0; index < valueChunkMetadata.size(); index++) {
      valueIntents.add(valueIntent);
    }
    return queryAuthenticatedAlignedColumns(
        timeChunkMetadata,
        valueChunkMetadata,
        timeIntent,
        valueIntents,
        ascending,
        queryWindow,
        rowDeletionIntervals,
        valueDeletionIntervals);
  }

  List<AuthenticatedSelectiveQueryEngine.PageResult> queryAuthenticatedAlignedColumns(
      ChunkMetadata timeChunkMetadata,
      List<ChunkMetadata> valueChunkMetadata,
      QueryIntent timeIntent,
      List<QueryIntent> valueIntents,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> rowDeletionIntervals,
      List<List<TimeRange>> valueDeletionIntervals)
      throws IOException {
    return authenticatedSelectiveQueryEngine()
        .queryAligned(
            timeChunkMetadata,
            valueChunkMetadata,
            timeIntent,
            valueIntents,
            ascending,
            queryWindow,
            rowDeletionIntervals,
            valueDeletionIntervals);
  }

  /** Executes the independently authenticated time and value streams of a non-aligned page. */
  List<AuthenticatedSelectiveQueryEngine.PageResult> queryAuthenticatedNonAlignedColumn(
      ChunkMetadata chunkMetadata,
      QueryIntent timeIntent,
      QueryIntent valueIntent,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> deletionIntervals)
      throws IOException {
    return authenticatedSelectiveQueryEngine()
        .queryNonAligned(
            chunkMetadata, timeIntent, valueIntent, ascending, queryWindow, deletionIntervals);
  }

  AuthenticatedSelectiveQueryEngine.CountResult countAuthenticatedAlignedColumn(
      ChunkMetadata valueChunkMetadata, QueryIntent valueIntent, long maximumCount)
      throws IOException {
    return authenticatedSelectiveQueryEngine()
        .countAligned(valueChunkMetadata, valueIntent, maximumCount);
  }

  AuthenticatedSelectiveQueryEngine.CountResult countAuthenticatedNonAlignedColumn(
      ChunkMetadata chunkMetadata, QueryIntent valueIntent, long maximumCount) throws IOException {
    return authenticatedSelectiveQueryEngine()
        .countNonAligned(chunkMetadata, valueIntent, maximumCount);
  }

  TSEncoding authenticatedTimeEncoding() {
    return TSEncoding.valueOf(config.getTimeEncoder());
  }

  private AuthenticatedSelectiveQueryEngine authenticatedSelectiveQueryEngine() {
    if (authenticatedSelectiveQueryEngine == null) {
      authenticatedSelectiveQueryEngine = new AuthenticatedSelectiveQueryEngine(this);
    }
    return authenticatedSelectiveQueryEngine;
  }

  /**
   * Reads and authenticates every page container committed by the completed manifest. This is the
   * strict inspection/repair precondition; metadata authentication alone is not treated as a full
   * file verification.
   *
   * @return the number of distinct authenticated page bodies
   */
  public long verifyAllAuthenticatedPages() throws IOException {
    if (authenticatedSession == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    if (authenticatedGenerationFullyVerified) {
      return authenticatedSession.getManifest().getManifest().getTotalPageCount();
    }
    authenticatedPageBodiesOpened.clear();
    Set<Long> visitedChunks = new HashSet<>();
    for (IDeviceID device : getAllDevices()) {
      for (List<ChunkMetadata> chunks : readChunkMetadataInDevice(device).values()) {
        for (ChunkMetadata chunk : chunks) {
          if (visitedChunks.add(chunk.getOffsetOfChunkHeader())) {
            readMemChunk(chunk);
          }
        }
      }
    }
    Set<Long> committedBodies = new HashSet<>();
    for (FileManifestV1.PageRecord page :
        authenticatedSession.getManifest().getManifest().getPages()) {
      committedBodies.add(page.getBodyOffset());
    }
    if (!authenticatedPageBodiesOpened.equals(committedBodies)) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    authenticatedGenerationFullyVerified = true;
    return authenticatedPageBodiesOpened.size();
  }

  /** Audits purpose-separated key epochs and nonce counters across the completed v5 file. */
  public AuthenticatedNonceAudit auditAuthenticatedNonces() throws IOException {
    if (authenticatedSession == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    AuthenticatedNonceAudit.Builder audit = new AuthenticatedNonceAudit.Builder();
    audit.record(
        AuthenticatedNonceAudit.Purpose.HEADER,
        authenticatedSession.getCryptoHeader().getHeaderKeyEpoch(),
        0);
    for (EpochReservationV1 epoch : authenticatedSession.getEpochReservations()) {
      audit.record(AuthenticatedNonceAudit.Purpose.RESERVATION, epoch.getKeyEpoch(), 0);
    }
    AuthenticatedFileManifest manifest = authenticatedSession.getManifest();
    audit.record(
        AuthenticatedNonceAudit.Purpose.MANIFEST,
        manifest.getKeyEpoch(),
        manifest.getNonceCounter());

    Set<Long> visitedChunks = new HashSet<>();
    Set<Long> visitedBodies = new HashSet<>();
    for (IDeviceID device : getAllDevices()) {
      for (List<ChunkMetadata> chunks : readChunkMetadataInDevice(device).values()) {
        for (ChunkMetadata chunk : chunks) {
          if (!visitedChunks.add(chunk.getOffsetOfChunkHeader())) {
            continue;
          }
          StoredAuthenticatedChunk stored = readStoredAuthenticatedChunk(chunk);
          for (StoredAuthenticatedPage page : stored.pages) {
            if (page.container == null || !visitedBodies.add(page.bodyOffset)) {
              continue;
            }
            AuthenticatedSegmentContainer container =
                authenticatedSession.verifyPageContainer(
                    page.container.duplicate(),
                    page.manifestPage.getPageIdentity(),
                    page.bodyOffset,
                    page.exactHeader.duplicate());
            audit.record(
                AuthenticatedNonceAudit.Purpose.DIRECTORY,
                container.getDirectoryKeyEpoch(),
                container.getDirectoryNonceCounter());
            for (EncryptedSegment segment : container.getSegments()) {
              SegmentDescriptor descriptor = segment.getDescriptor();
              audit.record(
                  AuthenticatedNonceAudit.Purpose.SEGMENT,
                  descriptor.getKeyEpoch(),
                  descriptor.getNonceCounter());
            }
          }
        }
      }
    }
    if (visitedBodies.size() != manifest.getManifest().getTotalPageCount()) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    return audit.build();
  }

  private ByteBuffer readExact(long offset, int length) throws IOException {
    if (offset < 0 || length < 0 || Math.addExact(offset, length) > tsFileInput.size()) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer result = ByteBuffer.allocate(length);
    int read = tsFileInput.read(result, offset);
    if (read != length) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    result.flip();
    return result;
  }

  public long getFileMetadataPos() {
    return fileMetadataPos;
  }

  public int getTsFileMetadataSize() {
    return fileMetadataSize;
  }

  /** Return the tsfile meta data size of this tsfile. */
  public long getFileMetadataSize() throws IOException {
    return tsFileInput.size() - getFileMetadataPos();
  }

  /**
   * Return the whole meta data size of this tsfile, including ChunkMetadata, TimeseriesMetadata and
   * etc.
   */
  public long getAllMetadataSize() throws IOException {
    if (tsFileMetaData == null) {
      readFileMetadata();
    }
    return tsFileInput.size() - tsFileMetaData.getMetaOffset();
  }

  /** this function does not modify the position of the file reader. */
  public String readTailMagic() throws IOException {
    long totalSize = tsFileInput.size();
    ByteBuffer magicStringBytes = ByteBuffer.allocate(TSFileConfig.MAGIC_STRING.getBytes().length);
    tsFileInput.read(magicStringBytes, totalSize - TSFileConfig.MAGIC_STRING.getBytes().length);
    magicStringBytes.flip();
    return new String(magicStringBytes.array());
  }

  /** whether the file is a complete TsFile: only if the head magic and tail magic string exists. */
  public boolean isComplete() throws IOException {
    long size = tsFileInput.size();
    // TSFileConfig.MAGIC_STRING.getBytes().length * 2 for two magic string
    // Byte.BYTES for the file version number
    if (size >= TSFileConfig.MAGIC_STRING.getBytes().length * 2 + Byte.BYTES) {
      String tailMagic = readTailMagic();
      String headMagic = readHeadMagic();
      return tailMagic.equals(headMagic);
    } else {
      return false;
    }
  }

  /** this function does not modify the position of the file reader. */
  public String readHeadMagic() throws IOException {
    ByteBuffer magicStringBytes = ByteBuffer.allocate(TSFileConfig.MAGIC_STRING.getBytes().length);
    tsFileInput.read(magicStringBytes, 0);
    magicStringBytes.flip();
    return new String(magicStringBytes.array());
  }

  /** this function reads version number and checks compatibility of TsFile. */
  public byte readVersionNumber() throws IOException {
    ByteBuffer versionNumberByte = ByteBuffer.allocate(Byte.BYTES);
    tsFileInput.read(
        versionNumberByte, TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET).length);
    versionNumberByte.flip();
    return versionNumberByte.get();
  }

  /**
   * this function does not modify the position of the file reader.
   *
   * @throws IOException io error
   */
  public TsFileMetadata readFileMetadata() throws IOException {
    return readFileMetadata(null);
  }

  /**
   * @param ioSizeRecorder can be null
   */
  public TsFileMetadata readFileMetadata(LongConsumer ioSizeRecorder) throws IOException {
    try {
      if (tsFileMetaData == null) {
        synchronized (this) {
          if (tsFileMetaData == null) {
            tsFileMetaData = forceReadFileMetadata(cacheTableSchemaMap, ioSizeRecorder);
          }
        }
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Exception e) {
      logger.error(Messages.get("log.read.sequence_reader_file_metadata_error"), file, e);
      throw e;
    }
    return tsFileMetaData;
  }

  public Map<String, TableSchema> getTableSchemaMap() throws IOException {
    return getTableSchemaMap(null);
  }

  public Map<String, TableSchema> getTableSchemaMap(LongConsumer ioSizeRecorder)
      throws IOException {
    if (tsFileMetaData != null && tsFileMetaData.hasTableSchemaMapCache()) {
      return tsFileMetaData.getTableSchemaMap();
    }
    TsFileMetadata tempTsFileMetadata = forceReadFileMetadata(true, ioSizeRecorder);
    if (cacheTableSchemaMap) {
      synchronized (this) {
        this.tsFileMetaData = tempTsFileMetadata;
      }
    }
    return tempTsFileMetadata.getTableSchemaMap();
  }

  private TsFileMetadata forceReadFileMetadata(
      boolean needTableSchemaMap, LongConsumer ioSizeRecorder) throws IOException {
    ByteBuffer buffer = readData(fileMetadataPos, fileMetadataSize, ioSizeRecorder);
    BufferDeserializer<TsFileMetadata> deserializer =
        needTableSchemaMap
            ? deserializeConfig.cacheTableSchemaMapTsFileMetadataBufferDeserializer
            : deserializeConfig.tsFileMetadataBufferDeserializer;
    return deserializer.deserialize(buffer, deserializeConfig);
  }

  /**
   * This function does not modify the position of the file reader.
   *
   * @throws IOException io error
   */
  public BloomFilter readBloomFilter() throws IOException {
    return readBloomFilter(null);
  }

  /**
   * @param ioSizeRecorder can be null
   */
  public BloomFilter readBloomFilter(LongConsumer ioSizeRecorder) throws IOException {
    readFileMetadata(ioSizeRecorder);
    return tsFileMetaData.getBloomFilter();
  }

  /**
   * Retrieves the decryptor for the TsFile. This method reads the file metadata to obtain the
   * decryptor information. If an error occurs while reading the metadata, it logs the error and
   * attempts to retrieve the decryptor based on the configuration settings.
   *
   * @return the decryptor for the TsFile
   * @throws IOException if an I/O error occurs while reading the file metadata
   */
  public EncryptParameter getEncryptParam() throws IOException {
    return getEncryptParam(null);
  }

  /**
   * @param ioSizeRecorder can be null
   */
  public EncryptParameter getEncryptParam(LongConsumer ioSizeRecorder) throws IOException {
    if (dataEncryptParam != null) {
      return dataEncryptParam;
    } else {
      if (fileMetadataSize != 0) {
        readFileMetadata(ioSizeRecorder);
        int encryptLevel = tsFileMetaData.getEncryptLevel();
        byte[] secondKey = tsFileMetaData.getSecondKey();
        String encryptType = tsFileMetaData.getEncryptType();
        if (secondKey == null) {
          dataEncryptParam = new EncryptParameter("org.apache.tsfile.encrypt.UNENCRYPTED", null);
          return dataEncryptParam;
        }
        if (encryptLevel == 1) {
          dataEncryptParam = new EncryptParameter(encryptType, secondKey);
          return dataEncryptParam;
        } else if (encryptLevel == 2) {
          IDecryptor decryptor = IDecryptor.getDecryptor(firstEncryptParam);
          byte[] dataEncryptKey = decryptor.decrypt(secondKey);
          dataEncryptParam = new EncryptParameter(encryptType, dataEncryptKey);
          return dataEncryptParam;
        }
      }
      return EncryptUtils.getEncryptParameter(firstEncryptParam);
    }
  }

  public EncryptParameter getFirstEncryptParam() {
    return firstEncryptParam;
  }

  /**
   * this function reads measurements and TimeseriesMetaDatas in given device Thread Safe
   *
   * @param device name
   * @return the map measurementId -> TimeseriesMetaData in one device
   * @throws IOException io error
   */
  public Map<String, TimeseriesMetadata> readDeviceMetadata(IDeviceID device) throws IOException {
    if (!cacheDeviceMetadata) {
      return readDeviceMetadataFromDisk(device);
    }

    cacheLock.readLock().lock();
    try {
      if (cachedDeviceMetadata.containsKey(device)) {
        return cachedDeviceMetadata.get(device);
      }
    } finally {
      cacheLock.readLock().unlock();
    }

    cacheLock.writeLock().lock();
    try {
      if (cachedDeviceMetadata.containsKey(device)) {
        return cachedDeviceMetadata.get(device);
      }
      readFileMetadata();
      Map<String, TimeseriesMetadata> deviceMetadata = readDeviceMetadataFromDisk(device);
      cachedDeviceMetadata.put(device, deviceMetadata);
      return deviceMetadata;
    } finally {
      cacheLock.writeLock().unlock();
    }
  }

  public void clearCachedDeviceMetadata() {
    cachedDeviceMetadata.clear();
  }

  private Map<String, TimeseriesMetadata> readDeviceMetadataFromDisk(IDeviceID device)
      throws IOException {
    readFileMetadata();
    List<TimeseriesMetadata> timeseriesMetadataList =
        getDeviceTimeseriesMetadataWithoutChunkMetadata(device);
    Map<String, TimeseriesMetadata> deviceMetadata = new HashMap<>();
    for (TimeseriesMetadata timeseriesMetadata : timeseriesMetadataList) {
      deviceMetadata.put(timeseriesMetadata.getMeasurementId(), timeseriesMetadata);
    }
    return deviceMetadata;
  }

  public TimeseriesMetadata readTimeseriesMetadata(
      IDeviceID device, String measurement, boolean ignoreNotExists) throws IOException {
    return readTimeseriesMetadata(device, measurement, ignoreNotExists, null);
  }

  public TimeseriesMetadata readTimeseriesMetadata(
      IDeviceID device,
      String measurement,
      boolean ignoreNotExistDevice,
      LongConsumer ioSizeConsumer)
      throws IOException {
    return readTimeseriesMetadata(device, null, measurement, ignoreNotExistDevice, ioSizeConsumer);
  }

  public TimeseriesMetadata readTimeseriesMetadata(
      IDeviceID device,
      long[] deviceMetadataIndexNodeOffset,
      String measurement,
      boolean ignoreNotExistDevice,
      LongConsumer ioSizeConsumer)
      throws IOException {
    Pair<IMetadataIndexEntry, Long> metadataIndexPair;
    MetadataIndexNode metadataIndexNode;
    ByteBuffer buffer;
    if (deviceMetadataIndexNodeOffset != null) {
      buffer =
          readData(
              deviceMetadataIndexNodeOffset[0], deviceMetadataIndexNodeOffset[1], ioSizeConsumer);
      try {
        metadataIndexNode =
            deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                buffer, deserializeConfig);
      } catch (Exception e) {
        logger.error(METADATA_INDEX_NODE_DESERIALIZE_ERROR, file);
        throw e;
      }
      metadataIndexPair =
          getMetadataAndEndOffsetOfMeasurementNode(
              metadataIndexNode, measurement, false, ioSizeConsumer);
    } else {
      readFileMetadata(ioSizeConsumer);
      MetadataIndexNode deviceMetadataIndexNode =
          tsFileMetaData.getTableMetadataIndexNode(device.getTableName());
      metadataIndexPair =
          getMetadataAndEndOffsetOfDeviceNode(
              deviceMetadataIndexNode, device, true, ioSizeConsumer);
      if (metadataIndexPair == null) {
        if (ignoreNotExistDevice) {
          return null;
        }
        throw new IOException(
            Messages.format("error.read.device_not_in_metadata_file", device, file));
      }
      buffer =
          readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right, ioSizeConsumer);
      metadataIndexNode = deviceMetadataIndexNode;
      if (!metadataIndexNode.getNodeType().equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
        try {
          metadataIndexNode =
              deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                  buffer, deserializeConfig);
        } catch (Exception e) {
          logger.error(METADATA_INDEX_NODE_DESERIALIZE_ERROR, file);
          throw e;
        }
        metadataIndexPair =
            getMetadataAndEndOffsetOfMeasurementNode(
                metadataIndexNode, measurement, false, ioSizeConsumer);
      }
    }
    if (metadataIndexPair == null) {
      return null;
    }
    List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();
    if (metadataIndexPair.right - metadataIndexPair.left.getOffset() < Integer.MAX_VALUE) {
      buffer =
          readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right, ioSizeConsumer);
      while (buffer.hasRemaining()) {
        try {
          timeseriesMetadataList.add(TimeseriesMetadata.deserializeFrom(buffer, true));
        } catch (Exception e) {
          logger.error(Messages.get("log.read.sequence_reader_tsm_deserialize_error"), file);
          throw e;
        }
      }
    } else {
      if (ioSizeConsumer != null) {
        ioSizeConsumer.accept(metadataIndexPair.right - metadataIndexPair.left.getOffset());
      }
      // when the buffer length is over than Integer.MAX_VALUE,
      // using tsFileInput to get timeseriesMetadataList
      synchronized (this) {
        tsFileInput.position(metadataIndexPair.left.getOffset());
        while (tsFileInput.position() < metadataIndexPair.right) {
          try {
            timeseriesMetadataList.add(TimeseriesMetadata.deserializeFrom(tsFileInput, true));
          } catch (Exception e1) {
            logger.error(Messages.get("log.read.sequence_reader_tsm_deserialize_error"), file);
            throw e1;
          }
        }
      }
    }

    // return null if path does not exist in the TsFile
    int searchResult = binarySearchInTimeseriesMetadataList(timeseriesMetadataList, measurement);
    return searchResult >= 0 ? timeseriesMetadataList.get(searchResult) : null;
  }

  // This method is only used for TsFile
  public ITimeSeriesMetadata readITimeseriesMetadata(Path path, boolean ignoreNotExistDevice)
      throws IOException {
    readFileMetadata();
    MetadataIndexNode deviceMetadataIndexNode =
        tsFileMetaData.getTableMetadataIndexNode(path.getIDeviceID().getTableName());
    Pair<IMetadataIndexEntry, Long> metadataIndexPair =
        getMetadataAndEndOffsetOfDeviceNode(deviceMetadataIndexNode, path.getIDeviceID(), true);
    if (metadataIndexPair == null) {
      if (ignoreNotExistDevice) {
        return null;
      }
      throw new IOException(
          Messages.format("error.read.device_not_in_metadata_file", path.getDeviceString(), file));
    }
    ByteBuffer buffer = readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right);
    MetadataIndexNode metadataIndexNode;
    TimeseriesMetadata firstTimeseriesMetadata;
    try {
      // next layer MeasurementNode of the specific DeviceNode
      metadataIndexNode =
          deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
              buffer, deserializeConfig);
    } catch (Exception e) {
      logger.error(METADATA_INDEX_NODE_DESERIALIZE_ERROR, file);
      throw e;
    }
    firstTimeseriesMetadata = getTimeColumnMetadata(metadataIndexNode, null);
    metadataIndexPair =
        getMetadataAndEndOffsetOfMeasurementNode(
            metadataIndexNode, path.getMeasurement(), false, null);

    if (metadataIndexPair == null) {
      return null;
    }
    List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();
    buffer = readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right);
    while (buffer.hasRemaining()) {
      try {
        timeseriesMetadataList.add(TimeseriesMetadata.deserializeFrom(buffer, true));
      } catch (Exception e) {
        logger.error(Messages.get("log.read.sequence_reader_tsm_deserialize_error"), file);
        throw e;
      }
    }
    // return null if path does not exist in the TsFile
    int searchResult =
        binarySearchInTimeseriesMetadataList(timeseriesMetadataList, path.getMeasurement());
    if (searchResult >= 0) {
      if (firstTimeseriesMetadata != null) {
        List<TimeseriesMetadata> valueTimeseriesMetadataList = new ArrayList<>();
        valueTimeseriesMetadataList.add(timeseriesMetadataList.get(searchResult));
        return new AlignedTimeSeriesMetadata(firstTimeseriesMetadata, valueTimeseriesMetadataList);
      } else {
        return timeseriesMetadataList.get(searchResult);
      }
    } else {
      return null;
    }
  }

  /**
   * Find the leaf node that contains path, return all the sensors in that leaf node which are also
   * in allSensors set
   *
   * @param ignoreNotExistDevice whether throw IOException if device not found
   * @param ioSizeRecorder can be null
   */
  public List<TimeseriesMetadata> readTimeseriesMetadata(
      IDeviceID device,
      String measurement,
      Set<String> allSensors,
      boolean ignoreNotExistDevice,
      LongConsumer ioSizeRecorder)
      throws IOException {
    return readTimeseriesMetadata(
        device, null, measurement, allSensors, ignoreNotExistDevice, ioSizeRecorder);
  }

  public List<TimeseriesMetadata> readTimeseriesMetadata(
      IDeviceID device,
      long[] deviceMetadataIndexNodeOffset,
      String measurement,
      Set<String> allSensors,
      boolean ignoreNotExistDevice,
      LongConsumer ioSizeRecorder)
      throws IOException {
    Pair<IMetadataIndexEntry, Long> metadataIndexPair =
        getLeafMetadataIndexPair(
            device, deviceMetadataIndexNodeOffset, measurement, ioSizeRecorder);
    if (metadataIndexPair == null) {
      if (ignoreNotExistDevice) {
        return Collections.emptyList();
      }
      throw new IOException(
          Messages.format("error.read.device_not_in_metadata_file", device, file));
    }
    List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();

    if (metadataIndexPair.right - metadataIndexPair.left.getOffset() < Integer.MAX_VALUE) {
      ByteBuffer buffer =
          readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right, ioSizeRecorder);
      while (buffer.hasRemaining()) {
        TimeseriesMetadata timeseriesMetadata;
        try {
          timeseriesMetadata = TimeseriesMetadata.deserializeFrom(buffer, true);
        } catch (Exception e) {
          logger.error(Messages.get("log.read.sequence_reader_tsm_deserialize_error"), file);
          throw e;
        }
        if (allSensors.contains(timeseriesMetadata.getMeasurementId())) {
          timeseriesMetadataList.add(timeseriesMetadata);
        }
      }
    } else {
      // when the buffer length is over than Integer.MAX_VALUE,
      // using tsFileInput to get timeseriesMetadataList
      synchronized (this) {
        if (ioSizeRecorder != null) {
          ioSizeRecorder.accept(metadataIndexPair.right - metadataIndexPair.left.getOffset());
        }
        tsFileInput.position(metadataIndexPair.left.getOffset());
        while (tsFileInput.position() < metadataIndexPair.right) {
          TimeseriesMetadata timeseriesMetadata;
          try {
            timeseriesMetadata = TimeseriesMetadata.deserializeFrom(tsFileInput, true);
          } catch (StopReadTsFileByInterruptException e) {
            throw e;
          } catch (Exception e1) {
            logger.error(Messages.get("log.read.sequence_reader_tsm_deserialize_error"), file);
            throw e1;
          }
          if (allSensors.contains(timeseriesMetadata.getMeasurementId())) {
            timeseriesMetadataList.add(timeseriesMetadata);
          }
        }
      }
    }
    return timeseriesMetadataList;
  }

  /* Get leaf MetadataIndexPair which contains path */
  private Pair<IMetadataIndexEntry, Long> getLeafMetadataIndexPair(
      IDeviceID device,
      long[] deviceMetadataIndexNodeOffset,
      String measurement,
      LongConsumer ioSizeRecorder)
      throws IOException {
    Pair<IMetadataIndexEntry, Long> metadataIndexPair;
    MetadataIndexNode metadataIndexNode;
    ByteBuffer buffer;
    if (deviceMetadataIndexNodeOffset != null) {
      buffer =
          readData(
              deviceMetadataIndexNodeOffset[0], deviceMetadataIndexNodeOffset[1], ioSizeRecorder);
      try {
        metadataIndexNode =
            deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                buffer, deserializeConfig);
      } catch (Exception e) {
        logger.error(METADATA_INDEX_NODE_DESERIALIZE_ERROR, file);
        throw e;
      }
    } else {
      readFileMetadata(ioSizeRecorder);
      MetadataIndexNode deviceMetadataIndexNode =
          tsFileMetaData.getTableMetadataIndexNode(device.getTableName());
      metadataIndexPair =
          getMetadataAndEndOffsetOfDeviceNode(
              deviceMetadataIndexNode, device, true, ioSizeRecorder);
      if (metadataIndexPair == null) {
        return null;
      }
      buffer =
          readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right, ioSizeRecorder);
      metadataIndexNode = deviceMetadataIndexNode;
      if (!metadataIndexNode.getNodeType().equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
        try {
          metadataIndexNode =
              deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                  buffer, deserializeConfig);
        } catch (Exception e) {
          logger.error(METADATA_INDEX_NODE_DESERIALIZE_ERROR, file);
          throw e;
        }
      }
    }
    metadataIndexPair =
        getMetadataAndEndOffsetOfMeasurementNode(
            metadataIndexNode, measurement, false, ioSizeRecorder);
    return metadataIndexPair;
  }

  private MetadataIndexNode getTableRootNode(String tableName) throws IOException {
    MetadataIndexNode metadataIndexNode = tsFileMetaData.getTableMetadataIndexNode(tableName);
    if (metadataIndexNode == null && fileVersion < TSFileConfig.VERSION_NUMBER) {
      // this file if from an old version, and all its metadata should have an anonymous root
      metadataIndexNode = tsFileMetaData.getTableMetadataIndexNode("");
    }
    return metadataIndexNode;
  }

  /**
   * Searching from the start node and try to find the root node of the deviceID.
   *
   * @param deviceID desired device
   * @param startNode start of the search, if not provided, start from the table root
   * @return MetadataIndexNode which is the root of deviceID
   */
  private MetadataIndexNode getDeviceRootNode(IDeviceID deviceID, MetadataIndexNode startNode)
      throws IOException {
    readFileMetadata();
    startNode = startNode != null ? startNode : getTableRootNode(deviceID.getTableName());
    if (startNode == null) {
      return null;
    }

    MetadataIndexNode measurementMetadataIndexNode;
    ByteBuffer buffer;
    if (startNode.isDeviceLevel()) {
      Pair<IMetadataIndexEntry, Long> metadataIndexPair =
          getMetadataAndEndOffsetOfDeviceNode(startNode, deviceID, true);
      if (metadataIndexPair == null) {
        return null;
      }

      // the content of next Layer MeasurementNode of the specific device's DeviceNode
      buffer = readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right);
      // next layer MeasurementNode of the specific DeviceNode
      try {
        measurementMetadataIndexNode =
            deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                buffer, deserializeConfig);
      } catch (Exception e) {
        logger.error(METADATA_INDEX_NODE_DESERIALIZE_ERROR, file);
        throw e;
      }
    } else {
      measurementMetadataIndexNode = startNode;
    }
    return measurementMetadataIndexNode;
  }

  /**
   * Read the TimeseriesMetadata of the given measurement and its successors from the index node
   * into the list.
   *
   * @param timeseriesMetadataList result holder
   * @param node index node to be read from
   * @param measurement the desired measurement
   * @return true if the measurement exists
   * @throws IOException when read fails
   */
  public boolean readITimeseriesMetadata(
      List<TimeseriesMetadata> timeseriesMetadataList, MetadataIndexNode node, String measurement)
      throws IOException {
    Pair<IMetadataIndexEntry, Long> measurementMetadataIndexPair =
        getMetadataAndEndOffsetOfMeasurementNode(node, measurement, false, null);

    if (measurementMetadataIndexPair == null) {
      return false;
    }
    // the content of TimeseriesNode of the specific MeasurementLeafNode
    ByteBuffer buffer =
        readData(measurementMetadataIndexPair.left.getOffset(), measurementMetadataIndexPair.right);
    while (buffer.hasRemaining()) {
      try {
        timeseriesMetadataList.add(TimeseriesMetadata.deserializeFrom(buffer, true));
      } catch (Exception e) {
        logger.error(Messages.get("log.read.sequence_reader_tsm_deserialize_error"), file);
        throw e;
      }
    }
    return true;
  }

  /**
   * Read TimeSeriesMetadata of the given device. This method is only used for TsFile.
   *
   * @param device deviceId to be read
   * @param measurements measurements to be read
   * @param root search start node, if not provided, use the root node of the table of the device
   * @param mergeAlignedSeries see @return
   * @return when the device is not aligned, or mergeAlignedSeries is false, each result correspond
   *     to one series in the provided measurements (if exists); otherwise, all columns in the
   *     aligned device will be merged into one AlignedTimeSeriesMetadata.
   * @throws IOException if read fails
   */
  public List<ITimeSeriesMetadata> readITimeseriesMetadata(
      IDeviceID device,
      Set<String> measurements,
      MetadataIndexNode root,
      boolean mergeAlignedSeries)
      throws IOException {
    // find the index node associated with the device
    final MetadataIndexNode measurementMetadataIndexNode = getDeviceRootNode(device, root);
    if (measurementMetadataIndexNode == null) {
      return Collections.emptyList();
    }

    // Get the time column metadata if the device is aligned
    TimeseriesMetadata timeColumnMetadata =
        getTimeColumnMetadata(measurementMetadataIndexNode, null);
    List<TimeseriesMetadata> valueTimeseriesMetadataList =
        timeColumnMetadata != null ? new ArrayList<>() : null;

    List<ITimeSeriesMetadata> resultTimeseriesMetadataList = new ArrayList<>();
    List<String> measurementList = new ArrayList<>(measurements);
    measurementList.sort(null);
    boolean[] measurementFound = new boolean[measurements.size()];
    int measurementFoundCnt = 0;

    List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();
    for (int i = 0;
        i < measurementList.size() && measurementFoundCnt < measurementList.size();
        i++) {
      final String measurementName = measurementList.get(i);
      timeseriesMetadataList.clear();
      // read the leaf node that may contain the i-th measurement into a list
      if (measurementFound[i]
          || !readITimeseriesMetadata(
              timeseriesMetadataList, measurementMetadataIndexNode, measurementName)) {
        continue;
      }
      // in the list, search for the all measurements that are not found
      measurementFoundCnt +=
          searchInTimeseriesList(
              measurementList,
              i,
              measurementFound,
              timeseriesMetadataList,
              resultTimeseriesMetadataList,
              timeColumnMetadata,
              valueTimeseriesMetadataList,
              mergeAlignedSeries);
    }
    if (valueTimeseriesMetadataList != null && !valueTimeseriesMetadataList.isEmpty()) {
      if (this.tsFileMetaData.getTableSchemaMap().containsKey(device.getTableName())) {
        resultTimeseriesMetadataList.add(
            new TableDeviceTimeSeriesMetadata(timeColumnMetadata, valueTimeseriesMetadataList));
      } else {
        resultTimeseriesMetadataList.add(
            new AlignedTimeSeriesMetadata(timeColumnMetadata, valueTimeseriesMetadataList));
      }
    }
    return resultTimeseriesMetadataList;
  }

  private int searchInTimeseriesList(
      List<String> measurementList,
      int startIndex,
      boolean[] measurementFound,
      List<TimeseriesMetadata> timeseriesMetadataList,
      List<ITimeSeriesMetadata> resultTimeseriesMetadataList,
      TimeseriesMetadata timeColumnMetadata,
      List<TimeseriesMetadata> valueTimeseriesMetadataList,
      boolean mergeAlignedSeries) {
    int numOfFoundMeasurements = 0;
    for (int j = startIndex; j < measurementList.size(); j++) {
      int searchResult;
      if (measurementFound[j]
          || (searchResult =
                  binarySearchInTimeseriesMetadataList(
                      timeseriesMetadataList, measurementList.get(j)))
              < 0) {
        continue;
      }

      final TimeseriesMetadata valueColumnMetadata = timeseriesMetadataList.get(searchResult);
      if (timeColumnMetadata != null) {
        if (!mergeAlignedSeries) {
          resultTimeseriesMetadataList.add(
              new AlignedTimeSeriesMetadata(
                  timeColumnMetadata, Collections.singletonList(valueColumnMetadata)));
        } else if (valueTimeseriesMetadataList != null) {
          valueTimeseriesMetadataList.add(valueColumnMetadata);
        }
      } else {
        resultTimeseriesMetadataList.add(valueColumnMetadata);
      }
      measurementFound[j] = true;
      numOfFoundMeasurements++;
    }
    return numOfFoundMeasurements;
  }

  protected int binarySearchInTimeseriesMetadataList(
      List<TimeseriesMetadata> timeseriesMetadataList, String key) {
    int low = 0;
    int high = timeseriesMetadataList.size() - 1;

    while (low <= high) {
      int mid = (low + high) >>> 1;
      TimeseriesMetadata midVal = timeseriesMetadataList.get(mid);
      int cmp = midVal.getMeasurementId().compareTo(key);

      if (cmp < 0) {
        low = mid + 1;
      } else if (cmp > 0) {
        high = mid - 1;
      } else {
        return mid; // key found
      }
    }
    return -1; // key not found
  }

  public List<IDeviceID> getAllDevices() throws IOException {
    if (tsFileMetaData == null) {
      readFileMetadata();
    }
    List<IDeviceID> deviceIDS = new ArrayList<>();
    for (Entry<String, MetadataIndexNode> entry :
        tsFileMetaData.getTableMetadataIndexNodeMap().entrySet()) {
      deviceIDS.addAll(getAllDevices(entry.getValue()));
    }
    return deviceIDS;
  }

  public List<IDeviceID> getAllDevices(MetadataIndexNode metadataIndexNode) throws IOException {
    List<IDeviceID> deviceList = new ArrayList<>();
    // if metadataIndexNode is LEAF_DEVICE, put all devices in node entry into the list
    if (metadataIndexNode.getNodeType().equals(MetadataIndexNodeType.LEAF_DEVICE)) {
      deviceList.addAll(
          metadataIndexNode.getChildren().stream()
              .map(entry -> ((DeviceMetadataIndexEntry) entry).getDeviceID())
              .collect(Collectors.toList()));
      return deviceList;
    }

    int metadataIndexListSize = metadataIndexNode.getChildren().size();
    for (int i = 0; i < metadataIndexListSize; i++) {
      long endOffset = metadataIndexNode.getEndOffset();
      if (i != metadataIndexListSize - 1) {
        endOffset = metadataIndexNode.getChildren().get(i + 1).getOffset();
      }
      ByteBuffer buffer = readData(metadataIndexNode.getChildren().get(i).getOffset(), endOffset);
      MetadataIndexNode node =
          deserializeConfig.deviceMetadataIndexNodeBufferDeserializer.deserialize(
              buffer, deserializeConfig);
      deviceList.addAll(getAllDevices(node));
    }
    return deviceList;
  }

  /**
   * @return an iterator of "device, isAligned" list, in which names of devices are ordered in
   *     dictionary order, and isAligned represents whether the device is aligned. Only read devices
   *     on one device leaf node each time to save memory. If you only need to iterate through the
   *     device and don't need to know if the device is aligned, use LazyTsFileDeviceIterator.
   */
  public TsFileDeviceIterator getAllDevicesIteratorWithIsAligned() throws IOException {
    return new TsFileDeviceIterator(this);
  }

  public LazyTsFileDeviceIterator getLazyDeviceIterator() throws IOException {
    return new LazyTsFileDeviceIterator(this);
  }

  public TsFileDeviceIterator getTableDevicesIteratorWithIsAligned(
      String tableName, LongConsumer ioSizeRecorder) throws IOException {
    return new TsFileDeviceIterator(this, tableName, ioSizeRecorder);
  }

  /**
   * read all ChunkMetaDatas of given device
   *
   * @param device name
   * @return measurement -> ChunkMetadata list
   * @throws IOException io error
   */
  public Map<String, List<ChunkMetadata>> readChunkMetadataInDevice(IDeviceID device)
      throws IOException {
    readFileMetadata();
    List<TimeseriesMetadata> timeseriesMetadataMap = getDeviceTimeseriesMetadata(device);
    if (timeseriesMetadataMap.isEmpty()) {
      return new HashMap<>();
    }
    Map<String, List<ChunkMetadata>> seriesMetadata = new LinkedHashMap<>();
    for (TimeseriesMetadata timeseriesMetadata : timeseriesMetadataMap) {
      seriesMetadata.put(
          timeseriesMetadata.getMeasurementId(),
          timeseriesMetadata.getChunkMetadataList().stream()
              .map(chunkMetadata -> ((ChunkMetadata) chunkMetadata))
              .collect(Collectors.toList()));
    }
    return seriesMetadata;
  }

  /**
   * this function return all timeseries names
   *
   * @return list of Paths
   * @throws IOException io error
   */
  public List<Path> getAllPaths() throws IOException {
    List<Path> paths = new ArrayList<>();
    for (IDeviceID device : getAllDevices()) {
      Map<String, TimeseriesMetadata> timeseriesMetadataMap = readDeviceMetadata(device);
      for (String measurementId : timeseriesMetadataMap.keySet()) {
        paths.add(new Path(device, measurementId, true));
      }
    }
    return paths;
  }

  /**
   * @return an iterator of timeseries list, in which names of timeseries are ordered in dictionary
   *     order
   * @throws IOException io error
   */
  public Iterator<List<Path>> getPathsIterator() throws IOException {
    readFileMetadata();

    Queue<Pair<IDeviceID, Pair<Long, Long>>> queue = new LinkedList<>();
    for (MetadataIndexNode metadataIndexNode :
        tsFileMetaData.getTableMetadataIndexNodeMap().values()) {
      List<IMetadataIndexEntry> metadataIndexEntryList = metadataIndexNode.getChildren();
      for (int i = 0; i < metadataIndexEntryList.size(); i++) {
        IMetadataIndexEntry metadataIndexEntry = metadataIndexEntryList.get(i);
        long endOffset = metadataIndexNode.getEndOffset();
        if (i != metadataIndexEntryList.size() - 1) {
          endOffset = metadataIndexEntryList.get(i + 1).getOffset();
        }
        ByteBuffer buffer = readData(metadataIndexEntry.getOffset(), endOffset);
        getAllPaths(metadataIndexEntry, buffer, null, metadataIndexNode.getNodeType(), queue);
      }
    }
    return new Iterator<List<Path>>() {
      @Override
      public boolean hasNext() {
        return !queue.isEmpty();
      }

      @Override
      public List<Path> next() {
        if (!hasNext()) {
          throw new NoSuchElementException();
        }
        Pair<IDeviceID, Pair<Long, Long>> startEndPair = queue.remove();
        List<Path> paths = new ArrayList<>();
        try {
          ByteBuffer nextBuffer = readData(startEndPair.right.left, startEndPair.right.right);
          while (nextBuffer.hasRemaining()) {
            paths.add(
                new Path(
                    startEndPair.left,
                    TimeseriesMetadata.deserializeFrom(nextBuffer, false).getMeasurementId(),
                    true));
          }
          return paths;
        } catch (IOException e) {
          throw new TsFileRuntimeException(Messages.get("error.read.metadata_block_read_error"));
        }
      }
    };
  }

  private void getAllPaths(
      IMetadataIndexEntry metadataIndex,
      ByteBuffer buffer,
      IDeviceID deviceId,
      MetadataIndexNodeType type,
      Queue<Pair<IDeviceID, Pair<Long, Long>>> queue)
      throws IOException {
    try {
      if (type.equals(MetadataIndexNodeType.LEAF_DEVICE)) {
        deviceId = ((DeviceMetadataIndexEntry) metadataIndex).getDeviceID();
      }
      boolean currentChildLevelIsDevice = MetadataIndexNodeType.INTERNAL_DEVICE.equals(type);
      MetadataIndexNode metadataIndexNode =
          deserializeConfig.deserializeMetadataIndexNode(buffer, currentChildLevelIsDevice);

      int metadataIndexListSize = metadataIndexNode.getChildren().size();
      for (int i = 0; i < metadataIndexListSize; i++) {
        long startOffset = metadataIndexNode.getChildren().get(i).getOffset();
        long endOffset = metadataIndexNode.getEndOffset();
        if (i != metadataIndexListSize - 1) {
          endOffset = metadataIndexNode.getChildren().get(i + 1).getOffset();
        }
        if (metadataIndexNode.getNodeType().equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
          queue.add(new Pair<>(deviceId, new Pair<>(startOffset, endOffset)));
          continue;
        }
        ByteBuffer nextBuffer =
            readData(metadataIndexNode.getChildren().get(i).getOffset(), endOffset);
        getAllPaths(
            metadataIndexNode.getChildren().get(i),
            nextBuffer,
            deviceId,
            metadataIndexNode.getNodeType(),
            queue);
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Exception e) {
      logger.error(Messages.get("log.read.sequence_reader_paths_error"), file);
      throw e;
    }
  }

  /**
   * Check whether the device is aligned or not.
   *
   * @param measurementNode the next measurement layer node of specific device node
   */
  public boolean isAlignedDevice(MetadataIndexNode measurementNode) {
    IMetadataIndexEntry entry = measurementNode.getChildren().get(0);
    return "".equals(((MeasurementMetadataIndexEntry) entry).getName());
  }

  public TimeseriesMetadata getTimeColumnMetadata(
      MetadataIndexNode rootMeasurementNode, LongConsumer ioSizeRecorder) throws IOException {
    // Not aligned timeseries
    if (!isAlignedDevice(rootMeasurementNode)) {
      return null;
    }

    // Aligned timeseries
    if (rootMeasurementNode.getNodeType().equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
      ByteBuffer buffer;
      if (rootMeasurementNode.getChildren().size() > 1) {
        buffer =
            readData(
                rootMeasurementNode.getChildren().get(0).getOffset(),
                rootMeasurementNode.getChildren().get(1).getOffset(),
                ioSizeRecorder);
      } else {
        buffer =
            readData(
                rootMeasurementNode.getChildren().get(0).getOffset(),
                rootMeasurementNode.getEndOffset(),
                ioSizeRecorder);
      }
      return TimeseriesMetadata.deserializeFrom(buffer, true);
    } else if (rootMeasurementNode
        .getNodeType()
        .equals(MetadataIndexNodeType.INTERNAL_MEASUREMENT)) {
      ByteBuffer buffer =
          readData(
              rootMeasurementNode.getChildren().get(0).getOffset(),
              rootMeasurementNode.getChildren().get(1).getOffset(),
              ioSizeRecorder);
      MetadataIndexNode metadataIndexNode =
          deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
              buffer, deserializeConfig);
      return getTimeColumnMetadata(metadataIndexNode, ioSizeRecorder);
    }
    return null;
  }

  /**
   * Get the measurements of current device by its first measurement node. Also get the chunk
   * metadata list and timeseries metadata offset.
   *
   * @param measurementNode first measurement node of the device
   * @param excludedMeasurementIds do not deserialize chunk metadatas whose measurementId is in the
   *     set. Notice: It only takes effect when the needChunkMetadata parameter is true.
   * @param needChunkMetadata need to deserialize chunk metadatas or not
   * @return measurement -> chunk metadata list -> timeseries metadata <startOffset, endOffset>
   */
  public Map<String, Pair<List<IChunkMetadata>, Pair<Long, Long>>>
      getTimeseriesMetadataOffsetByDevice(
          MetadataIndexNode measurementNode,
          Set<String> excludedMeasurementIds,
          boolean needChunkMetadata)
          throws IOException {
    Map<String, Pair<List<IChunkMetadata>, Pair<Long, Long>>> timeseriesMetadataOffsetMap =
        new LinkedHashMap<>();
    List<IMetadataIndexEntry> childrenEntryList = measurementNode.getChildren();
    for (int i = 0; i < childrenEntryList.size(); i++) {
      long startOffset = childrenEntryList.get(i).getOffset();
      long endOffset =
          i == childrenEntryList.size() - 1
              ? measurementNode.getEndOffset()
              : childrenEntryList.get(i + 1).getOffset();
      ByteBuffer nextBuffer = readData(startOffset, endOffset);
      if (measurementNode.getNodeType().equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
        // leaf measurement node
        while (nextBuffer.hasRemaining()) {
          int metadataStartOffset = nextBuffer.position();
          TimeseriesMetadata timeseriesMetadata =
              TimeseriesMetadata.deserializeFrom(
                  nextBuffer, excludedMeasurementIds, needChunkMetadata);
          timeseriesMetadataOffsetMap.put(
              timeseriesMetadata.getMeasurementId(),
              new Pair<>(
                  timeseriesMetadata.getChunkMetadataList(),
                  new Pair<>(
                      startOffset + metadataStartOffset, startOffset + nextBuffer.position())));
        }

      } else {
        // internal measurement node
        MetadataIndexNode nextLayerMeasurementNode =
            deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                nextBuffer, deserializeConfig);
        timeseriesMetadataOffsetMap.putAll(
            getTimeseriesMetadataOffsetByDevice(
                nextLayerMeasurementNode, excludedMeasurementIds, needChunkMetadata));
      }
    }
    return timeseriesMetadataOffsetMap;
  }

  /**
   * Get chunk metadata list by the start offset and end offset of the timeseries metadata.
   *
   * @param startOffset the start offset of timeseries metadata
   * @param endOffset the end offset of timeseries metadata
   */
  public List<IChunkMetadata> getChunkMetadataListByTimeseriesMetadataOffset(
      long startOffset, long endOffset) throws IOException {
    ByteBuffer timeseriesMetadataBuffer = readData(startOffset, endOffset);

    TimeseriesMetadata timeseriesMetadata =
        TimeseriesMetadata.deserializeFrom(timeseriesMetadataBuffer, true);
    return timeseriesMetadata.getChunkMetadataList();
  }

  /**
   * Get timeseries metadata under the measurementNode and put them into timeseriesMetadataList.
   * Skip timeseries whose measurementId is in the excludedMeasurementIds.
   *
   * @param measurementNode next layer measurement node of specific device leaf node
   * @param excludedMeasurementIds skip timeseries whose measurementId is in the set
   */
  public void getDeviceTimeseriesMetadata(
      List<TimeseriesMetadata> timeseriesMetadataList,
      MetadataIndexNode measurementNode,
      Set<String> excludedMeasurementIds,
      boolean needChunkMetadata,
      LongConsumer ioSizeRecorder)
      throws IOException {
    int metadataIndexListSize = measurementNode.getChildren().size();
    for (int i = 0; i < metadataIndexListSize; i++) {
      long endOffset = measurementNode.getEndOffset();
      if (i != metadataIndexListSize - 1) {
        endOffset = measurementNode.getChildren().get(i + 1).getOffset();
      }
      ByteBuffer nextBuffer = readData(measurementNode.getChildren().get(i).getOffset(), endOffset);
      if (measurementNode.getNodeType().equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
        // leaf measurement node
        while (nextBuffer.hasRemaining()) {
          TimeseriesMetadata timeseriesMetadata =
              TimeseriesMetadata.deserializeFrom(
                  nextBuffer, excludedMeasurementIds, needChunkMetadata);
          if (!excludedMeasurementIds.contains(timeseriesMetadata.getMeasurementId())) {
            timeseriesMetadataList.add(timeseriesMetadata);
          }
        }
      } else {
        // internal measurement node
        MetadataIndexNode nextLayerMeasurementNode =
            deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                nextBuffer, deserializeConfig);
        getDeviceTimeseriesMetadata(
            timeseriesMetadataList,
            nextLayerMeasurementNode,
            excludedMeasurementIds,
            needChunkMetadata,
            ioSizeRecorder);
      }
    }
  }

  /**
   * Traverse the metadata index from MetadataIndexEntry to get TimeseriesMetadatas
   *
   * @param metadataIndex MetadataIndexEntry
   * @param buffer byte buffer
   * @param deviceId IDeviceID
   * @param timeseriesMetadataMap map: deviceId -> timeseriesMetadata list
   * @param needChunkMetadata deserialize chunk metadata list or not
   */
  private void generateMetadataIndex(
      IMetadataIndexEntry metadataIndex,
      ByteBuffer buffer,
      IDeviceID deviceId,
      MetadataIndexNodeType type,
      Map<IDeviceID, List<TimeseriesMetadata>> timeseriesMetadataMap,
      boolean needChunkMetadata)
      throws IOException {
    generateMetadataIndex(
        metadataIndex,
        buffer,
        deviceId,
        type,
        timeseriesMetadataMap,
        needChunkMetadata,
        needChunkMetadata);
  }

  private void generateMetadataIndex(
      IMetadataIndexEntry metadataIndex,
      ByteBuffer buffer,
      IDeviceID deviceId,
      MetadataIndexNodeType type,
      Map<IDeviceID, List<TimeseriesMetadata>> timeseriesMetadataMap,
      boolean needChunkMetadataForDataTypeWithValuesInStatistics,
      boolean needChunkMetadataForDataTypeWithoutValuesInStatistics)
      throws IOException {
    try {
      if (type.equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
        List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();
        while (buffer.hasRemaining()) {
          timeseriesMetadataList.add(
              TimeseriesMetadata.deserializeFrom(
                  buffer,
                  needChunkMetadataForDataTypeWithValuesInStatistics,
                  needChunkMetadataForDataTypeWithoutValuesInStatistics));
        }
        timeseriesMetadataMap
            .computeIfAbsent(deviceId, k -> new ArrayList<>())
            .addAll(timeseriesMetadataList);
      } else {
        // deviceId should be determined by LEAF_DEVICE node
        if (type.equals(MetadataIndexNodeType.LEAF_DEVICE)) {
          deviceId = ((DeviceMetadataIndexEntry) metadataIndex).getDeviceID();
        }
        boolean currentChildLevelIsDevice = MetadataIndexNodeType.INTERNAL_DEVICE.equals(type);
        MetadataIndexNode metadataIndexNode =
            deserializeConfig.deserializeMetadataIndexNode(buffer, currentChildLevelIsDevice);

        int metadataIndexListSize = metadataIndexNode.getChildren().size();
        for (int i = 0; i < metadataIndexListSize; i++) {
          long endOffset = metadataIndexNode.getEndOffset();
          if (i != metadataIndexListSize - 1) {
            endOffset = metadataIndexNode.getChildren().get(i + 1).getOffset();
          }
          if (endOffset - metadataIndexNode.getChildren().get(i).getOffset() < Integer.MAX_VALUE) {
            ByteBuffer nextBuffer =
                readData(metadataIndexNode.getChildren().get(i).getOffset(), endOffset);
            generateMetadataIndex(
                metadataIndexNode.getChildren().get(i),
                nextBuffer,
                deviceId,
                metadataIndexNode.getNodeType(),
                timeseriesMetadataMap,
                needChunkMetadataForDataTypeWithValuesInStatistics,
                needChunkMetadataForDataTypeWithoutValuesInStatistics);
          } else {
            // when the buffer length is over than Integer.MAX_VALUE,
            // using tsFileInput to get timeseriesMetadataList
            generateMetadataIndexUsingTsFileInput(
                metadataIndexNode.getChildren().get(i),
                metadataIndexNode.getChildren().get(i).getOffset(),
                endOffset,
                deviceId,
                metadataIndexNode.getNodeType(),
                timeseriesMetadataMap,
                needChunkMetadataForDataTypeWithValuesInStatistics,
                needChunkMetadataForDataTypeWithoutValuesInStatistics);
          }
        }
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Exception e) {
      logger.error(Messages.get("log.read.sequence_reader_metadata_index_error"), file);
      throw e;
    }
  }

  private void generateMetadataIndexUsingTsFileInput(
      IMetadataIndexEntry metadataIndex,
      long start,
      long end,
      IDeviceID deviceId,
      MetadataIndexNodeType type,
      Map<IDeviceID, List<TimeseriesMetadata>> timeseriesMetadataMap,
      boolean needChunkMetadata)
      throws IOException {
    generateMetadataIndexUsingTsFileInput(
        metadataIndex,
        start,
        end,
        deviceId,
        type,
        timeseriesMetadataMap,
        needChunkMetadata,
        needChunkMetadata);
  }

  private synchronized void generateMetadataIndexUsingTsFileInput(
      IMetadataIndexEntry metadataIndex,
      long start,
      long end,
      IDeviceID deviceId,
      MetadataIndexNodeType type,
      Map<IDeviceID, List<TimeseriesMetadata>> timeseriesMetadataMap,
      boolean needChunkMetadataForDataTypeWithValuesInStatistics,
      boolean needChunkMetadataForDataTypeWithoutValuesInStatistics)
      throws IOException {
    try {
      tsFileInput.position(start);
      if (type.equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
        List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();
        while (tsFileInput.position() < end) {
          timeseriesMetadataList.add(
              TimeseriesMetadata.deserializeFrom(
                  tsFileInput,
                  needChunkMetadataForDataTypeWithValuesInStatistics,
                  needChunkMetadataForDataTypeWithoutValuesInStatistics));
        }
        timeseriesMetadataMap
            .computeIfAbsent(deviceId, k -> new ArrayList<>())
            .addAll(timeseriesMetadataList);
      } else {
        // deviceId should be determined by LEAF_DEVICE node
        if (type.equals(MetadataIndexNodeType.LEAF_DEVICE)) {
          deviceId = ((DeviceMetadataIndexEntry) metadataIndex).getDeviceID();
        }
        boolean currentChildLevelIsDevice = MetadataIndexNodeType.INTERNAL_DEVICE.equals(type);
        MetadataIndexNode metadataIndexNode =
            deserializeConfig.deserializeMetadataIndexNode(
                tsFileInput.wrapAsInputStream(), currentChildLevelIsDevice);
        int metadataIndexListSize = metadataIndexNode.getChildren().size();
        for (int i = 0; i < metadataIndexListSize; i++) {
          long endOffset = metadataIndexNode.getEndOffset();
          if (i != metadataIndexListSize - 1) {
            endOffset = metadataIndexNode.getChildren().get(i + 1).getOffset();
          }
          generateMetadataIndexUsingTsFileInput(
              metadataIndexNode.getChildren().get(i),
              metadataIndexNode.getChildren().get(i).getOffset(),
              endOffset,
              deviceId,
              metadataIndexNode.getNodeType(),
              timeseriesMetadataMap,
              needChunkMetadataForDataTypeWithValuesInStatistics,
              needChunkMetadataForDataTypeWithoutValuesInStatistics);
        }
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Exception e) {
      logger.error(Messages.get("log.read.sequence_reader_metadata_index_error"), file);
      throw e;
    }
  }

  /* TimeseriesMetadata don't need deserialize chunk metadata list */
  public Map<IDeviceID, List<TimeseriesMetadata>> getAllTimeseriesMetadata(
      boolean needChunkMetadata) throws IOException {
    if (tsFileMetaData == null) {
      readFileMetadata();
    }
    Map<IDeviceID, List<TimeseriesMetadata>> timeseriesMetadataMap = new HashMap<>();
    for (MetadataIndexNode metadataIndexNode :
        tsFileMetaData.getTableMetadataIndexNodeMap().values()) {
      List<IMetadataIndexEntry> metadataIndexEntryList = metadataIndexNode.getChildren();
      for (int i = 0; i < metadataIndexEntryList.size(); i++) {
        IMetadataIndexEntry metadataIndexEntry = metadataIndexEntryList.get(i);
        long endOffset = metadataIndexNode.getEndOffset();
        if (i != metadataIndexEntryList.size() - 1) {
          endOffset = metadataIndexEntryList.get(i + 1).getOffset();
        }
        if (endOffset - metadataIndexEntry.getOffset() < Integer.MAX_VALUE) {
          ByteBuffer buffer = readData(metadataIndexEntry.getOffset(), endOffset);
          generateMetadataIndex(
              metadataIndexEntry,
              buffer,
              null,
              metadataIndexNode.getNodeType(),
              timeseriesMetadataMap,
              needChunkMetadata);
        } else {
          generateMetadataIndexUsingTsFileInput(
              metadataIndexNode.getChildren().get(i),
              metadataIndexNode.getChildren().get(i).getOffset(),
              endOffset,
              null,
              metadataIndexNode.getNodeType(),
              timeseriesMetadataMap,
              needChunkMetadata);
        }
      }
    }

    return timeseriesMetadataMap;
  }

  public Iterator<Pair<IDeviceID, List<TimeseriesMetadata>>> iterAllTimeseriesMetadata(
      boolean needChunkMetadataForDataTypeWithoutValuesInStatistics,
      boolean needChunkMetadataForDataTypeWithValuesInStatistics)
      throws IOException {
    return new TimeseriesMetadataIterator(
        needChunkMetadataForDataTypeWithoutValuesInStatistics,
        needChunkMetadataForDataTypeWithValuesInStatistics);
  }

  /* This method will only deserialize the TimeseriesMetadata, not including chunk metadata list */
  public List<TimeseriesMetadata> getDeviceTimeseriesMetadataWithoutChunkMetadata(IDeviceID device)
      throws IOException {
    return getDeviceTimeseriesMetadata(device, false);
  }

  /* This method will not only deserialize the TimeseriesMetadata, but also all the chunk metadata list meanwhile. */
  public List<TimeseriesMetadata> getDeviceTimeseriesMetadata(IDeviceID device) throws IOException {
    return getDeviceTimeseriesMetadata(device, true);
  }

  private List<TimeseriesMetadata> getDeviceTimeseriesMetadata(
      IDeviceID device, boolean needChunkMetadata) throws IOException {
    readFileMetadata();
    MetadataIndexNode metadataIndexNode =
        tsFileMetaData.getTableMetadataIndexNode(device.getTableName());
    Pair<IMetadataIndexEntry, Long> metadataIndexPair =
        getMetadataAndEndOffsetOfDeviceNode(metadataIndexNode, device, true);
    if (metadataIndexPair == null) {
      return Collections.emptyList();
    }
    ByteBuffer buffer = readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right);
    Map<IDeviceID, List<TimeseriesMetadata>> timeseriesMetadataMap = new TreeMap<>();
    generateMetadataIndex(
        metadataIndexPair.left,
        buffer,
        device,
        MetadataIndexNodeType.INTERNAL_MEASUREMENT,
        timeseriesMetadataMap,
        needChunkMetadata);
    List<TimeseriesMetadata> deviceTimeseriesMetadata = new ArrayList<>();
    for (List<TimeseriesMetadata> timeseriesMetadataList : timeseriesMetadataMap.values()) {
      deviceTimeseriesMetadata.addAll(timeseriesMetadataList);
    }
    return deviceTimeseriesMetadata;
  }

  /**
   * Get target MetadataIndexEntry and its end offset
   *
   * @param metadataIndex given MetadataIndexNode
   * @param deviceID target device
   * @param exactSearch whether is in exact search mode, return null when there is no entry with
   *     name; or else return the nearest MetadataIndexEntry before it (for deeper search)
   * @return target MetadataIndexEntry, endOffset pair
   */
  protected Pair<IMetadataIndexEntry, Long> getMetadataAndEndOffsetOfDeviceNode(
      MetadataIndexNode metadataIndex, IDeviceID deviceID, boolean exactSearch) throws IOException {
    return getMetadataAndEndOffsetOfDeviceNode(metadataIndex, deviceID, exactSearch, null);
  }

  /**
   * @param ioSizeRecorder can be null
   */
  protected Pair<IMetadataIndexEntry, Long> getMetadataAndEndOffsetOfDeviceNode(
      MetadataIndexNode metadataIndex,
      IDeviceID deviceID,
      boolean exactSearch,
      LongConsumer ioSizeRecorder)
      throws IOException {
    if (metadataIndex == null) {
      return null;
    }
    if (MetadataIndexNodeType.INTERNAL_MEASUREMENT.equals(metadataIndex.getNodeType())
        || MetadataIndexNodeType.LEAF_MEASUREMENT.equals(metadataIndex.getNodeType())) {
      throw new IllegalArgumentException();
    }
    try {
      if (MetadataIndexNodeType.INTERNAL_DEVICE.equals(metadataIndex.getNodeType())) {
        Pair<IMetadataIndexEntry, Long> childIndexEntry =
            metadataIndex.getChildIndexEntry(deviceID, false);
        ByteBuffer buffer =
            readData(childIndexEntry.left.getOffset(), childIndexEntry.right, ioSizeRecorder);
        return getMetadataAndEndOffsetOfDeviceNode(
            deserializeConfig.deviceMetadataIndexNodeBufferDeserializer.deserialize(
                buffer, deserializeConfig),
            deviceID,
            exactSearch,
            ioSizeRecorder);
      } else {
        return metadataIndex.getChildIndexEntry(deviceID, exactSearch);
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Exception e) {
      logger.error(Messages.get("log.read.sequence_reader_deserialize_metadata_error"), file);
      throw e;
    }
  }

  /**
   * Get target MetadataIndexEntry and its end offset
   *
   * @param metadataIndex given MetadataIndexNode
   * @param measurement target measurement
   * @param exactSearch whether is in exact search mode, return null when there is no entry with
   *     name; or else return the nearest MetadataIndexEntry before it (for deeper search)
   * @param ioSizeRecorder can be null
   * @return target MetadataIndexEntry, endOffset pair
   */
  protected Pair<IMetadataIndexEntry, Long> getMetadataAndEndOffsetOfMeasurementNode(
      MetadataIndexNode metadataIndex,
      String measurement,
      boolean exactSearch,
      LongConsumer ioSizeRecorder)
      throws IOException {
    if (MetadataIndexNodeType.INTERNAL_DEVICE.equals(metadataIndex.getNodeType())
        || MetadataIndexNodeType.LEAF_DEVICE.equals(metadataIndex.getNodeType())) {
      throw new IllegalArgumentException();
    }
    try {
      if (MetadataIndexNodeType.INTERNAL_MEASUREMENT.equals(metadataIndex.getNodeType())) {
        Pair<IMetadataIndexEntry, Long> childIndexEntry =
            metadataIndex.getChildIndexEntry(measurement, false);
        ByteBuffer buffer =
            readData(childIndexEntry.left.getOffset(), childIndexEntry.right, ioSizeRecorder);
        return getMetadataAndEndOffsetOfMeasurementNode(
            deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                buffer, deserializeConfig),
            measurement,
            exactSearch,
            ioSizeRecorder);
      } else {
        return metadataIndex.getChildIndexEntry(measurement, exactSearch);
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Exception e) {
      logger.error(Messages.get("log.read.sequence_reader_deserialize_metadata_error"), file);
      throw e;
    }
  }

  /**
   * read data from current position of the input, and deserialize it to a CHUNK_GROUP_FOOTER. <br>
   * This method is not threadsafe.
   *
   * @return a CHUNK_GROUP_FOOTER
   * @throws IOException io error
   */
  public ChunkGroupHeader readChunkGroupHeader() throws IOException {
    return ChunkGroupHeader.deserializeFrom(
        tsFileInput.wrapAsInputStream(), true, deserializeConfig.versionNumber);
  }

  /**
   * read data from current position of the input, and deserialize it to a CHUNK_GROUP_FOOTER.
   *
   * @param position the offset of the chunk group footer in the file
   * @param markerRead true if the offset does not contains the marker , otherwise false
   * @return a CHUNK_GROUP_FOOTER
   * @throws IOException io error
   */
  public ChunkGroupHeader readChunkGroupHeader(long position, boolean markerRead)
      throws IOException {
    return ChunkGroupHeader.deserializeFrom(
        tsFileInput, position, markerRead, deserializeConfig.versionNumber);
  }

  public void readPlanIndex() throws IOException {
    ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES);
    if (ReadWriteIOUtils.readAsPossible(tsFileInput, buffer) == 0) {
      throw new IOException(Messages.get("error.read.reach_end_of_file"));
    }
    buffer.flip();
    minPlanIndex = buffer.getLong();
    buffer.clear();
    if (ReadWriteIOUtils.readAsPossible(tsFileInput, buffer) == 0) {
      throw new IOException(Messages.get("error.read.reach_end_of_file"));
    }
    buffer.flip();
    maxPlanIndex = buffer.getLong();
  }

  /**
   * read data from current position of the input, and deserialize it to a CHUNK_HEADER. <br>
   * This method is not threadsafe.
   *
   * @return a CHUNK_HEADER
   * @throws IOException io error
   */
  public ChunkHeader readChunkHeader(byte chunkType) throws IOException {
    try {
      return ChunkHeader.deserializeFrom(tsFileInput.wrapAsInputStream(), chunkType);
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Throwable t) {
      logger.warn(
          Messages.get("log.read.sequence_reader_chunk_header_error"), t.getMessage(), file);
      throw t;
    }
  }

  /**
   * read the chunk's header.
   *
   * @param position the file offset of this chunk's header
   * @param ioSizeRecorder can be null
   */
  private ChunkHeader readChunkHeader(long position, LongConsumer ioSizeRecorder)
      throws IOException {
    try {
      return ChunkHeader.deserializeFrom(tsFileInput, position, ioSizeRecorder);
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Throwable t) {
      logger.warn(
          Messages.get("log.read.sequence_reader_chunk_header_error"), t.getMessage(), file);
      throw t;
    }
  }

  /**
   * notice, this function will modify channel's position.
   *
   * @param dataSize the size of chunkdata
   * @param position the offset of the chunk data
   * @return the pages of this chunk
   */
  public ByteBuffer readChunk(long position, int dataSize) throws IOException {
    return readChunk(position, dataSize, null);
  }

  /**
   * notice, this function will modify channel's position.
   *
   * @param dataSize the size of chunkdata
   * @param position the offset of the chunk data
   * @param ioSizeRecorder can be null
   * @return the pages of this chunk
   */
  public ByteBuffer readChunk(long position, int dataSize, LongConsumer ioSizeRecorder)
      throws IOException {
    try {
      return readData(position, dataSize, ioSizeRecorder);
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Throwable t) {
      logger.warn(Messages.get("log.read.sequence_reader_chunk_error"), t.getMessage(), file);
      throw t;
    }
  }

  /**
   * read memory chunk.
   *
   * @return -chunk
   */
  public Chunk readMemChunk(long offset) throws IOException {
    return readMemChunk(offset, null);
  }

  /**
   * @param ioSizeRecorder can be null
   */
  public Chunk readMemChunk(long offset, LongConsumer ioSizeRecorder) throws IOException {
    return readMemChunk(offset, ioSizeRecorder, QueryExecutionTelemetry.NONE);
  }

  /** Reads one query-selected chunk with explicitly scoped telemetry. */
  public Chunk readMemChunk(
      long offset, LongConsumer ioSizeRecorder, QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (queryTelemetry == null) {
      throw new IllegalArgumentException("queryTelemetry must be non-null");
    }
    queryTelemetry.recordChunkRead(file, offset);
    queryTelemetry.recordChunkSelection(1, 1);
    try {
      ChunkHeader header = readChunkHeader(offset, ioSizeRecorder);
      long chunkDataOffset = offset + header.getSerializedSize();
      ByteBuffer buffer = readChunk(chunkDataOffset, header.getDataSize(), ioSizeRecorder);
      queryTelemetry.recordBytesRead((long) header.getSerializedSize() + header.getDataSize());
      if (authenticatedSession != null) {
        buffer = openAuthenticatedChunkPages(header, buffer, chunkDataOffset, null, queryTelemetry);
        header = withDataSize(header, buffer.remaining());
      }
      return new Chunk(header, buffer, getEncryptParam(ioSizeRecorder));
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Throwable t) {
      logger.warn(Messages.get("log.read.sequence_reader_chunk_error"), t.getMessage(), file);
      throw t;
    }
  }

  /**
   * read memory chunk.
   *
   * @param metaData -given chunk meta data
   * @return -chunk
   */
  public Chunk readMemChunk(ChunkMetadata metaData) throws IOException {
    try {
      ChunkHeader header = readChunkHeader(metaData.getOffsetOfChunkHeader(), null);
      long chunkDataOffset = metaData.getOffsetOfChunkHeader() + header.getSerializedSize();
      ByteBuffer buffer = readChunk(chunkDataOffset, header.getDataSize());
      if (authenticatedSession != null) {
        buffer =
            openAuthenticatedChunkPages(header, buffer, chunkDataOffset, metaData.getStatistics());
        header = withDataSize(header, buffer.remaining());
      }
      return new Chunk(
          header,
          buffer,
          metaData.getDeleteIntervalList(),
          metaData.getStatistics(),
          getEncryptParam());
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Throwable t) {
      logger.warn(Messages.get("log.read.sequence_reader_chunk_error"), t.getMessage(), file);
      throw t;
    }
  }

  /**
   * read memory chunk.
   *
   * @param chunkCacheKey given key of chunk LRUCache
   * @return chunk
   */
  public Chunk readMemChunk(CachedChunkLoaderImpl.ChunkCacheKey chunkCacheKey) throws IOException {
    ChunkHeader header = readChunkHeader(chunkCacheKey.getOffsetOfChunkHeader(), null);
    long chunkDataOffset = chunkCacheKey.getOffsetOfChunkHeader() + header.getSerializedSize();
    ByteBuffer buffer = readChunk(chunkDataOffset, header.getDataSize());
    if (authenticatedSession != null) {
      buffer =
          openAuthenticatedChunkPages(
              header, buffer, chunkDataOffset, chunkCacheKey.getStatistics());
      header = withDataSize(header, buffer.remaining());
    }
    return new Chunk(
        header,
        buffer,
        chunkCacheKey.getDeleteIntervalList(),
        chunkCacheKey.getStatistics(),
        getEncryptParam());
  }

  /**
   * read the {@link CompressionType} and {@link TSEncoding} of a timeseries. This method will skip
   * the measurement id, and data type. This method will change the position of this reader.
   *
   * @param timeseriesMetadata timeseries' metadata
   * @return a pair of {@link CompressionType} and {@link TSEncoding} of given timeseries.
   */
  public Pair<CompressionType, TSEncoding> readTimeseriesCompressionTypeAndEncoding(
      TimeseriesMetadata timeseriesMetadata) throws IOException {

    String measurementId = timeseriesMetadata.getMeasurementId();
    int measurementIdLength = measurementId.getBytes(TSFileConfig.STRING_CHARSET).length;
    position(
        timeseriesMetadata.getChunkMetadataList().get(0).getOffsetOfChunkHeader()
            + Byte.BYTES // chunkType
            + ReadWriteForEncodingUtils.varIntSize(measurementIdLength) // measurementID length
            + measurementIdLength); // measurementID
    return ChunkHeader.deserializeCompressionTypeAndEncoding(tsFileInput.wrapAsInputStream());
  }

  /** Get measurement schema by chunkMetadatas. */
  public MeasurementSchema getMeasurementSchema(List<IChunkMetadata> chunkMetadataList)
      throws IOException {
    if (chunkMetadataList.isEmpty()) {
      return null;
    }
    IChunkMetadata lastChunkMetadata = chunkMetadataList.get(chunkMetadataList.size() - 1);
    ChunkHeader header = readChunkHeader(lastChunkMetadata.getOffsetOfChunkHeader(), null);
    return new MeasurementSchema(
        lastChunkMetadata.getMeasurementUid(),
        header.getDataType(),
        header.getEncodingType(),
        header.getCompressionType());
  }

  /**
   * not thread safe.
   *
   * @param type given tsfile data type
   */
  public PageHeader readPageHeader(TSDataType type, boolean hasStatistic) throws IOException {
    try {
      long headerOffset = tsFileInput.position();
      PageHeader header =
          PageHeader.deserializeFrom(tsFileInput.wrapAsInputStream(), type, hasStatistic);
      long bodyOffset = tsFileInput.position();
      if (authenticatedSession != null) {
        lastPageHeaderOffset = bodyOffset;
        lastExactPageHeader = readExact(headerOffset, Math.toIntExact(bodyOffset - headerOffset));
      }
      return header;
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Throwable t) {
      logger.warn(Messages.get("log.read.sequence_reader_page_header_error"), t.getMessage(), file);
      throw t;
    }
  }

  public long position() throws IOException {
    return tsFileInput.position();
  }

  public void position(long offset) throws IOException {
    tsFileInput.position(offset);
  }

  public void skipPageData(PageHeader header) throws IOException {
    tsFileInput.position(tsFileInput.position() + header.getCompressedSize());
  }

  public ByteBuffer readCompressedPage(PageHeader header) throws IOException {
    long bodyOffset = tsFileInput.position();
    ByteBuffer stored = readData(-1, header.getCompressedSize());
    if (authenticatedSession == null || header.getUncompressedSize() == 0) {
      return stored;
    }
    if (bodyOffset != lastPageHeaderOffset || lastExactPageHeader == null) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
    FileManifestV1.PageRecord page = authenticatedPageAt(bodyOffset);
    return authenticatedSession.openPage(
        stored, page.getPageIdentity(), bodyOffset, lastExactPageHeader.asReadOnlyBuffer());
  }

  public ByteBuffer readPage(PageHeader header, CompressionType type) throws IOException {
    ByteBuffer buffer = readCompressedPage(header);
    IDecryptor decryptor = IDecryptor.getDecryptor(getEncryptParam());
    if (header.getUncompressedSize() == 0) {
      return buffer;
    }
    ByteBuffer finalBuffer = decrypt(decryptor, buffer);
    finalBuffer = uncompress(type, finalBuffer, header.getUncompressedSize());
    return finalBuffer;
  }

  private static ByteBuffer decrypt(IDecryptor decryptor, ByteBuffer buffer) {
    return PageDataCrypto.decrypt(buffer, decryptor);
  }

  private ByteBuffer openAuthenticatedChunkPages(
      ChunkHeader chunkHeader,
      ByteBuffer storedChunk,
      long chunkDataOffset,
      Statistics<? extends Serializable> chunkStatistics)
      throws IOException {
    return openAuthenticatedChunkPages(
        chunkHeader, storedChunk, chunkDataOffset, chunkStatistics, QueryExecutionTelemetry.NONE);
  }

  private ByteBuffer openAuthenticatedChunkPages(
      ChunkHeader chunkHeader,
      ByteBuffer storedChunk,
      long chunkDataOffset,
      Statistics<? extends Serializable> chunkStatistics,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    ByteBuffer input = storedChunk.slice();
    PublicBAOS output = new PublicBAOS();
    if (!input.hasRemaining()) {
      // An aligned value chunk whose entire value column is null has authenticated metadata but no
      // page body. Accept only that exact zero-statistics shape; a non-empty logical chunk may not
      // be downgraded to an unauthenticated empty body.
      if (chunkHeader.getDataSize() == 0
          && chunkStatistics != null
          && chunkStatistics.getCount() == 0) {
        return ByteBuffer.allocate(0);
      }
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    boolean singlePage =
        ((byte) (chunkHeader.getChunkType() & 0x3F)) == MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER;
    int pageCount = 0;
    while (input.hasRemaining()) {
      int headerStart = input.position();
      PageHeader pageHeader =
          singlePage
              ? PageHeader.deserializeFrom(input, chunkStatistics)
              : PageHeader.deserializeFrom(input, chunkHeader.getDataType());
      int headerEnd = input.position();
      if (pageHeader.getUncompressedSize() == 0) {
        ReadWriteForEncodingUtils.writeUnsignedVarInt(0, output);
        pageCount++;
        continue;
      }
      if (pageHeader.getCompressedSize() <= 0
          || pageHeader.getCompressedSize() > input.remaining()) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      long bodyOffset = Math.addExact(chunkDataOffset, headerEnd);
      ByteBuffer container = input.slice();
      container.limit(pageHeader.getCompressedSize());
      input.position(input.position() + pageHeader.getCompressedSize());
      queryTelemetry.recordCryptoUnitSelection(1, 1);
      ByteBuffer exactHeader = storedChunk.duplicate();
      exactHeader.position(headerStart).limit(headerEnd);
      exactHeader = exactHeader.slice().asReadOnlyBuffer();
      long indexStartNanos = System.nanoTime();
      FileManifestV1.PageRecord page = authenticatedPageAt(bodyOffset);
      queryTelemetry.recordAuthenticatedIndexLookup(System.nanoTime() - indexStartNanos);
      ByteBuffer legacyCompressed =
          authenticatedSession.openPage(
              container, page.getPageIdentity(), bodyOffset, exactHeader, queryTelemetry);
      ReadWriteForEncodingUtils.writeUnsignedVarInt(pageHeader.getUncompressedSize(), output);
      ReadWriteForEncodingUtils.writeUnsignedVarInt(legacyCompressed.remaining(), output);
      if (!singlePage) {
        pageHeader.getStatistics().serialize(output);
      }
      byte[] legacyBytes = new byte[legacyCompressed.remaining()];
      legacyCompressed.get(legacyBytes);
      output.write(legacyBytes, 0, legacyBytes.length);
      pageCount++;
    }
    if ((singlePage && pageCount != 1) || pageCount == 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    // Existing chunk readers use ByteBuffer.array(); preserve that contract after authenticated
    // pages have been verified and reassembled.
    return ByteBuffer.wrap(output.toByteArray());
  }

  private StoredAuthenticatedChunk readStoredAuthenticatedChunk(ChunkMetadata metadata)
      throws IOException {
    ChunkHeader header = readChunkHeader(metadata.getOffsetOfChunkHeader(), null);
    long chunkDataOffset = metadata.getOffsetOfChunkHeader() + header.getSerializedSize();
    ByteBuffer input = readChunk(chunkDataOffset, header.getDataSize()).slice();
    if (!input.hasRemaining()
        && header.getDataSize() == 0
        && metadata.getStatistics() != null
        && metadata.getStatistics().getCount() == 0) {
      // Match openAuthenticatedChunkPages: a fully-null aligned value column has authenticated
      // chunk metadata but no page body, hence contributes no nonce-bearing page to the audit.
      return new StoredAuthenticatedChunk(header, Collections.emptyList());
    }
    boolean singlePage =
        ((byte) (header.getChunkType() & 0x3F)) == MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER;
    List<StoredAuthenticatedPage> pages = new ArrayList<>();
    while (input.hasRemaining()) {
      int headerStart = input.position();
      PageHeader pageHeader =
          singlePage
              ? PageHeader.deserializeFrom(input, metadata.getStatistics())
              : PageHeader.deserializeFrom(input, header.getDataType());
      int headerEnd = input.position();
      ByteBuffer exactHeader = input.duplicate();
      exactHeader.position(headerStart).limit(headerEnd);
      exactHeader = exactHeader.slice().asReadOnlyBuffer();
      if (pageHeader.getUncompressedSize() == 0) {
        pages.add(new StoredAuthenticatedPage(null, -1, exactHeader, null));
        continue;
      }
      if (pageHeader.getCompressedSize() <= 0
          || pageHeader.getCompressedSize() > input.remaining()) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      long bodyOffset = Math.addExact(chunkDataOffset, headerEnd);
      ByteBuffer container = input.slice();
      container.limit(pageHeader.getCompressedSize());
      input.position(input.position() + pageHeader.getCompressedSize());
      FileManifestV1.PageRecord manifestPage = authenticatedPageAt(bodyOffset);
      pages.add(
          new StoredAuthenticatedPage(
              container.asReadOnlyBuffer(), bodyOffset, exactHeader, manifestPage));
    }
    if (pages.isEmpty() || (singlePage && pages.size() != 1)) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return new StoredAuthenticatedChunk(header, pages);
  }

  /**
   * Resolves pages from the authenticated manifest before reading page bodies. Only matching body
   * ranges and their exact committed headers are issued to the underlying input.
   */
  StoredAuthenticatedChunk readStoredAuthenticatedChunk(
      ChunkMetadata metadata, java.util.function.Predicate<FileManifestV1.PageRecord> pageSelector)
      throws IOException {
    return authenticatedSelectivePageSource().selectChunkPages(metadata, pageSelector);
  }

  StoredAuthenticatedChunk readStoredAuthenticatedChunk(
      ChunkMetadata metadata,
      java.util.function.Predicate<FileManifestV1.PageRecord> pageSelector,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    return authenticatedSelectivePageSource()
        .selectChunkPages(metadata, pageSelector, queryTelemetry);
  }

  AuthenticatedPageQueryExecutor.QueryResult queryAuthenticatedPageSelective(
      StoredAuthenticatedPage page,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType)
      throws IOException {
    return queryAuthenticatedPageSelective(
        page, intent, adapter, dataType, QueryExecutionTelemetry.NONE);
  }

  AuthenticatedPageQueryExecutor.QueryResult queryAuthenticatedPageSelective(
      StoredAuthenticatedPage page,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    try (AuthenticatedTsFileReaderSession.SelectivePage opened =
        openAuthenticatedPageSelective(page, queryTelemetry)) {
      return opened.query(intent, adapter, dataType);
    }
  }

  AuthenticatedTsFileReaderSession.SelectivePage openAuthenticatedPageSelective(
      StoredAuthenticatedPage page) throws IOException {
    return openAuthenticatedPageSelective(page, QueryExecutionTelemetry.NONE);
  }

  AuthenticatedTsFileReaderSession.SelectivePage openAuthenticatedPageSelective(
      StoredAuthenticatedPage page, QueryExecutionTelemetry queryTelemetry) throws IOException {
    AuthenticatedTsFileReaderSession.SelectivePage opened =
        authenticatedSelectivePageSource().open(page, queryTelemetry);
    AuthenticatedQueryExecutionReport.StorageLayout layout =
        opened.isWholePage()
            ? AuthenticatedQueryExecutionReport.StorageLayout.PAGE_PRESERVING
            : AuthenticatedQueryExecutionReport.StorageLayout.SEGMENTED_SELECTIVE;
    authenticatedReadLayout =
        authenticatedReadLayout == null || authenticatedReadLayout == layout
            ? layout
            : AuthenticatedQueryExecutionReport.StorageLayout.MIXED;
    return opened;
  }

  private AuthenticatedSelectivePageSource authenticatedSelectivePageSource() {
    if (authenticatedSelectivePageSource == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    return authenticatedSelectivePageSource;
  }

  static final class StoredAuthenticatedChunk {
    final ChunkHeader header;
    final List<StoredAuthenticatedPage> pages;
    final Map<Integer, StoredAuthenticatedPage> pagesByOrdinal;

    StoredAuthenticatedChunk(ChunkHeader header, List<StoredAuthenticatedPage> pages) {
      this.header = header;
      this.pages = pages;
      Map<Integer, StoredAuthenticatedPage> indexed = new HashMap<>();
      for (StoredAuthenticatedPage page : pages) {
        if (page.manifestPage != null
            && indexed.put(page.manifestPage.getPageIdentity().getPageOrdinal(), page) != null) {
          throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
        }
      }
      pagesByOrdinal = Collections.unmodifiableMap(indexed);
    }
  }

  static final class StoredAuthenticatedPage {
    final ByteBuffer container;
    final long bodyOffset;
    final ByteBuffer exactHeader;
    final FileManifestV1.PageRecord manifestPage;
    final long headerSearchStart;

    StoredAuthenticatedPage(
        ByteBuffer container,
        long bodyOffset,
        ByteBuffer exactHeader,
        FileManifestV1.PageRecord manifestPage) {
      this(container, bodyOffset, exactHeader, manifestPage, -1);
    }

    StoredAuthenticatedPage(
        ByteBuffer container,
        long bodyOffset,
        ByteBuffer exactHeader,
        FileManifestV1.PageRecord manifestPage,
        long headerSearchStart) {
      this.container = container;
      this.bodyOffset = bodyOffset;
      this.exactHeader = exactHeader;
      this.manifestPage = manifestPage;
      this.headerSearchStart = headerSearchStart;
    }
  }

  private FileManifestV1.PageRecord authenticatedPageAt(long bodyOffset) {
    return authenticatedSelectivePageSource().authenticatedPageAt(bodyOffset);
  }

  private static ChunkHeader withDataSize(ChunkHeader source, int dataSize) {
    return new ChunkHeader(
        source.getChunkType(),
        source.getMeasurementID(),
        dataSize,
        source.getDataType(),
        source.getCompressionType(),
        source.getEncodingType());
  }

  private static ByteBuffer uncompress(
      CompressionType compressionType, ByteBuffer buffer, int uncompressedSize) throws IOException {
    if (compressionType == CompressionType.UNCOMPRESSED) {
      return buffer;
    }
    IUnCompressor unCompressor = IUnCompressor.getUnCompressor(compressionType);
    ByteBuffer uncompressedBuffer = ByteBuffer.allocate(uncompressedSize);
    try {
      unCompressor.uncompress(
          buffer.array(),
          buffer.arrayOffset() + buffer.position(),
          buffer.remaining(),
          uncompressedBuffer.array(),
          0);
    } catch (Exception e) {
      throw new IOException(
          Messages.format(
              "error.read.uncompress_error", uncompressedSize, buffer.remaining(), e.getMessage()),
          e);
    }

    return uncompressedBuffer;
  }

  /**
   * read one byte from the input. <br>
   * this method is not thread safe
   */
  public byte readMarker() throws IOException {
    markerBuffer.clear();
    if (ReadWriteIOUtils.readAsPossible(tsFileInput, markerBuffer) == 0) {
      throw new IOException(Messages.get("error.read.reach_end_of_file"));
    }
    markerBuffer.flip();
    return markerBuffer.get();
  }

  @Override
  public void close() throws IOException {
    if (resourceLogger.isDebugEnabled()) {
      resourceLogger.debug("{} reader is closed.", file);
    }
    try {
      this.tsFileInput.close();
    } finally {
      if (authenticatedSession != null) {
        authenticatedSession.close();
      }
    }
  }

  public String getFileName() {
    return this.file;
  }

  public long fileSize() throws IOException {
    return tsFileInput.size();
  }

  /**
   * read data from tsFileInput, from the current position (if position = -1), or the given
   * position. <br>
   * if position = -1, the tsFileInput's position will be changed to the current position + real
   * data size that been read. Other wise, the tsFileInput's position is not changed.
   *
   * @param position the start position of data in the tsFileInput, or the current position if
   *     position = -1
   * @param totalSize the size of data that want to read
   * @return data that been read.
   */
  protected final ByteBuffer readData(long position, int totalSize) throws IOException {
    return readData(position, totalSize, null);
  }

  /**
   * read data from tsFileInput, from the current position (if position = -1), or the given
   * position. <br>
   * if position = -1, the tsFileInput's position will be changed to the current position + real
   * data size that been read. Other wise, the tsFileInput's position is not changed.
   *
   * @param position the start position of data in the tsFileInput, or the current position if
   *     position = -1
   * @param totalSize the size of data that want to read
   * @param ioSizeRecorder can be null
   * @return data that been read.
   */
  protected ByteBuffer readData(long position, int totalSize, LongConsumer ioSizeRecorder)
      throws IOException {
    if (tsFileInput instanceof AuthenticatedMetadataInput) {
      long start = position < 0 ? tsFileInput.position() : position;
      ByteBuffer verified =
          ((AuthenticatedMetadataInput) tsFileInput).metadataSlice(start, totalSize);
      if (verified != null) {
        if (position < 0) {
          tsFileInput.position(start + totalSize);
        }
        return verified;
      }
    }
    if (ioSizeRecorder != null) {
      ioSizeRecorder.accept(totalSize);
    }
    int allocateSize = Math.min(MAX_READ_BUFFER_SIZE, totalSize);
    int allocateNum = (int) Math.ceil((double) totalSize / allocateSize);
    ByteBuffer buffer = ByteBuffer.allocate(totalSize);
    int bufferLimit = 0;
    for (int i = 0; i < allocateNum; i++) {
      if (i == allocateNum - 1) {
        allocateSize = totalSize - allocateSize * (allocateNum - 1);
      }
      bufferLimit += allocateSize;
      buffer.limit(bufferLimit);
      if (position < 0) {
        if (ReadWriteIOUtils.readAsPossible(tsFileInput, buffer) != allocateSize) {
          throw new IOException(Messages.get("error.read.reach_end_of_data"));
        }
      } else {
        long actualReadSize =
            ReadWriteIOUtils.readAsPossible(tsFileInput, buffer, position, allocateSize);
        if (actualReadSize != allocateSize) {
          throw new IOException(
              Messages.format(
                  "error.read.reach_end_of_data_detail", allocateSize, actualReadSize, position));
        }
        position += allocateSize;
      }
    }
    buffer.flip();
    return buffer;
  }

  /**
   * read data from tsFileInput, from the current position (if position = -1), or the given
   * position.
   *
   * @param start the start position of data in the tsFileInput, or the current position if position
   *     = -1
   * @param end the end position of data that want to read
   * @return data that been read.
   */
  protected final ByteBuffer readData(long start, long end) throws IOException {
    return readData(start, end, null);
  }

  /**
   * read data from tsFileInput, from the current position (if position = -1), or the given
   * position.
   *
   * @param start the start position of data in the tsFileInput, or the current position if position
   *     = -1
   * @param end the end position of data that want to read
   * @param ioSizeRecorder can be null
   * @return data that been read.
   */
  protected final ByteBuffer readData(long start, long end, LongConsumer ioSizeRecorder)
      throws IOException {
    try {
      return readData(start, (int) (end - start), ioSizeRecorder);
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Throwable t) {
      logger.warn(Messages.get("log.read.sequence_reader_data_error"), t.getMessage(), file);
      throw t;
    }
  }

  /** notice, the target bytebuffer are not flipped. */
  public int readRaw(long position, int length, ByteBuffer target) throws IOException {
    return ReadWriteIOUtils.readAsPossible(tsFileInput, target, position, length);
  }

  /**
   * Self Check the file and return the position before where the data is safe.
   *
   * @param schema the schema on each time series in the file
   * @param chunkGroupMetadataList ChunkGroupMetadata List
   * @param fastFinish if true and the file is complete, then newSchema and chunkGroupMetadataList
   *     parameter will be not modified.
   * @return the position of the file that is fine. All data after the position in the file should
   *     be truncated.
   */
  @SuppressWarnings("squid:S3776") // Suppress high Cognitive Complexity warning
  public long selfCheck(
      Schema schema, List<ChunkGroupMetadata> chunkGroupMetadataList, boolean fastFinish)
      throws IOException {
    File checkFile = FSFactoryProducer.getFSFactory().getFile(this.file);
    long fileSize;
    if (!checkFile.exists()) {
      return TsFileCheckStatus.FILE_NOT_FOUND;
    } else {
      fileSize = checkFile.length();
    }
    ChunkMetadata currentChunk;
    String measurementID;
    TSDataType dataType;
    long fileOffsetOfChunk;

    // ChunkMetadata of current ChunkGroup
    List<ChunkMetadata> chunkMetadataList = new ArrayList<>();

    int headerLength = TSFileConfig.MAGIC_STRING.getBytes().length + Byte.BYTES;
    if (fileSize < headerLength) {
      return TsFileCheckStatus.INCOMPATIBLE_FILE;
    }
    if (!TSFileConfig.MAGIC_STRING.equals(readHeadMagic())) {
      return TsFileCheckStatus.INCOMPATIBLE_FILE;
    }
    fileVersion = readVersionNumber();
    checkFileVersion();

    tsFileInput.position(dataStartOffset);
    boolean isComplete = isComplete();
    if (fileSize == dataStartOffset) {
      return dataStartOffset;
    } else if (isComplete) {
      loadMetadataSize();
      if (fastFinish) {
        return TsFileCheckStatus.COMPLETE_FILE;
      }
    }
    // if not a complete file, we will recover it...
    long truncatedSize = dataStartOffset;
    byte marker;
    List<long[]> timeBatch = new ArrayList<>();
    IDeviceID lastDeviceId = null;
    List<IMeasurementSchema> measurementSchemaList = new ArrayList<>();
    Map<String, Integer> valueColumn2TimeBatchIndex = new HashMap<>();
    try {
      while ((marker = this.readMarker()) != MetaMarker.SEPARATOR) {
        switch (marker) {
          case MetaMarker.CHUNK_HEADER:
          case MetaMarker.TIME_CHUNK_HEADER:
          case MetaMarker.VALUE_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_TIME_CHUNK_HEADER:
          case MetaMarker.ONLY_ONE_PAGE_VALUE_CHUNK_HEADER:
            fileOffsetOfChunk = this.position() - 1;
            // if there is something wrong with a chunk, we will drop the whole ChunkGroup
            // as different chunks may be created by the same insertions(sqls), and partial
            // insertion is not tolerable
            ChunkHeader chunkHeader = this.readChunkHeader(marker);
            measurementID = chunkHeader.getMeasurementID();
            IMeasurementSchema measurementSchema =
                new MeasurementSchema(
                    measurementID,
                    chunkHeader.getDataType(),
                    chunkHeader.getEncodingType(),
                    chunkHeader.getCompressionType());
            measurementSchemaList.add(measurementSchema);
            dataType = chunkHeader.getDataType();

            Statistics<? extends Serializable> chunkStatistics =
                Statistics.getStatsByType(dataType);
            int dataSize = chunkHeader.getDataSize();

            if (dataSize > 0) {
              if (marker == MetaMarker.TIME_CHUNK_HEADER) {
                timeBatch.add(null);
              }
              if (((byte) (chunkHeader.getChunkType() & 0x3F))
                  == MetaMarker
                      .CHUNK_HEADER) { // more than one page, we could use page statistics to
                if (marker == MetaMarker.VALUE_CHUNK_HEADER) {
                  int timeBatchIndex =
                      valueColumn2TimeBatchIndex.getOrDefault(chunkHeader.getMeasurementID(), 0);
                  valueColumn2TimeBatchIndex.put(
                      chunkHeader.getMeasurementID(), timeBatchIndex + 1);
                }
                // generate chunk statistic
                while (dataSize > 0) {
                  // a new Page
                  PageHeader pageHeader = this.readPageHeader(chunkHeader.getDataType(), true);
                  if (pageHeader.getUncompressedSize() != 0) {
                    // not empty page
                    chunkStatistics.mergeStatistics(pageHeader.getStatistics());
                  }
                  this.skipPageData(pageHeader);
                  dataSize -= pageHeader.getSerializedPageSize();
                  chunkHeader.increasePageNums(1);
                }
              } else { // only one page without statistic, we need to iterate each point to generate
                // chunk statistic
                PageHeader pageHeader = this.readPageHeader(chunkHeader.getDataType(), false);
                Decoder valueDecoder =
                    Decoder.getDecoderByType(
                        chunkHeader.getEncodingType(), chunkHeader.getDataType());
                ByteBuffer pageData = readPage(pageHeader, chunkHeader.getCompressionType());
                TSEncoding configuredTimeEncoding =
                    TSEncoding.valueOf(TSFileDescriptor.getInstance().getConfig().getTimeEncoder());
                boolean isTimeColumn =
                    (chunkHeader.getChunkType() & TsFileConstant.TIME_COLUMN_MASK)
                        == TsFileConstant.TIME_COLUMN_MASK;
                TSEncoding selectedTimeEncoding =
                    isTimeColumn ? chunkHeader.getEncodingType() : configuredTimeEncoding;
                Decoder timeDecoder =
                    Decoder.getDecoderByType(selectedTimeEncoding, TSDataType.INT64);

                if ((chunkHeader.getChunkType() & TsFileConstant.TIME_COLUMN_MASK)
                    == TsFileConstant.TIME_COLUMN_MASK) { // Time Chunk with only one page

                  TimePageReader timePageReader =
                      new TimePageReader(pageHeader, pageData, timeDecoder);
                  long[] currentTimeBatch = timePageReader.getNextTimeBatch();
                  timeBatch.add(currentTimeBatch);
                  for (long currentTime : currentTimeBatch) {
                    chunkStatistics.update(currentTime);
                  }
                } else if ((chunkHeader.getChunkType() & TsFileConstant.VALUE_COLUMN_MASK)
                    == TsFileConstant.VALUE_COLUMN_MASK) { // Value Chunk with only one page

                  ValuePageReader valuePageReader =
                      new ValuePageReader(
                          pageHeader, pageData, chunkHeader.getDataType(), valueDecoder);
                  int timeBatchIndex =
                      valueColumn2TimeBatchIndex.getOrDefault(chunkHeader.getMeasurementID(), 0);
                  valueColumn2TimeBatchIndex.put(
                      chunkHeader.getMeasurementID(), timeBatchIndex + 1);
                  TsPrimitiveType[] valueBatch =
                      valuePageReader.nextValueBatch(timeBatch.get(timeBatchIndex));

                  if (valueBatch != null && valueBatch.length != 0) {
                    for (int i = 0; i < valueBatch.length; i++) {
                      TsPrimitiveType value = valueBatch[i];
                      if (value == null) {
                        continue;
                      }
                      long timeStamp = timeBatch.get(timeBatchIndex)[i];
                      switch (dataType) {
                        case INT32:
                        case DATE:
                          chunkStatistics.update(timeStamp, value.getInt());
                          break;
                        case INT64:
                        case TIMESTAMP:
                          chunkStatistics.update(timeStamp, value.getLong());
                          break;
                        case FLOAT:
                          chunkStatistics.update(timeStamp, value.getFloat());
                          break;
                        case DOUBLE:
                          chunkStatistics.update(timeStamp, value.getDouble());
                          break;
                        case BOOLEAN:
                          chunkStatistics.update(timeStamp, value.getBoolean());
                          break;
                        case TEXT:
                        case BLOB:
                        case STRING:
                        case OBJECT:
                          chunkStatistics.update(timeStamp, value.getBinary());
                          break;
                        default:
                          throw new IOException(
                              Messages.format("error.read.unexpected_type", dataType));
                      }
                    }
                  }

                } else { // NonAligned Chunk with only one page
                  PageReader reader =
                      new PageReader(
                          pageHeader,
                          pageData,
                          chunkHeader.getDataType(),
                          valueDecoder,
                          timeDecoder);
                  BatchData batchData = reader.getAllSatisfiedPageData();
                  while (batchData.hasCurrent()) {
                    switch (dataType) {
                      case INT32:
                      case DATE:
                        chunkStatistics.update(batchData.currentTime(), batchData.getInt());
                        break;
                      case INT64:
                      case TIMESTAMP:
                        chunkStatistics.update(batchData.currentTime(), batchData.getLong());
                        break;
                      case FLOAT:
                        chunkStatistics.update(batchData.currentTime(), batchData.getFloat());
                        break;
                      case DOUBLE:
                        chunkStatistics.update(batchData.currentTime(), batchData.getDouble());
                        break;
                      case BOOLEAN:
                        chunkStatistics.update(batchData.currentTime(), batchData.getBoolean());
                        break;
                      case TEXT:
                      case BLOB:
                      case STRING:
                      case OBJECT:
                        chunkStatistics.update(batchData.currentTime(), batchData.getBinary());
                        break;
                      default:
                        throw new IOException(
                            Messages.format("error.read.unexpected_type", dataType));
                    }
                    batchData.next();
                  }
                }
                chunkHeader.increasePageNums(1);
              }
            } else if (marker == MetaMarker.ONLY_ONE_PAGE_VALUE_CHUNK_HEADER
                || marker == MetaMarker.VALUE_CHUNK_HEADER) {
              int timeBatchIndex =
                  valueColumn2TimeBatchIndex.getOrDefault(chunkHeader.getMeasurementID(), 0);
              valueColumn2TimeBatchIndex.put(chunkHeader.getMeasurementID(), timeBatchIndex + 1);
            }
            currentChunk =
                new ChunkMetadata(
                    measurementID,
                    dataType,
                    chunkHeader.getEncodingType(),
                    chunkHeader.getCompressionType(),
                    fileOffsetOfChunk,
                    chunkStatistics);
            chunkMetadataList.add(currentChunk);
            break;
          case MetaMarker.CHUNK_GROUP_HEADER:
            // if there is something wrong with the ChunkGroup Header, we will drop this ChunkGroup
            // because we can not guarantee the correctness of the deviceId.
            truncatedSize = this.position() - 1;
            if (lastDeviceId != null) {
              // schema of last chunk group
              if (schema != null) {
                for (IMeasurementSchema tsSchema : measurementSchemaList) {
                  schema.registerTimeseries(lastDeviceId, tsSchema);
                }
              }
              measurementSchemaList = new ArrayList<>();
              // last chunk group Metadata
              chunkGroupMetadataList.add(new ChunkGroupMetadata(lastDeviceId, chunkMetadataList));
            }
            // this is a chunk group
            chunkMetadataList = new ArrayList<>();
            ChunkGroupHeader chunkGroupHeader = this.readChunkGroupHeader();
            lastDeviceId = chunkGroupHeader.getDeviceID();
            timeBatch.clear();
            valueColumn2TimeBatchIndex.clear();
            break;
          case MetaMarker.OPERATION_INDEX_RANGE:
            truncatedSize = this.position() - 1;
            if (lastDeviceId != null) {
              // schema of last chunk group
              if (schema != null) {
                for (IMeasurementSchema tsSchema : measurementSchemaList) {
                  schema.registerTimeseries(lastDeviceId, tsSchema);
                }
              }
              measurementSchemaList = new ArrayList<>();
              // last chunk group Metadata
              chunkGroupMetadataList.add(new ChunkGroupMetadata(lastDeviceId, chunkMetadataList));
              lastDeviceId = null;
            }
            readPlanIndex();
            truncatedSize = this.position();
            break;
          default:
            // the disk file is corrupted, using this file may be dangerous
            throw new IOException(Messages.format("error.read.unexpected_marker", marker));
        }
      }
      // now we read the tail of the data section, so we are sure that the last
      // ChunkGroupFooter is complete.
      if (lastDeviceId != null) {
        // schema of last chunk group
        if (schema != null) {
          for (IMeasurementSchema tsSchema : measurementSchemaList) {
            schema.registerTimeseries(lastDeviceId, tsSchema);
          }
        }
        // last chunk group Metadata
        chunkGroupMetadataList.add(new ChunkGroupMetadata(lastDeviceId, chunkMetadataList));
      }
      if (isComplete) {
        truncatedSize = TsFileCheckStatus.COMPLETE_FILE;
      } else {
        truncatedSize = this.position() - 1;
      }
    } catch (Exception e) {
      logger.warn(
          Messages.get("log.read.sequence_reader_self_check_warn"),
          file,
          this.position(),
          e.getMessage());
    }

    for (ChunkGroupMetadata chunkGroupMetadata : chunkGroupMetadataList) {
      schema.updateTableSchema(chunkGroupMetadata);
    }
    // Despite the completeness of the data section, we will discard current FileMetadata
    // so that we can continue to write data into this tsfile.
    return truncatedSize;
  }

  /**
   * Self Check the file and return whether the file is safe.
   *
   * @param filename the path of file
   * @param fastFinish if true, the method will only check the format of head (Magic String TsFile,
   *     Version Number) and tail (Magic String TsFile) of TsFile.
   * @return the status of TsFile
   */
  public long selfCheckWithInfo(
      String filename,
      boolean fastFinish,
      Map<Long, Pair<Path, TimeseriesMetadata>> timeseriesMetadataMap)
      throws IOException, TsFileStatisticsMistakesException {
    String message = " exists statistics mistakes at position ";
    File checkFile = FSFactoryProducer.getFSFactory().getFile(filename);
    if (!checkFile.exists()) {
      return TsFileCheckStatus.FILE_NOT_FOUND;
    }
    long fileSize = checkFile.length();
    logger.info(Messages.get("log.read.sequence_reader_file_length"), fileSize);

    int headerLength = TSFileConfig.MAGIC_STRING.getBytes().length + Byte.BYTES;
    if (fileSize < headerLength) {
      return TsFileCheckStatus.INCOMPATIBLE_FILE;
    }
    try {
      if (!TSFileConfig.MAGIC_STRING.equals(readHeadMagic())
          || (readVersionNumber() != TSFileConfig.VERSION_NUMBER
              && readVersionNumber() != TSFileConfig.VERSION_NUMBER_V5)) {
        return TsFileCheckStatus.INCOMPATIBLE_FILE;
      }
      tsFileInput.position(dataStartOffset);
      if (isComplete()) {
        loadMetadataSize();
        if (fastFinish) {
          return TsFileCheckStatus.COMPLETE_FILE;
        }
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (IOException e) {
      logger.error(Messages.get("log.read.sequence_reader_fast_check_error"));
      throw e;
    }
    for (Map.Entry<Long, Pair<Path, TimeseriesMetadata>> entry : timeseriesMetadataMap.entrySet()) {
      TimeseriesMetadata timeseriesMetadata = entry.getValue().right;
      TSDataType dataType = timeseriesMetadata.getTsDataType();
      Statistics<? extends Serializable> timeseriesMetadataSta = timeseriesMetadata.getStatistics();
      Statistics<? extends Serializable> chunkMetadatasSta = Statistics.getStatsByType(dataType);
      for (IChunkMetadata chunkMetadata : getChunkMetadataList(entry.getValue().left)) {
        long tscheckStatus = TsFileCheckStatus.COMPLETE_FILE;
        try {
          tscheckStatus = checkChunkAndPagesStatistics(chunkMetadata);
        } catch (StopReadTsFileByInterruptException e) {
          throw e;
        } catch (IOException e) {
          logger.error(Messages.get("log.read.sequence_reader_stats_check_error"));
          throw e;
        }
        if (tscheckStatus == TsFileCheckStatus.FILE_EXISTS_MISTAKES) {
          throw new TsFileStatisticsMistakesException(
              Messages.format(
                  "error.read.stats_mistakes_chunk", chunkMetadata.getOffsetOfChunkHeader()));
        }
        chunkMetadatasSta.mergeStatistics(chunkMetadata.getStatistics());
      }
      if (!timeseriesMetadataSta.equals(chunkMetadatasSta)) {
        long timeseriesMetadataPos = entry.getKey();
        throw new TsFileStatisticsMistakesException(
            Messages.format("error.read.stats_mistakes_tsm", timeseriesMetadataPos));
      }
    }
    return TsFileCheckStatus.COMPLETE_FILE;
  }

  public long checkChunkAndPagesStatistics(IChunkMetadata chunkMetadata) throws IOException {
    long offsetOfChunkHeader = chunkMetadata.getOffsetOfChunkHeader();
    tsFileInput.position(offsetOfChunkHeader);
    byte marker = this.readMarker();
    ChunkHeader chunkHeader = this.readChunkHeader(marker);
    TSDataType dataType = chunkHeader.getDataType();
    Statistics<? extends Serializable> chunkStatistics = Statistics.getStatsByType(dataType);
    int dataSize = chunkHeader.getDataSize();
    if (((byte) (chunkHeader.getChunkType() & 0x3F)) == MetaMarker.CHUNK_HEADER) {
      while (dataSize > 0) {
        // a new Page
        PageHeader pageHeader = this.readPageHeader(chunkHeader.getDataType(), true);
        chunkStatistics.mergeStatistics(pageHeader.getStatistics());
        this.skipPageData(pageHeader);
        dataSize -= pageHeader.getSerializedPageSize();
        chunkHeader.increasePageNums(1);
      }
    } else {
      // only one page without statistic, we need to iterate each point to generate
      // statistic
      PageHeader pageHeader = this.readPageHeader(chunkHeader.getDataType(), false);
      Decoder valueDecoder =
          Decoder.getDecoderByType(chunkHeader.getEncodingType(), chunkHeader.getDataType());
      ByteBuffer pageData = readPage(pageHeader, chunkHeader.getCompressionType());
      Decoder timeDecoder =
          Decoder.getDecoderByType(
              TSEncoding.valueOf(TSFileDescriptor.getInstance().getConfig().getTimeEncoder()),
              TSDataType.INT64);
      PageReader reader =
          new PageReader(
              pageHeader, pageData, chunkHeader.getDataType(), valueDecoder, timeDecoder);
      BatchData batchData = reader.getAllSatisfiedPageData();
      while (batchData.hasCurrent()) {
        switch (dataType) {
          case INT32:
          case DATE:
            chunkStatistics.update(batchData.currentTime(), batchData.getInt());
            break;
          case INT64:
          case TIMESTAMP:
            chunkStatistics.update(batchData.currentTime(), batchData.getLong());
            break;
          case FLOAT:
            chunkStatistics.update(batchData.currentTime(), batchData.getFloat());
            break;
          case DOUBLE:
            chunkStatistics.update(batchData.currentTime(), batchData.getDouble());
            break;
          case BOOLEAN:
            chunkStatistics.update(batchData.currentTime(), batchData.getBoolean());
            break;
          case TEXT:
          case BLOB:
          case STRING:
          case OBJECT:
            chunkStatistics.update(batchData.currentTime(), batchData.getBinary());
            break;
          default:
            throw new IOException(Messages.format("error.read.unexpected_type", dataType));
        }
        batchData.next();
      }
      chunkHeader.increasePageNums(1);
    }
    if (chunkMetadata.getStatistics().equals(chunkStatistics)) {
      return TsFileCheckStatus.COMPLETE_FILE;
    }
    return TsFileCheckStatus.FILE_EXISTS_MISTAKES;
  }

  /**
   * get ChunkMetaDatas of given path, and throw exception if path not exists
   *
   * @return List of ChunkMetaData
   */
  public List<ChunkMetadata> getChunkMetadataList(
      IDeviceID deviceID, String measurement, boolean ignoreNotExists) throws IOException {
    TimeseriesMetadata timeseriesMetaData =
        readTimeseriesMetadata(deviceID, measurement, ignoreNotExists);
    if (timeseriesMetaData == null) {
      return Collections.emptyList();
    }
    List<ChunkMetadata> chunkMetadataList = readChunkMetaDataList(timeseriesMetaData);
    chunkMetadataList.sort(Comparator.comparingLong(IChunkMetadata::getStartTime));
    return chunkMetadataList;
  }

  @Deprecated
  public List<ChunkMetadata> getChunkMetadataList(Path path, boolean ignoreNotExists)
      throws IOException {
    return getChunkMetadataList(path.getIDeviceID(), path.getMeasurement(), ignoreNotExists);
  }

  // This method is only used for TsFile
  public List<IChunkMetadata> getIChunkMetadataList(Path path) throws IOException {
    ITimeSeriesMetadata timeseriesMetaData = readITimeseriesMetadata(path, true);
    if (timeseriesMetaData == null) {
      return Collections.emptyList();
    }
    List<IChunkMetadata> chunkMetadataList = readIChunkMetaDataList(timeseriesMetaData);
    chunkMetadataList.sort(Comparator.comparingLong(IChunkMetadata::getStartTime));
    return chunkMetadataList;
  }

  public List<IChunkMetadata> getIChunkMetadataList(IDeviceID deviceID, String measurementName)
      throws IOException {
    List<ITimeSeriesMetadata> timeseriesMetaData =
        readITimeseriesMetadata(deviceID, Collections.singleton(measurementName), null, false);
    if (timeseriesMetaData == null || timeseriesMetaData.isEmpty()) {
      return Collections.emptyList();
    }
    List<IChunkMetadata> chunkMetadataList = readIChunkMetaDataList(timeseriesMetaData.get(0));
    chunkMetadataList.sort(Comparator.comparingLong(IChunkMetadata::getStartTime));
    return chunkMetadataList;
  }

  public List<List<IChunkMetadata>> getIChunkMetadataList(
      IDeviceID deviceID, Set<String> measurementNames, MetadataIndexNode root) throws IOException {
    List<ITimeSeriesMetadata> timeseriesMetaData =
        readITimeseriesMetadata(deviceID, measurementNames, root, true);
    if (timeseriesMetaData == null || timeseriesMetaData.isEmpty()) {
      return Collections.emptyList();
    }
    List<List<IChunkMetadata>> results = new ArrayList<>(timeseriesMetaData.size());
    for (ITimeSeriesMetadata timeseriesMetaDatum : timeseriesMetaData) {
      List<IChunkMetadata> chunkMetadataList = readIChunkMetaDataList(timeseriesMetaDatum);
      chunkMetadataList.sort(Comparator.comparingLong(IChunkMetadata::getStartTime));
      results.add(chunkMetadataList);
    }
    return results;
  }

  public List<ChunkMetadata> getChunkMetadataList(Path path) throws IOException {
    return getChunkMetadataList(path, true);
  }

  /**
   * Get AlignedChunkMetadata of sensors under one device. Notice: if all the value chunks is empty
   * chunk, then return empty list.
   *
   * @param device device name
   */
  public List<AbstractAlignedChunkMetadata> getAlignedChunkMetadata(
      IDeviceID device, boolean ignoreAllNullRows) throws IOException {
    readFileMetadata();
    MetadataIndexNode deviceMetadataIndexNode =
        tsFileMetaData.getTableMetadataIndexNode(device.getTableName());
    Pair<IMetadataIndexEntry, Long> metadataIndexPair =
        getMetadataAndEndOffsetOfDeviceNode(deviceMetadataIndexNode, device, true);
    if (metadataIndexPair == null) {
      throw new IOException(Messages.format("error.read.device_not_in_metadata", device));
    }
    ByteBuffer buffer = readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right);
    MetadataIndexNode metadataIndexNode;
    try {
      // next layer MeasurementNode of the specific DeviceNode
      metadataIndexNode =
          deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
              buffer, deserializeConfig);
    } catch (Exception e) {
      logger.error(METADATA_INDEX_NODE_DESERIALIZE_ERROR, file);
      throw e;
    }
    return getAlignedChunkMetadataByMetadataIndexNode(device, metadataIndexNode, ignoreAllNullRows);
  }

  /**
   * Get AlignedChunkMetadata of sensors under one device. Notice: if all the value chunks is empty
   * chunk, then return empty list.
   *
   * @param device device name
   * @param metadataIndexNode the first measurement metadata index node of the device
   * @param ignoreAllNullRows ignore all null rows
   */
  public List<AbstractAlignedChunkMetadata> getAlignedChunkMetadataByMetadataIndexNode(
      IDeviceID device, MetadataIndexNode metadataIndexNode, boolean ignoreAllNullRows)
      throws IOException {
    TimeseriesMetadata firstTimeseriesMetadata = getTimeColumnMetadata(metadataIndexNode, null);
    if (firstTimeseriesMetadata == null) {
      throw new IOException(Messages.format("error.read.timeseries_not_aligned", device));
    }

    Map<IDeviceID, List<TimeseriesMetadata>> timeseriesMetadataMap = new TreeMap<>();
    List<IMetadataIndexEntry> metadataIndexEntryList = metadataIndexNode.getChildren();

    for (int i = 0; i < metadataIndexEntryList.size(); i++) {
      IMetadataIndexEntry metadataIndexEntry = metadataIndexEntryList.get(i);
      long endOffset = metadataIndexNode.getEndOffset();
      if (i != metadataIndexEntryList.size() - 1) {
        endOffset = metadataIndexEntryList.get(i + 1).getOffset();
      }
      ByteBuffer buffer = readData(metadataIndexEntry.getOffset(), endOffset);
      if (metadataIndexNode.getNodeType().equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
        List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();
        while (buffer.hasRemaining()) {
          timeseriesMetadataList.add(TimeseriesMetadata.deserializeFrom(buffer, true));
        }
        timeseriesMetadataMap
            .computeIfAbsent(device, k -> new ArrayList<>())
            .addAll(timeseriesMetadataList);
      } else {
        generateMetadataIndex(
            metadataIndexEntry,
            buffer,
            device,
            metadataIndexNode.getNodeType(),
            timeseriesMetadataMap,
            true);
      }
    }

    if (timeseriesMetadataMap.values().size() != 1) {
      throw new IOException(
          Messages.format(
              "error.read.aligned_chunk_metadata_one_device",
              device,
              file,
              timeseriesMetadataMap.values().size()));
    }

    List<TimeseriesMetadata> timeseriesMetadataList =
        timeseriesMetadataMap.values().iterator().next();
    TimeseriesMetadata timeseriesMetadata = timeseriesMetadataList.get(0);
    List<TimeseriesMetadata> valueTimeseriesMetadataList = new ArrayList<>();

    for (int i = 1; i < timeseriesMetadataList.size(); i++) {
      valueTimeseriesMetadataList.add(timeseriesMetadataList.get(i));
    }

    AbstractAlignedTimeSeriesMetadata alignedTimeSeriesMetadata;
    if (ignoreAllNullRows) {
      alignedTimeSeriesMetadata =
          new AlignedTimeSeriesMetadata(timeseriesMetadata, valueTimeseriesMetadataList);
    } else {
      alignedTimeSeriesMetadata =
          new TableDeviceTimeSeriesMetadata(timeseriesMetadata, valueTimeseriesMetadataList);
    }
    List<AbstractAlignedChunkMetadata> chunkMetadataList = new ArrayList<>();
    for (IChunkMetadata chunkMetadata : readIChunkMetaDataList(alignedTimeSeriesMetadata)) {
      chunkMetadataList.add((AbstractAlignedChunkMetadata) chunkMetadata);
    }
    return chunkMetadataList;
  }

  /**
   * get ChunkMetaDatas in given TimeseriesMetaData
   *
   * @return List of ChunkMetaData
   */
  public List<ChunkMetadata> readChunkMetaDataList(TimeseriesMetadata timeseriesMetaData)
      throws IOException {
    return timeseriesMetaData.getChunkMetadataList().stream()
        .map(chunkMetadata -> (ChunkMetadata) chunkMetadata)
        .collect(Collectors.toList());
  }

  // This method is only used for TsFile
  public List<IChunkMetadata> readIChunkMetaDataList(ITimeSeriesMetadata timeseriesMetaData) {
    if (timeseriesMetaData instanceof AbstractAlignedTimeSeriesMetadata) {
      return new ArrayList<>(
          ((AbstractAlignedTimeSeriesMetadata) timeseriesMetaData).getChunkMetadataList());
    } else {
      return new ArrayList<>(((TimeseriesMetadata) timeseriesMetaData).getChunkMetadataList());
    }
  }

  /**
   * get all measurements in this file
   *
   * @return measurement -> datatype
   */
  public Map<String, TSDataType> getAllMeasurements() throws IOException {
    Map<String, TSDataType> result = new HashMap<>();
    for (IDeviceID device : getAllDevices()) {
      Map<String, TimeseriesMetadata> timeseriesMetadataMap = readDeviceMetadata(device);
      for (TimeseriesMetadata timeseriesMetadata : timeseriesMetadataMap.values()) {
        result.put(timeseriesMetadata.getMeasurementId(), timeseriesMetadata.getTsDataType());
      }
    }
    return result;
  }

  /**
   * get measurements for deviceID
   *
   * @return measurementSchema
   */
  public Map<String, TSDataType> getMeasurement(IDeviceID deviceID) throws IOException {
    Map<String, TSDataType> result = new HashMap<>();
    Map<String, TimeseriesMetadata> timeseriesMetadataMap = readDeviceMetadata(deviceID);
    for (TimeseriesMetadata timeseriesMetadata : timeseriesMetadataMap.values()) {
      result.put(timeseriesMetadata.getMeasurementId(), timeseriesMetadata.getTsDataType());
    }
    return result;
  }

  /**
   * get all types of measurements in this file
   *
   * @return full path -> datatype
   */
  public Map<String, TSDataType> getFullPathDataTypeMap() throws IOException {
    final Map<String, TSDataType> result = new HashMap<>();
    for (final IDeviceID device : getAllDevices()) {
      Map<String, TimeseriesMetadata> timeseriesMetadataMap = readDeviceMetadata(device);
      for (TimeseriesMetadata timeseriesMetadata : timeseriesMetadataMap.values()) {
        result.put(
            device.toString()
                + TsFileConstant.PATH_SEPARATOR
                + timeseriesMetadata.getMeasurementId(),
            timeseriesMetadata.getTsDataType());
      }
    }
    return result;
  }

  public Map<IDeviceID, List<String>> getDeviceMeasurementsMap() throws IOException {
    Map<IDeviceID, List<String>> result = new HashMap<>();
    for (IDeviceID device : getAllDevices()) {
      Map<String, TimeseriesMetadata> timeseriesMetadataMap = readDeviceMetadata(device);
      for (TimeseriesMetadata timeseriesMetadata : timeseriesMetadataMap.values()) {
        result
            .computeIfAbsent(device, d -> new ArrayList<>())
            .add(timeseriesMetadata.getMeasurementId());
      }
    }
    return result;
  }

  /**
   * get device names which has valid chunks in [start, end)
   *
   * @param start start of the partition
   * @param end end of the partition
   * @return device names in range
   */
  public List<IDeviceID> getDeviceNameInRange(long start, long end) throws IOException {
    List<IDeviceID> res = new ArrayList<>();
    for (IDeviceID device : getAllDevices()) {
      Map<String, List<ChunkMetadata>> seriesMetadataMap = readChunkMetadataInDevice(device);
      if (hasDataInPartition(seriesMetadataMap, start, end)) {
        res.add(device);
      }
    }
    return res;
  }

  /**
   * get metadata index node
   *
   * @param startOffset start read offset
   * @param endOffset end read offset
   * @param isDeviceLevel is current MetadataIndexNode in device level
   * @return MetadataIndexNode
   */
  public MetadataIndexNode readMetadataIndexNode(
      long startOffset, long endOffset, boolean isDeviceLevel) throws IOException {
    return readMetadataIndexNode(startOffset, endOffset, isDeviceLevel, null);
  }

  public MetadataIndexNode readMetadataIndexNode(
      long startOffset, long endOffset, boolean isDeviceLevel, LongConsumer ioSizeRecorder)
      throws IOException {
    MetadataIndexNode metadataIndexNode;
    final ByteBuffer buffer = readData(startOffset, endOffset, ioSizeRecorder);
    if (isDeviceLevel) {
      metadataIndexNode =
          deserializeConfig.deviceMetadataIndexNodeBufferDeserializer.deserialize(
              buffer, deserializeConfig);
    } else {
      metadataIndexNode =
          deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
              buffer, deserializeConfig);
    }
    return metadataIndexNode;
  }

  /**
   * Check if the device has at least one Chunk in this partition
   *
   * @param seriesMetadataMap chunkMetaDataList of each measurement
   * @param start the start position of the space partition
   * @param end the end position of the space partition
   */
  private boolean hasDataInPartition(
      Map<String, List<ChunkMetadata>> seriesMetadataMap, long start, long end) {
    for (List<ChunkMetadata> chunkMetadataList : seriesMetadataMap.values()) {
      for (ChunkMetadata chunkMetadata : chunkMetadataList) {
        LocateStatus location =
            MetadataQuerierByFileImpl.checkLocateStatus(chunkMetadata, start, end);
        if (location == LocateStatus.IN) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * The location of a chunkGroupMetaData with respect to a space partition constraint.
   *
   * <p>in - the middle point of the chunkGroupMetaData is located in the current space partition.
   * before - the middle point of the chunkGroupMetaData is located before the current space
   * partition. after - the middle point of the chunkGroupMetaData is located after the current
   * space partition.
   */
  public enum LocateStatus {
    IN,
    BEFORE,
    AFTER
  }

  public long getMinPlanIndex() {
    return minPlanIndex;
  }

  public long getMaxPlanIndex() {
    return maxPlanIndex;
  }

  /**
   * @return An iterator of linked hashmaps ( measurement -> chunk metadata list ). When traversing
   *     the linked hashmap, you will get chunk metadata lists according to the lexicographic order
   *     of the measurements. The first measurement of the linked hashmap of each iteration is
   *     always larger than the last measurement of the linked hashmap of the previous iteration in
   *     lexicographic order.
   */
  public Iterator<Map<String, List<ChunkMetadata>>> getMeasurementChunkMetadataListMapIterator(
      IDeviceID device) throws IOException {
    readFileMetadata();

    MetadataIndexNode metadataIndexNode =
        tsFileMetaData.getTableMetadataIndexNode(device.getTableName());
    Pair<IMetadataIndexEntry, Long> metadataIndexPair =
        getMetadataAndEndOffsetOfDeviceNode(metadataIndexNode, device, true);

    if (metadataIndexPair == null) {
      return new Iterator<Map<String, List<ChunkMetadata>>>() {

        @Override
        public boolean hasNext() {
          return false;
        }

        @Override
        public LinkedHashMap<String, List<ChunkMetadata>> next() {
          throw new NoSuchElementException();
        }
      };
    }

    ByteBuffer buffer = readData(metadataIndexPair.left.getOffset(), metadataIndexPair.right);

    MetadataIndexNode firstMeasurementNode =
        deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
            buffer, deserializeConfig);
    return getMeasurementChunkMetadataListMapIterator(firstMeasurementNode);
  }

  /**
   * @return An iterator of linked hashmaps ( measurement -> chunk metadata list ). When traversing
   *     the linked hashmap, you will get chunk metadata lists according to the lexicographic order
   *     of the measurements. The first measurement of the linked hashmap of each iteration is
   *     always larger than the last measurement of the linked hashmap of the previous iteration in
   *     lexicographic order.
   */
  public Iterator<Map<String, List<ChunkMetadata>>> getMeasurementChunkMetadataListMapIterator(
      MetadataIndexNode firstMeasurementMetadataIndexNodeOfDevice) throws IOException {
    Queue<Pair<Long, Long>> queue = new LinkedList<>();
    collectEachLeafMeasurementNodeOffsetRange(firstMeasurementMetadataIndexNodeOfDevice, queue);

    return new Iterator<Map<String, List<ChunkMetadata>>>() {

      @Override
      public boolean hasNext() {
        return !queue.isEmpty();
      }

      @Override
      public LinkedHashMap<String, List<ChunkMetadata>> next() {
        if (!hasNext()) {
          throw new NoSuchElementException();
        }
        Pair<Long, Long> startEndPair = queue.remove();
        LinkedHashMap<String, List<ChunkMetadata>> measurementChunkMetadataList =
            new LinkedHashMap<>();
        try {
          List<TimeseriesMetadata> timeseriesMetadataList = new ArrayList<>();
          ByteBuffer nextBuffer = readData(startEndPair.left, startEndPair.right);
          while (nextBuffer.hasRemaining()) {
            timeseriesMetadataList.add(TimeseriesMetadata.deserializeFrom(nextBuffer, true));
          }
          for (TimeseriesMetadata timeseriesMetadata : timeseriesMetadataList) {
            List<ChunkMetadata> list =
                measurementChunkMetadataList.computeIfAbsent(
                    timeseriesMetadata.getMeasurementId(), m -> new ArrayList<>());
            for (IChunkMetadata chunkMetadata : timeseriesMetadata.getChunkMetadataList()) {
              list.add((ChunkMetadata) chunkMetadata);
            }
          }
          return measurementChunkMetadataList;
        } catch (IOException e) {
          throw new TsFileRuntimeException(Messages.get("error.read.metadata_block_read_error"));
        }
      }
    };
  }

  private void collectEachLeafMeasurementNodeOffsetRange(
      MetadataIndexNode metadataIndexNode, Queue<Pair<Long, Long>> queue) throws IOException {
    try {
      final MetadataIndexNodeType metadataIndexNodeType = metadataIndexNode.getNodeType();
      final int metadataIndexListSize = metadataIndexNode.getChildren().size();
      for (int i = 0; i < metadataIndexListSize; ++i) {
        long startOffset = metadataIndexNode.getChildren().get(i).getOffset();
        long endOffset = metadataIndexNode.getEndOffset();
        if (i != metadataIndexListSize - 1) {
          endOffset = metadataIndexNode.getChildren().get(i + 1).getOffset();
        }
        if (metadataIndexNodeType.equals(MetadataIndexNodeType.LEAF_MEASUREMENT)) {
          queue.add(new Pair<>(startOffset, endOffset));
          continue;
        }
        collectEachLeafMeasurementNodeOffsetRange(
            deserializeConfig.measurementMetadataIndexNodeBufferDeserializer.deserialize(
                readData(startOffset, endOffset), deserializeConfig),
            queue);
      }
    } catch (StopReadTsFileByInterruptException e) {
      throw e;
    } catch (Exception e) {
      logger.error(Messages.get("log.read.sequence_reader_collect_offset_error"), file);
      throw e;
    }
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (o == null || getClass() != o.getClass()) {
      return false;
    }
    TsFileSequenceReader reader = (TsFileSequenceReader) o;
    return file.equals(reader.file);
  }

  @Override
  public int hashCode() {
    return Objects.hash(file);
  }

  public DeserializeConfig getDeserializeContext() {
    return deserializeConfig;
  }

  private class TimeseriesMetadataIterator
      implements Iterator<Pair<IDeviceID, List<TimeseriesMetadata>>> {

    private final Deque<MetadataIndexNode> nodeStack = new ArrayDeque<>();
    private final boolean needChunkMetadataForDataTypeWithValuesInStatistics;
    private final boolean needChunkMetadataForDataTypeWithoutValuesInStatistics;
    private Pair<IDeviceID, List<TimeseriesMetadata>> nextValue;
    private MetadataIndexNode currentLeafDeviceNode;
    private int currentLeafDeviceNodeIndex;

    public TimeseriesMetadataIterator(
        boolean needChunkMetadataForDataTypeWithValuesInStatistics,
        boolean needChunkMetadataForDataTypeWithoutValuesInStatistics)
        throws IOException {
      this.needChunkMetadataForDataTypeWithValuesInStatistics =
          needChunkMetadataForDataTypeWithValuesInStatistics;
      this.needChunkMetadataForDataTypeWithoutValuesInStatistics =
          needChunkMetadataForDataTypeWithoutValuesInStatistics;
      if (tsFileMetaData == null) {
        readFileMetadata();
      }

      nodeStack.addAll(tsFileMetaData.getTableMetadataIndexNodeMap().values());
    }

    @Override
    public boolean hasNext() {
      if (nextValue != null) {
        return true;
      }

      try {
        loadNextValue();
      } catch (IOException e) {
        logger.warn(Messages.get("log.read.sequence_reader_tsm_warn"), file, e);
        return false;
      }
      return nextValue != null;
    }

    @Override
    public Pair<IDeviceID, List<TimeseriesMetadata>> next() {
      if (!hasNext()) {
        throw new NoSuchElementException();
      }
      Pair<IDeviceID, List<TimeseriesMetadata>> ret = nextValue;
      nextValue = null;
      return ret;
    }

    private void loadNextLeafDeviceNode() throws IOException {
      while (!nodeStack.isEmpty()) {
        MetadataIndexNode node = nodeStack.pop();
        MetadataIndexNodeType nodeType = node.getNodeType();
        if (nodeType.equals(MetadataIndexNodeType.LEAF_DEVICE)) {
          currentLeafDeviceNode = node;
          currentLeafDeviceNodeIndex = 0;
          return;
        }

        List<IMetadataIndexEntry> childrenIndex = node.getChildren();
        for (int i = 0; i < childrenIndex.size(); i++) {
          long endOffset;
          IMetadataIndexEntry childIndex = childrenIndex.get(i);
          endOffset = node.getEndOffset();
          if (i != childrenIndex.size() - 1) {
            endOffset = childrenIndex.get(i + 1).getOffset();
          }

          MetadataIndexNode child;
          if (endOffset - childIndex.getOffset() < Integer.MAX_VALUE) {
            ByteBuffer buffer = readData(childIndex.getOffset(), endOffset);
            child = deserializeConfig.deserializeMetadataIndexNode(buffer, true);
          } else {
            tsFileInput.position(childIndex.getOffset());
            child =
                deserializeConfig.deserializeMetadataIndexNode(
                    tsFileInput.wrapAsInputStream(), true);
          }
          nodeStack.push(child);
        }
      }
    }

    private void loadNextValue() throws IOException {
      if (currentLeafDeviceNode == null
          || currentLeafDeviceNodeIndex >= currentLeafDeviceNode.getChildren().size()) {
        currentLeafDeviceNode = null;
        loadNextLeafDeviceNode();
      }
      if (currentLeafDeviceNode == null) {
        return;
      }

      IMetadataIndexEntry childIndex =
          currentLeafDeviceNode.getChildren().get(currentLeafDeviceNodeIndex);
      int childNum = currentLeafDeviceNode.getChildren().size();
      IDeviceID deviceId = ((DeviceMetadataIndexEntry) childIndex).getDeviceID();

      Map<IDeviceID, List<TimeseriesMetadata>> nextValueMap = new HashMap<>(1);
      long endOffset = currentLeafDeviceNode.getEndOffset();
      if (currentLeafDeviceNodeIndex != childNum - 1) {
        endOffset =
            currentLeafDeviceNode.getChildren().get(currentLeafDeviceNodeIndex + 1).getOffset();
      }
      if (endOffset - childIndex.getOffset() < Integer.MAX_VALUE) {
        ByteBuffer nextBuffer = readData(childIndex.getOffset(), endOffset);
        generateMetadataIndex(
            childIndex,
            nextBuffer,
            deviceId,
            currentLeafDeviceNode.getNodeType(),
            nextValueMap,
            needChunkMetadataForDataTypeWithValuesInStatistics,
            needChunkMetadataForDataTypeWithoutValuesInStatistics);
      } else {
        // when the buffer length is over than Integer.MAX_VALUE,
        // using tsFileInput to get timeseriesMetadataList
        generateMetadataIndexUsingTsFileInput(
            childIndex,
            childIndex.getOffset(),
            endOffset,
            deviceId,
            currentLeafDeviceNode.getNodeType(),
            nextValueMap,
            needChunkMetadataForDataTypeWithValuesInStatistics,
            needChunkMetadataForDataTypeWithoutValuesInStatistics);
      }
      currentLeafDeviceNodeIndex++;
      Entry<IDeviceID, List<TimeseriesMetadata>> entry = nextValueMap.entrySet().iterator().next();
      nextValue = new Pair<>(entry.getKey(), entry.getValue());
    }
  }
}
