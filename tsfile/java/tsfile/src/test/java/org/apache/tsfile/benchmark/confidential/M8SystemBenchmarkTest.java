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

package org.apache.tsfile.benchmark.confidential;

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.MetaMarker;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Chunk;
import org.apache.tsfile.read.common.Field;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.expression.IExpression;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.expression.impl.BinaryExpression;
import org.apache.tsfile.read.expression.impl.GlobalTimeExpression;
import org.apache.tsfile.read.expression.impl.SingleSeriesExpression;
import org.apache.tsfile.read.filter.factory.TimeFilterApi;
import org.apache.tsfile.read.filter.factory.ValueFilterApi;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.TSRecord;
import org.apache.tsfile.write.record.datapoint.DoubleDataPoint;
import org.apache.tsfile.write.record.datapoint.FloatDataPoint;
import org.apache.tsfile.write.record.datapoint.IntDataPoint;
import org.apache.tsfile.write.record.datapoint.LongDataPoint;
import org.apache.tsfile.write.record.datapoint.StringDataPoint;
import org.apache.tsfile.write.schema.MeasurementSchema;

import org.junit.Assume;
import org.junit.Test;

import java.io.BufferedReader;
import java.io.File;
import java.lang.management.BufferPoolMXBean;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
import java.lang.reflect.InvocationTargetException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.Assert.assertTrue;

/**
 * Opt-in system harness shared verbatim by B0, Boff and secure builds.
 *
 * <p>The secure classes are accessed only through reflection so this source can be copied into the
 * frozen B0 worktree and compiled there. One invocation measures one variant/repetition; the
 * artifact runner randomizes invocations and the analysis script performs paired statistics.
 */
public class M8SystemBenchmarkTest {

  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.confidential.benchmark");
  private static final byte[] MASTER_KEY =
      "m8-reproducible-authenticated-key".getBytes(StandardCharsets.UTF_8);

  @Test
  public void runConfiguredVariant() throws Exception {
    Assume.assumeTrue(Boolean.getBoolean("confidential.m8.benchmark.enabled"));
    String variant = property("confidential.m8.variant", "BOFF").toUpperCase(Locale.ROOT);
    if (!Arrays.asList(
            "B0",
            "B0_REPEAT",
            "BOFF",
            "BPAGE",
            "BPAGE_DIRECT",
            "BSEG_ALL",
            "BSEG_SELECTIVE",
            "BSEG_SELECT_MATERIALIZE",
            "SECURE")
        .contains(variant)) {
      throw new IllegalArgumentException("Unknown M8 variant: " + variant);
    }
    int repetition = Integer.getInteger("confidential.m8.repetition", 0);
    int valueCount = Integer.getInteger("confidential.m8.values", 16_384);
    String profile = property("confidential.m8.profile", "smoke").toLowerCase(Locale.ROOT);
    if (!Arrays.asList("core", "smoke", "full").contains(profile)) {
      throw new IllegalArgumentException("Unknown M8 profile: " + profile);
    }
    int queriesPerWorker =
        Integer.getInteger("confidential.m8.queriesPerWorker", "full".equals(profile) ? 10 : 1);
    int warmupQueriesPerWorker =
        Integer.getInteger(
            "confidential.m8.warmupQueriesPerWorker", "full".equals(profile) ? 3 : 1);
    if (queriesPerWorker <= 0 || warmupQueriesPerWorker <= 0) {
      throw new IllegalArgumentException("M8 query and warm-up counts must be positive");
    }
    String phase = property("confidential.m8.phase", "all").toLowerCase(Locale.ROOT);
    if (!Arrays.asList("all", "generate", "measure").contains(phase)) {
      throw new IllegalArgumentException("Unknown M8 phase: " + phase);
    }
    String commit = property("confidential.m8.commit", "unknown");
    File output = new File(property("confidential.m8.output", "target/confidential-m8-system.csv"));
    File dataDirectory =
        new File(property("confidential.m8.dataDir", "target/confidential-m8-data"));
    Object secureConfig = isSecureVariant(variant) ? createSecureConfig(variant) : null;
    List<String> rows = new ArrayList<>();
    try {
      for (EncodingCase encodingCase : encodingCases(profile)) {
        int caseValueCount = encodingCase.valueCount(valueCount);
        for (boolean aligned : booleans(profile, true)) {
          for (CompressionType compression : compressions(profile)) {
            boolean temporary = "all".equals(phase);
            File data =
                temporary
                    ? File.createTempFile(
                        "confidential-m8-" + variant.toLowerCase(Locale.ROOT) + "-", ".tsfile")
                    : dataFile(
                        dataDirectory,
                        dataVariant(variant),
                        encodingCase,
                        aligned,
                        compression,
                        caseValueCount);
            try {
              if (!"measure".equals(phase)) {
                Files.deleteIfExists(data.toPath());
                writeFile(data, secureConfig, encodingCase, aligned, compression, caseValueCount);
              }
              if (!"generate".equals(phase)) {
                if (!data.isFile()) {
                  throw new IllegalStateException("Missing generated M8 data file: " + data);
                }
                long encodedPlaintextBytes = encodedPlaintextBytes(data, secureConfig);
                for (String cacheMode : cacheModes(profile)) {
                  for (int concurrency : concurrencies(profile)) {
                    for (Workload workload : workloads(profile, encodingCase.dataType)) {
                      File baselineData =
                          dataFile(
                              dataDirectory,
                              "B0",
                              encodingCase,
                              aligned,
                              compression,
                              caseValueCount);
                      long baselineFileBytes =
                          baselineData.isFile()
                              ? Files.size(baselineData.toPath())
                              : Files.size(data.toPath());
                      rows.add(
                          measureRow(
                              data,
                              secureConfig,
                              encodingCase,
                              workload,
                              caseValueCount,
                              cacheMode,
                              concurrency,
                              warmupQueriesPerWorker,
                              queriesPerWorker,
                              variant,
                              commit,
                              repetition,
                              aligned,
                              compression,
                              Files.size(data.toPath()),
                              baselineFileBytes,
                              encodedPlaintextBytes));
                    }
                  }
                }
              }
            } finally {
              if (temporary) {
                Files.deleteIfExists(data.toPath());
              }
            }
          }
        }
      }
    } finally {
      if (secureConfig instanceof AutoCloseable) {
        ((AutoCloseable) secureConfig).close();
      }
    }
    if (!"generate".equals(phase)) {
      appendRows(output, rows);
      assertTrue(!rows.isEmpty());
    }
  }

  private static String measureRow(
      File data,
      Object secureConfig,
      EncodingCase encodingCase,
      Workload workload,
      int valueCount,
      String cacheMode,
      int concurrency,
      int warmupQueriesPerWorker,
      int queriesPerWorker,
      String variant,
      String commit,
      int repetition,
      boolean aligned,
      CompressionType compression,
      long fileBytes,
      long baselineFileBytes,
      long encodedPlaintextBytes)
      throws Exception {
    Measurement measurement =
        measure(
            data,
            secureConfig,
            encodingCase,
            workload,
            valueCount,
            cacheMode,
            concurrency,
            warmupQueriesPerWorker,
            queriesPerWorker);
    return csvRow(
        variant,
        commit,
        repetition,
        encodingCase,
        aligned,
        compression,
        cacheMode,
        concurrency,
        workload,
        valueCount,
        fileBytes,
        baselineFileBytes,
        encodedPlaintextBytes,
        measurement);
  }

  private static Measurement measure(
      File data,
      Object secureConfig,
      EncodingCase encodingCase,
      Workload workload,
      int valueCount,
      String cacheMode,
      int concurrency,
      int warmupQueriesPerWorker,
      int queriesPerWorker)
      throws Exception {
    prepareCache(data, cacheMode);
    if ("cold_cache".equals(cacheMode)) {
      for (int i = 0; i < concurrency; i++) {
        try (QueryRunner warmup =
            new QueryRunner(data, secureConfig, encodingCase, workload, valueCount, cacheMode)) {
          warmup.execute(warmupQueriesPerWorker);
        }
      }
      prepareCache(data, cacheMode);
    }
    List<QueryRunner> runners = new ArrayList<>(concurrency);
    for (int i = 0; i < concurrency; i++) {
      QueryRunner runner =
          new QueryRunner(data, secureConfig, encodingCase, workload, valueCount, cacheMode);
      runner.prepare(warmupQueriesPerWorker);
      runners.add(runner);
    }
    resetHeapPeaks();
    long gcBefore = gcTimeMillis();
    long gcCollectionsBefore = gcCollections();
    long processCpuBefore = processCpuNanos();
    long physicalBytesBefore = physicalBytesRead();
    TelemetryCounters telemetryBefore = telemetryCounters(secureConfig);
    ExecutorService executor = Executors.newFixedThreadPool(concurrency);
    CountDownLatch start = new CountDownLatch(1);
    List<Future<WorkerResult>> futures = new ArrayList<>(concurrency);
    ResourceSampler resources = new ResourceSampler();
    try {
      for (QueryRunner runner : runners) {
        futures.add(
            executor.submit(
                (Callable<WorkerResult>)
                    () -> {
                      start.await();
                      return runner.execute(queriesPerWorker);
                    }));
      }
      resources.start();
      long wallStart = System.nanoTime();
      start.countDown();
      List<WorkerResult> workerResults = new ArrayList<>(concurrency);
      for (Future<WorkerResult> future : futures) {
        workerResults.add(future.get());
      }
      long wallNanos = System.nanoTime() - wallStart;
      long[] latencies = new long[Math.multiplyExact(concurrency, queriesPerWorker)];
      long allocated = 0;
      long rows = -1;
      long checksum = 0;
      long outputBytes = -1;
      long selectedCiphertextBytes = 0;
      long availableCiphertextBytes = 0;
      long openedSegmentCount = 0;
      long authenticatedBytesOpened = 0;
      String executionMode = null;
      String fallbackReason = null;
      String aggregationExecutionLayer = null;
      for (int i = 0; i < workerResults.size(); i++) {
        WorkerResult result = workerResults.get(i);
        System.arraycopy(
            result.latencies,
            0,
            latencies,
            Math.multiplyExact(i, queriesPerWorker),
            queriesPerWorker);
        allocated += result.allocatedBytes;
        selectedCiphertextBytes =
            Math.addExact(selectedCiphertextBytes, result.selectedCiphertextBytes);
        availableCiphertextBytes =
            Math.addExact(availableCiphertextBytes, result.availableCiphertextBytes);
        openedSegmentCount = Math.addExact(openedSegmentCount, result.openedSegmentCount);
        authenticatedBytesOpened =
            Math.addExact(authenticatedBytesOpened, result.authenticatedBytesOpened);
        if (rows < 0) {
          rows = result.rows;
          checksum = result.checksum;
          outputBytes = result.outputBytes;
          executionMode = result.executionMode;
          fallbackReason = result.fallbackReason;
          aggregationExecutionLayer = result.aggregationExecutionLayer;
        } else if (rows != result.rows
            || checksum != result.checksum
            || outputBytes != result.outputBytes
            || !executionMode.equals(result.executionMode)
            || !fallbackReason.equals(result.fallbackReason)
            || !aggregationExecutionLayer.equals(result.aggregationExecutionLayer)) {
          throw new AssertionError("Concurrent query results disagree");
        }
      }
      resources.close();
      TelemetryCounters telemetry = telemetryCounters(secureConfig).minus(telemetryBefore);
      Arrays.sort(latencies);
      return new Measurement(
          rows,
          checksum,
          latencies.length * 1_000_000_000.0 / wallNanos,
          latencies[latencies.length / 2],
          latencies[(int) Math.ceil(latencies.length * 0.95) - 1],
          latencies[(int) Math.ceil(latencies.length * 0.99) - 1],
          allocated / latencies.length,
          peakHeapBytes(),
          peakOldGenBytes(),
          resources.peakRssBytes,
          resources.peakDirectBufferBytes,
          Math.max(0, gcTimeMillis() - gcBefore),
          Math.max(0, gcCollections() - gcCollectionsBefore),
          selectedCiphertextBytes,
          availableCiphertextBytes,
          openedSegmentCount,
          authenticatedBytesOpened,
          telemetry.directoryCacheHits,
          telemetry.directoryCacheMisses,
          telemetry.queryFallbacks,
          wallNanos,
          Math.max(0, processCpuNanos() - processCpuBefore),
          Math.max(0, physicalBytesRead() - physicalBytesBefore),
          outputBytes,
          executionMode,
          fallbackReason,
          aggregationExecutionLayer);
    } finally {
      resources.close();
      executor.shutdownNow();
      for (QueryRunner runner : runners) {
        runner.close();
      }
    }
  }

  private static void writeFile(
      File file,
      Object secureConfig,
      EncodingCase encodingCase,
      boolean aligned,
      CompressionType compression,
      int valueCount)
      throws Exception {
    TSFileConfig global = TSFileDescriptor.getInstance().getConfig();
    CompressionType previous = global.getCompressor();
    global.setCompressor(compression.name());
    try (TsFileWriter writer = newWriter(file, secureConfig)) {
      MeasurementSchema schema =
          new MeasurementSchema(
              encodingCase.measurement, encodingCase.dataType, encodingCase.encoding, compression);
      if (aligned) {
        writer.registerAlignedTimeseries(new Path(DEVICE), Collections.singletonList(schema));
      } else {
        writer.registerTimeseries(new Path(DEVICE), schema);
      }
      for (int i = 0; i < valueCount; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        switch (encodingCase.dataType) {
          case INT32:
            record.addTuple(new IntDataPoint(encodingCase.measurement, encodingCase.intValue(i)));
            break;
          case INT64:
            record.addTuple(new LongDataPoint(encodingCase.measurement, encodingCase.longValue(i)));
            break;
          case FLOAT:
            record.addTuple(
                new FloatDataPoint(encodingCase.measurement, encodingCase.floatValue(i)));
            break;
          case DOUBLE:
            record.addTuple(
                new DoubleDataPoint(encodingCase.measurement, encodingCase.doubleValue(i)));
            break;
          case TEXT:
            record.addTuple(
                new StringDataPoint(
                    encodingCase.measurement,
                    new Binary(encodingCase.textValue(i), StandardCharsets.UTF_8)));
            break;
          default:
            throw new IllegalStateException();
        }
        writer.writeRecord(record);
      }
    } finally {
      global.setCompressor(previous.name());
    }
  }

  private static TsFileWriter newWriter(File file, Object secureConfig) throws Exception {
    if (secureConfig == null) {
      return new TsFileWriter(file);
    }
    try {
      return (TsFileWriter)
          TsFileWriter.class
              .getConstructor(file.getClass(), secureConfig.getClass())
              .newInstance(file, secureConfig);
    } catch (InvocationTargetException e) {
      throw rethrow(e);
    }
  }

  private static TsFileSequenceReader newSequenceReader(File file, Object secureConfig)
      throws Exception {
    if (secureConfig == null) {
      return new TsFileSequenceReader(file.getAbsolutePath());
    }
    try {
      return (TsFileSequenceReader)
          TsFileSequenceReader.class
              .getConstructor(String.class, secureConfig.getClass())
              .newInstance(file.getAbsolutePath(), secureConfig);
    } catch (InvocationTargetException e) {
      throw rethrow(e);
    }
  }

  private static long encodedPlaintextBytes(File file, Object secureConfig) throws Exception {
    long total = 0;
    try (TsFileSequenceReader reader = newSequenceReader(file, secureConfig)) {
      Map<String, List<ChunkMetadata>> chunks = reader.readChunkMetadataInDevice(DEVICE);
      for (List<ChunkMetadata> seriesChunks : chunks.values()) {
        for (ChunkMetadata metadata : seriesChunks) {
          Chunk chunk = reader.readMemChunk(metadata);
          ByteBuffer input = chunk.getData().duplicate();
          boolean singlePage =
              ((byte) (chunk.getHeader().getChunkType() & 0x3F))
                  == MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER;
          while (input.hasRemaining()) {
            PageHeader header =
                singlePage
                    ? PageHeader.deserializeFrom(input, metadata.getStatistics())
                    : PageHeader.deserializeFrom(input, chunk.getHeader().getDataType());
            total = Math.addExact(total, header.getUncompressedSize());
            if (header.getCompressedSize() < 0 || header.getCompressedSize() > input.remaining()) {
              throw new IllegalStateException("Malformed benchmark page body");
            }
            input.position(input.position() + header.getCompressedSize());
          }
        }
      }
    }
    if (total <= 0) {
      throw new IllegalStateException("M8 encoded plaintext byte count is unavailable");
    }
    return total;
  }

  private static Exception rethrow(InvocationTargetException e) {
    Throwable cause = e.getCause();
    return cause instanceof Exception ? (Exception) cause : new Exception(cause);
  }

  private static boolean isSecureVariant(String variant) {
    return Arrays.asList(
            "BPAGE",
            "BPAGE_DIRECT",
            "BSEG_ALL",
            "BSEG_SELECTIVE",
            "BSEG_SELECT_MATERIALIZE",
            "SECURE")
        .contains(variant);
  }

  private static Object createSecureConfig(String variant) throws Exception {
    Class<?> configClass =
        Class.forName("org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig");
    Object builder = configClass.getMethod("builder", byte[].class).invoke(null, MASTER_KEY);
    builder.getClass().getMethod("externalGeneration", long.class).invoke(builder, 1L);
    builder.getClass().getMethod("fileEpoch", long.class).invoke(builder, 1L);
    Class<?> telemetryInterface =
        Class.forName("org.apache.tsfile.encrypt.segment.SecureTelemetry");
    Object telemetry =
        Class.forName("org.apache.tsfile.encrypt.segment.InMemorySecureTelemetry")
            .getConstructor()
            .newInstance();
    builder.getClass().getMethod("telemetry", telemetryInterface).invoke(builder, telemetry);
    if ("BPAGE".equals(variant) || "BPAGE_DIRECT".equals(variant)) {
      setEnumBuilder(
          builder,
          "segmentLayoutMode",
          "org.apache.tsfile.encrypt.segment.SegmentLayoutMode",
          "FORCE_WHOLE_PAGE");
      setEnumBuilder(
          builder,
          "queryExecutionMode",
          "org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode",
          "BPAGE".equals(variant) ? "FORCE_ALL_MATERIALIZE" : "SEGMENT_AEAD_SELECTIVE");
    } else if ("BSEG_ALL".equals(variant) || "BSEG_SELECTIVE".equals(variant)) {
      setEnumBuilder(
          builder,
          "segmentLayoutMode",
          "org.apache.tsfile.encrypt.segment.SegmentLayoutMode",
          "FORCE_SEGMENTED");
      setEnumBuilder(
          builder,
          "queryExecutionMode",
          "org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode",
          "BSEG_ALL".equals(variant) ? "FORCE_ALL_MATERIALIZE" : "SEGMENT_AEAD_SELECTIVE");
    } else if ("BSEG_SELECT_MATERIALIZE".equals(variant)) {
      setEnumBuilder(
          builder,
          "segmentLayoutMode",
          "org.apache.tsfile.encrypt.segment.SegmentLayoutMode",
          "FORCE_SEGMENTED");
      setEnumBuilder(
          builder,
          "queryExecutionMode",
          "org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode",
          "FORCE_SELECTED_MATERIALIZE");
    }
    return builder.getClass().getMethod("build").invoke(builder);
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static void setEnumBuilder(
      Object builder, String method, String enumClassName, String constant) throws Exception {
    Class<? extends Enum> enumClass = Class.forName(enumClassName).asSubclass(Enum.class);
    Object value = Enum.valueOf(enumClass, constant);
    builder.getClass().getMethod(method, enumClass).invoke(builder, value);
  }

  private static TelemetryCounters telemetryCounters(Object secureConfig) throws Exception {
    if (secureConfig == null) {
      return TelemetryCounters.ZERO;
    }
    Object telemetry = secureConfig.getClass().getMethod("getTelemetry").invoke(secureConfig);
    Object snapshot = telemetry.getClass().getMethod("snapshot").invoke(telemetry);
    Map<?, ?> objects =
        (Map<?, ?>) snapshot.getClass().getMethod("getObjectCounts").invoke(snapshot);
    return new TelemetryCounters(
        telemetryValue(objects, "DIRECTORY_CACHE_HIT"),
        telemetryValue(objects, "DIRECTORY_CACHE_MISS"),
        telemetryValue(objects, "QUERY_FALLBACK"));
  }

  private static long telemetryValue(Map<?, ?> values, String event) {
    for (Map.Entry<?, ?> entry : values.entrySet()) {
      if (event.equals(entry.getKey().toString())) {
        return ((Number) entry.getValue()).longValue();
      }
    }
    return 0;
  }

  private static String csvRow(
      String variant,
      String commit,
      int repetition,
      EncodingCase encodingCase,
      boolean aligned,
      CompressionType compression,
      String cacheMode,
      int concurrency,
      Workload workload,
      int valueCount,
      long fileBytes,
      long baselineFileBytes,
      long encodedPlaintextBytes,
      Measurement measurement) {
    String shape = aligned ? "aligned" : "non_aligned";
    String mode = measurement.executionMode;
    String digest = resultDigest(measurement.rows, measurement.checksum);
    String runId =
        String.join(
            "-",
            variant,
            Integer.toString(repetition),
            encodingCase.encoding.name(),
            encodingCase.dataType.name(),
            encodingCase.distribution,
            shape,
            compression.name(),
            cacheMode,
            Integer.toString(concurrency),
            workload.name);
    List<String> values = new ArrayList<>();
    Collections.addAll(
        values,
        variant,
        commit,
        Integer.toString(repetition),
        encodingCase.encoding.name(),
        encodingCase.dataType.name(),
        encodingCase.distribution,
        shape,
        compression.name(),
        cacheMode,
        Integer.toString(concurrency),
        workload.name,
        mode,
        String.format(Locale.ROOT, "%.6f", workload.selectivity),
        Long.toString(measurement.rows),
        Long.toString(measurement.checksum),
        String.format(Locale.ROOT, "%.9f", measurement.qps),
        Long.toString(measurement.medianLatencyNanos),
        Long.toString(measurement.p95LatencyNanos),
        Long.toString(measurement.p99LatencyNanos),
        Long.toString(measurement.allocatedBytes),
        Long.toString(measurement.peakHeapBytes),
        Long.toString(measurement.peakOldGenBytes),
        Long.toString(measurement.rssBytes),
        Long.toString(measurement.directBufferBytes),
        Long.toString(measurement.gcTimeMillis),
        Long.toString(measurement.gcCollections),
        Long.toString(measurement.authenticatedBytesOpened),
        Long.toString(measurement.openedSegmentCount),
        Long.toString(measurement.directoryCacheHits),
        Long.toString(measurement.directoryCacheMisses),
        Long.toString(measurement.queryFallbacks),
        Long.toString(encodingCase.logicalRawBytes(valueCount)),
        Long.toString(fileBytes),
        "true",
        runId,
        encodingCase.distribution,
        property("confidential.m8.datasetSeed", "84396816"),
        encodingCase.logicalDataSha256(valueCount),
        shape,
        compression.name(),
        "ordered",
        "ascending",
        "0",
        "none",
        workload.name,
        measurement.aggregationExecutionLayer,
        workload.kind == QueryKind.PROJECTION ? "all" : "single",
        workload.kind == QueryKind.PAGINATION ? "10" : "0",
        workload.kind == QueryKind.PAGINATION ? "100" : Long.toString(Long.MAX_VALUE),
        cacheMode,
        Long.toString(measurement.rows),
        Long.toString(measurement.rows),
        digest,
        digest,
        Long.toString(measurement.elapsedNanos),
        Long.toString(measurement.processCpuNanos),
        Long.toString(measurement.peakHeapBytes),
        Long.toString(measurement.peakOldGenBytes),
        Long.toString(measurement.directBufferBytes),
        Long.toString(measurement.physicalBytesRead),
        Long.toString(measurement.selectedCiphertextBytes),
        Long.toString(measurement.availableCiphertextBytes),
        Long.toString(measurement.openedSegmentCount),
        measurement.fallbackReason,
        Long.toString(measurement.outputBytes),
        Long.toString(measurement.rows),
        Long.toString(fileBytes),
        Long.toString(encodedPlaintextBytes),
        String.format(Locale.ROOT, "%.9f", (double) fileBytes / baselineFileBytes),
        commit,
        "CCDB-M8-SYSTEM-2",
        property("confidential.m8.profile", "smoke").toLowerCase(Locale.ROOT),
        commit,
        property("confidential.m8.b0Identity", "7894a9a484148a7678db86776efa661add3fbdc1"),
        encodingCase.distribution,
        Boolean.toString(aligned),
        workload.isAggregation() ? workload.kind.name() : "NONE",
        workload.kind == QueryKind.PAGINATION ? "10" : "0",
        workload.kind == QueryKind.PAGINATION ? "100" : Long.toString(Long.MAX_VALUE),
        Long.toString(measurement.rows),
        Long.toString(measurement.rows),
        digest,
        Long.toString(measurement.elapsedNanos),
        String.format(Locale.ROOT, "%.9f", measurement.qps),
        Long.toString(measurement.medianLatencyNanos),
        Long.toString(measurement.p95LatencyNanos),
        Long.toString(measurement.p99LatencyNanos),
        Long.toString(measurement.processCpuNanos),
        Long.toString(measurement.rssBytes),
        Long.toString(measurement.peakHeapBytes),
        Long.toString(measurement.peakOldGenBytes),
        Long.toString(measurement.directBufferBytes),
        Long.toString(measurement.gcCollections),
        Long.toString(measurement.gcTimeMillis),
        Long.toString(measurement.openedSegmentCount),
        Long.toString(fileBytes));
    int headerFields = systemCsvHeader().split(",", -1).length;
    if (values.size() != headerFields) {
      throw new IllegalStateException(
          "M8 system CSV schema/value mismatch: header="
              + headerFields
              + ", values="
              + values.size());
    }
    return String.join(",", values);
  }

  private static void appendRows(File output, List<String> rows) throws Exception {
    File parent = output.getAbsoluteFile().getParentFile();
    if (parent != null) {
      Files.createDirectories(parent.toPath());
    }
    boolean header = !output.isFile() || output.length() == 0;
    StringBuilder value = new StringBuilder();
    if (header) {
      value.append(systemCsvHeader()).append('\n');
    }
    for (String row : rows) {
      value.append(row).append('\n');
    }
    Files.writeString(output.toPath(), value, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
  }

  static String systemCsvHeader() {
    return "variant,commit,repetition,encoding,data_type,distribution,shape,compression,"
        + "cache_mode,concurrency,workload,execution_mode,selectivity,rows,checksum,qps,"
        + "median_latency_nanos,"
        + "p95_latency_nanos,p99_latency_nanos,allocated_bytes_per_query,peak_heap_bytes,"
        + "peak_old_gen_bytes,rss_bytes,direct_buffer_bytes,gc_time_millis,"
        + "gc_collections,authenticated_bytes_opened,segments_opened,directory_cache_hits,"
        + "directory_cache_misses,query_fallbacks,logical_raw_bytes,file_bytes,correct,"
        + "run_id,dataset_name,dataset_seed,dataset_sha256,aligned_state,compressor,"
        + "input_order,scan_order,null_density,deletion_shape,query_type,"
        + "aggregation_execution_layer,projection,offset_rows,limit_rows,cache_state,"
        + "expected_rows,actual_rows,expected_digest,actual_digest,elapsed_nanos,"
        + "process_cpu_nanos,live_heap_bytes,old_gen_bytes,direct_memory_bytes,"
        + "physical_bytes_read,selected_ciphertext_bytes,available_ciphertext_bytes,"
        + "opened_segments,fallback_reason,output_bytes,output_rows,file_size_bytes,"
        + "encoded_plaintext_bytes,storage_amplification,final_tree_identity,"
        + "schema_version,profile,source_identity,B0_identity,dataset,aligned,"
        + "aggregation_kind,offset,limit,expected_row_count,actual_row_count,"
        + "result_digest,elapsed_time,QPS,median,p95,p99,process_CPU_time,RSS,live_heap,"
        + "old_gen,direct_buffer_peak,GC_count,GC_time,opened_segment_count,"
        + "total_file_bytes";
  }

  private static List<EncodingCase> encodingCases(String profile) throws Exception {
    List<EncodingCase> cases = new ArrayList<>();
    cases.add(new EncodingCase("delta", TSDataType.INT32, TSEncoding.TS_2DIFF, "stable"));
    cases.add(new EncodingCase("runs", TSDataType.INT64, TSEncoding.RLE, "long_runs"));
    cases.add(new EncodingCase("labels", TSDataType.TEXT, TSEncoding.DICTIONARY, "cardinality_4"));
    if ("core".equals(profile)) {
      cases.add(new EncodingCase("plain", TSDataType.INT32, TSEncoding.PLAIN, "stable"));
    }
    if ("full".equals(profile)) {
      cases.add(new EncodingCase("delta", TSDataType.INT32, TSEncoding.TS_2DIFF, "random_walk"));
      cases.add(new EncodingCase("delta", TSDataType.INT32, TSEncoding.TS_2DIFF, "jumps"));
      cases.add(new EncodingCase("runs", TSDataType.INT64, TSEncoding.RLE, "alternating"));
      cases.add(new EncodingCase("runs", TSDataType.INT64, TSEncoding.RLE, "pseudo_random"));
      cases.add(new EncodingCase("runs_f32", TSDataType.FLOAT, TSEncoding.RLE, "long_runs"));
      cases.add(new EncodingCase("runs_f64", TSDataType.DOUBLE, TSEncoding.RLE, "long_runs"));
      cases.add(
          new EncodingCase("labels", TSDataType.TEXT, TSEncoding.DICTIONARY, "cardinality_64"));
      cases.add(
          new EncodingCase("labels", TSDataType.TEXT, TSEncoding.DICTIONARY, "high_cardinality"));
      String sensorCsv = property("confidential.m8.sensorCsv", "");
      if (sensorCsv.isEmpty()) {
        throw new IllegalStateException(
            "full M8 profile requires -Dconfidential.m8.sensorCsv=<verified real dataset>");
      }
      cases.add(
          EncodingCase.realSensor(
              "nab_temperature",
              TSEncoding.TS_2DIFF,
              "nab_machine_temperature_system_failure",
              loadSensorValues(new File(sensorCsv))));
    }
    return cases;
  }

  private static double[] loadSensorValues(File source) throws Exception {
    if (!source.isFile()) {
      throw new IllegalStateException("Missing M8 real sensor CSV: " + source);
    }
    List<Double> values = new ArrayList<>();
    try (BufferedReader reader = Files.newBufferedReader(source.toPath(), StandardCharsets.UTF_8)) {
      if (!"timestamp,value".equals(reader.readLine())) {
        throw new IllegalArgumentException("Unexpected M8 real sensor CSV header");
      }
      String line;
      while ((line = reader.readLine()) != null) {
        int separator = line.lastIndexOf(',');
        if (separator <= 0 || separator == line.length() - 1) {
          throw new IllegalArgumentException("Malformed M8 real sensor CSV row");
        }
        double value = Double.parseDouble(line.substring(separator + 1));
        if (!Double.isFinite(value)) {
          throw new IllegalArgumentException("Non-finite M8 real sensor value");
        }
        values.add(value);
      }
    }
    if (values.size() < 1_024 || values.size() > 1_000_000) {
      throw new IllegalArgumentException("Unexpected M8 real sensor row count: " + values.size());
    }
    double[] result = new double[values.size()];
    for (int i = 0; i < values.size(); i++) {
      result[i] = values.get(i);
    }
    return result;
  }

  private static List<Workload> workloads(String profile, TSDataType dataType) {
    List<Workload> workloads = new ArrayList<>();
    workloads.add(new Workload("point", 0.0, QueryKind.TIME, 1));
    workloads.add(new Workload("narrow_16", 0.0, QueryKind.TIME, 16));
    workloads.add(new Workload("time_1pct", 0.01, QueryKind.TIME, -1));
    workloads.add(new Workload("time_10pct", 0.10, QueryKind.TIME, -1));
    workloads.add(new Workload("time_50pct", 0.50, QueryKind.TIME, -1));
    workloads.add(new Workload("time_100pct", 1.00, QueryKind.TIME, -1));
    workloads.add(new Workload("projection_full", 1.00, QueryKind.PROJECTION, -1));
    workloads.add(new Workload("value_filter", 0.50, QueryKind.VALUE, -1));
    workloads.add(new Workload("combined_filter", 0.25, QueryKind.COMBINED, -1));
    // Pagination is applied by the public reader before the verified scan advances past its window.
    workloads.add(new Workload("offset_10_limit_100", 1.00, QueryKind.PAGINATION, -1));
    workloads.add(new Workload("count", 1.00, QueryKind.COUNT, -1));
    workloads.add(new Workload("min", 1.00, QueryKind.MIN, -1));
    workloads.add(new Workload("max", 1.00, QueryKind.MAX, -1));
    if (dataType != TSDataType.TEXT) {
      workloads.add(new Workload("sum", 1.00, QueryKind.SUM, -1));
      workloads.add(new Workload("avg", 1.00, QueryKind.AVG, -1));
    }
    if ("smoke".equals(profile)) {
      return Arrays.asList(
          workloads.get(0),
          workloads.get(2),
          workloads.get(3),
          workloads.get(4),
          workloads.get(5),
          workloads.get(7),
          workloads.get(8),
          workloads.get(9),
          workloads.get(10));
    }
    return workloads;
  }

  private static List<Boolean> booleans(String profile, boolean smokeValue) {
    return isCoreOrFull(profile)
        ? Arrays.asList(Boolean.TRUE, Boolean.FALSE)
        : Collections.singletonList(smokeValue);
  }

  private static List<CompressionType> compressions(String profile) {
    return isCoreOrFull(profile)
        ? Arrays.asList(CompressionType.UNCOMPRESSED, CompressionType.SNAPPY)
        : Collections.singletonList(CompressionType.UNCOMPRESSED);
  }

  private static boolean isCoreOrFull(String profile) {
    return "core".equals(profile) || "full".equals(profile);
  }

  private static List<String> cacheModes(String profile) {
    String override = System.getProperty("confidential.m8.cacheMode", "").trim();
    if (!override.isEmpty()) {
      if (!Arrays.asList("cold_cache", "warm_cache").contains(override)) {
        throw new IllegalArgumentException("Unknown M8 cache mode: " + override);
      }
      return Collections.singletonList(override);
    }
    return "full".equals(profile)
        ? Arrays.asList("cold_cache", "warm_cache")
        : Collections.singletonList("warm_cache");
  }

  private static String dataVariant(String variant) {
    if ("B0_REPEAT".equals(variant)) {
      return "B0";
    }
    return "BSEG_SELECT_MATERIALIZE".equals(variant) ? "BSEG_ALL" : variant;
  }

  private static File dataFile(
      File directory,
      String variant,
      EncodingCase encodingCase,
      boolean aligned,
      CompressionType compression,
      int valueCount)
      throws Exception {
    Files.createDirectories(directory.toPath());
    String name =
        String.join(
                "-",
                variant.toLowerCase(Locale.ROOT),
                encodingCase.encoding.name().toLowerCase(Locale.ROOT),
                encodingCase.dataType.name().toLowerCase(Locale.ROOT),
                encodingCase.distribution,
                aligned ? "aligned" : "nonaligned",
                compression.name().toLowerCase(Locale.ROOT),
                Integer.toString(valueCount))
            + ".tsfile";
    return new File(directory, name);
  }

  private static void prepareCache(File data, String cacheMode) throws Exception {
    if (!"cold_cache".equals(cacheMode)) {
      return;
    }
    String executable = property("confidential.m8.cacheEvictExecutable", "");
    if (executable.isEmpty()) {
      throw new IllegalStateException(
          "cold_cache requires -Dconfidential.m8.cacheEvictExecutable=<path>");
    }
    Process process =
        new ProcessBuilder(executable, data.getAbsolutePath()).redirectErrorStream(true).start();
    byte[] output = process.getInputStream().readAllBytes();
    int status = process.waitFor();
    if (status != 0) {
      throw new IllegalStateException(
          "cache eviction failed (" + status + "): " + new String(output, StandardCharsets.UTF_8));
    }
  }

  private static String resultDigest(long rows, long checksum) {
    MessageDigest digest;
    try {
      digest = MessageDigest.getInstance("SHA-256");
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
    digest.update(ByteBuffer.allocate(Long.BYTES * 2).putLong(rows).putLong(checksum).array());
    return hex(digest.digest());
  }

  private static String hex(byte[] value) {
    StringBuilder result = new StringBuilder(value.length * 2);
    for (byte item : value) {
      result.append(String.format(Locale.ROOT, "%02x", Byte.toUnsignedInt(item)));
    }
    return result.toString();
  }

  private static int[] concurrencies(String profile) {
    return "full".equals(profile) ? new int[] {1, 4, 16} : new int[] {1};
  }

  private static String property(String name, String defaultValue) {
    String value = System.getProperty(name, "").trim();
    return value.isEmpty() ? defaultValue : value;
  }

  private static long allocatedBytes() {
    java.lang.management.ThreadMXBean bean = ManagementFactory.getThreadMXBean();
    if (!(bean instanceof com.sun.management.ThreadMXBean)) {
      return 0;
    }
    com.sun.management.ThreadMXBean allocation = (com.sun.management.ThreadMXBean) bean;
    if (!allocation.isThreadAllocatedMemorySupported()) {
      return 0;
    }
    if (!allocation.isThreadAllocatedMemoryEnabled()) {
      allocation.setThreadAllocatedMemoryEnabled(true);
    }
    return allocation.getThreadAllocatedBytes(Thread.currentThread().getId());
  }

  private static long processCpuNanos() {
    java.lang.management.OperatingSystemMXBean bean = ManagementFactory.getOperatingSystemMXBean();
    return bean instanceof com.sun.management.OperatingSystemMXBean
        ? Math.max(0, ((com.sun.management.OperatingSystemMXBean) bean).getProcessCpuTime())
        : 0;
  }

  private static long physicalBytesRead() {
    try {
      for (String line : Files.readAllLines(new File("/proc/self/io").toPath())) {
        if (line.startsWith("read_bytes:")) {
          return Long.parseLong(line.substring("read_bytes:".length()).trim());
        }
      }
    } catch (Exception ignored) {
      // Non-Linux hosts record zero and remain identifiable in the environment manifest.
    }
    return 0;
  }

  private static void resetHeapPeaks() {
    for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
      if (pool.getType() == MemoryType.HEAP) {
        pool.resetPeakUsage();
      }
    }
  }

  private static long peakHeapBytes() {
    long peak = 0;
    for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
      if (pool.getType() == MemoryType.HEAP) {
        peak += Math.max(0, pool.getPeakUsage().getUsed());
      }
    }
    return peak;
  }

  private static long peakOldGenBytes() {
    long peak = 0;
    long largestHeapPool = 0;
    for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
      if (pool.getType() != MemoryType.HEAP) {
        continue;
      }
      long used = Math.max(0, pool.getPeakUsage().getUsed());
      largestHeapPool = Math.max(largestHeapPool, used);
      String name = pool.getName().toLowerCase(Locale.ROOT);
      if (name.contains("old") || name.contains("tenured")) {
        peak += used;
      }
    }
    return peak == 0 ? largestHeapPool : peak;
  }

  private static long directBufferBytes() {
    for (BufferPoolMXBean pool : ManagementFactory.getPlatformMXBeans(BufferPoolMXBean.class)) {
      if ("direct".equals(pool.getName())) {
        return pool.getMemoryUsed();
      }
    }
    return 0;
  }

  private static long gcTimeMillis() {
    long total = 0;
    for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
      total += Math.max(0, gc.getCollectionTime());
    }
    return total;
  }

  private static long gcCollections() {
    long total = 0;
    for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
      total += Math.max(0, gc.getCollectionCount());
    }
    return total;
  }

  private static long rssBytes() {
    try {
      for (String line : Files.readAllLines(new File("/proc/self/status").toPath())) {
        if (line.startsWith("VmRSS:")) {
          return Long.parseLong(line.replaceAll("[^0-9]", "")) * 1024L;
        }
      }
    } catch (Exception ignored) {
      // Non-Linux platforms report zero and remain explicitly identifiable in the environment file.
    }
    return 0;
  }

  private static final class ResourceSampler implements AutoCloseable {
    private volatile boolean running;
    private volatile long peakRssBytes;
    private volatile long peakDirectBufferBytes;
    private Thread thread;

    private void start() {
      peakRssBytes = rssBytes();
      peakDirectBufferBytes = directBufferBytes();
      running = true;
      thread =
          new Thread(
              () -> {
                while (running) {
                  peakRssBytes = Math.max(peakRssBytes, rssBytes());
                  peakDirectBufferBytes = Math.max(peakDirectBufferBytes, directBufferBytes());
                  try {
                    Thread.sleep(1);
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                  }
                }
              },
              "confidential-m8-resource-sampler");
      thread.setDaemon(true);
      thread.start();
    }

    @Override
    public void close() throws InterruptedException {
      running = false;
      if (thread != null) {
        thread.interrupt();
        thread.join();
        thread = null;
      }
      peakRssBytes = Math.max(peakRssBytes, rssBytes());
      peakDirectBufferBytes = Math.max(peakDirectBufferBytes, directBufferBytes());
    }
  }

  private static final class QueryRunner implements AutoCloseable {
    private final File data;
    private final Object secureConfig;
    private final EncodingCase encodingCase;
    private final Workload workload;
    private final int valueCount;
    private final String cacheMode;
    private TsFileReader reader;

    private QueryRunner(
        File data,
        Object secureConfig,
        EncodingCase encodingCase,
        Workload workload,
        int valueCount,
        String cacheMode) {
      this.data = data;
      this.secureConfig = secureConfig;
      this.encodingCase = encodingCase;
      this.workload = workload;
      this.valueCount = valueCount;
      this.cacheMode = cacheMode;
    }

    private void prepare(int warmupQueries) throws Exception {
      if ("warm_cache".equals(cacheMode)) {
        reader = new TsFileReader(newSequenceReader(data, secureConfig));
        for (int iteration = 0; iteration < warmupQueries; iteration++) {
          consume(reader, encodingCase, workload, valueCount);
        }
      }
    }

    private WorkerResult execute(int queryCount) throws Exception {
      long[] latencies = new long[queryCount];
      long allocated = 0;
      long rows = -1;
      long checksum = 0;
      long outputBytes = -1;
      long selectedCiphertextBytes = 0;
      long availableCiphertextBytes = 0;
      long openedSegmentCount = 0;
      long authenticatedBytesOpened = 0;
      String executionMode = null;
      String fallbackReason = null;
      String aggregationExecutionLayer = null;
      for (int iteration = 0; iteration < queryCount; iteration++) {
        long allocatedBefore = allocatedBytes();
        long start = System.nanoTime();
        QueryOutcome outcome;
        if (reader == null) {
          try (TsFileReader local = new TsFileReader(newSequenceReader(data, secureConfig))) {
            outcome = consume(local, encodingCase, workload, valueCount);
          }
        } else {
          outcome = consume(reader, encodingCase, workload, valueCount);
        }
        latencies[iteration] = System.nanoTime() - start;
        allocated = Math.addExact(allocated, Math.max(0, allocatedBytes() - allocatedBefore));
        selectedCiphertextBytes =
            Math.addExact(selectedCiphertextBytes, outcome.selectedCiphertextBytes);
        availableCiphertextBytes =
            Math.addExact(availableCiphertextBytes, outcome.availableCiphertextBytes);
        openedSegmentCount = Math.addExact(openedSegmentCount, outcome.openedSegmentCount);
        authenticatedBytesOpened =
            Math.addExact(authenticatedBytesOpened, outcome.authenticatedBytesOpened);
        if (rows < 0) {
          rows = outcome.rows;
          checksum = outcome.checksum;
          outputBytes = outcome.outputBytes;
          executionMode = outcome.executionMode;
          fallbackReason = outcome.fallbackReason;
          aggregationExecutionLayer = outcome.aggregationExecutionLayer;
        } else if (rows != outcome.rows
            || checksum != outcome.checksum
            || outputBytes != outcome.outputBytes
            || !executionMode.equals(outcome.executionMode)
            || !fallbackReason.equals(outcome.fallbackReason)
            || !aggregationExecutionLayer.equals(outcome.aggregationExecutionLayer)) {
          throw new AssertionError("Repeated query results disagree");
        }
      }
      return new WorkerResult(
          latencies,
          allocated,
          rows,
          checksum,
          outputBytes,
          selectedCiphertextBytes,
          availableCiphertextBytes,
          openedSegmentCount,
          authenticatedBytesOpened,
          executionMode,
          fallbackReason,
          aggregationExecutionLayer);
    }

    @Override
    public void close() throws Exception {
      if (reader != null) {
        reader.close();
      }
    }
  }

  private static QueryOutcome consume(
      TsFileReader reader, EncodingCase encodingCase, Workload workload, int valueCount)
      throws Exception {
    Path path = new Path(DEVICE, encodingCase.measurement, true);
    IExpression expression = workload.expression(path, encodingCase, valueCount);
    QueryExpression queryExpression =
        QueryExpression.create(Collections.singletonList(path), expression);
    if (workload.isAggregation()) {
      QueryOutcome engine = engineAggregate(reader, encodingCase, workload, queryExpression);
      if (engine != null) {
        return engine;
      }
      return referenceAggregate(reader, encodingCase, workload, queryExpression);
    }
    QueryDataSet dataSet = executeQuery(reader, queryExpression, workload);
    long rows = 0;
    long checksum = 0xcbf29ce484222325L;
    long outputBytes = 0;
    while (dataSet.hasNext()) {
      RowRecord row = dataSet.next();
      Field field = row.getFields().get(0);
      long valueHash = field == null ? 0 : encodingCase.valueHash(field);
      rows++;
      outputBytes = Math.addExact(outputBytes, Long.BYTES + encodingCase.outputBytes(field));
      checksum = (checksum ^ row.getTimestamp()) * 0x100000001b3L;
      checksum = (checksum ^ valueHash) * 0x100000001b3L;
    }
    QueryExecution execution = queryExecution(reader);
    return new QueryOutcome(
        rows,
        checksum,
        outputBytes,
        execution.selectedCiphertextBytes,
        execution.availableCiphertextBytes,
        execution.openedSegmentCount,
        execution.authenticatedBytesOpened,
        execution.executionMode,
        execution.fallbackReason,
        "NOT_APPLICABLE");
  }

  private static QueryDataSet executeQuery(
      TsFileReader reader, QueryExpression queryExpression, Workload workload) throws Exception {
    if (workload.kind != QueryKind.PAGINATION) {
      return reader.query(queryExpression);
    }
    try {
      Class<?> optionsClass = Class.forName("org.apache.tsfile.read.TsFileQueryOptions");
      Object builder = optionsClass.getMethod("builder").invoke(null);
      builder.getClass().getMethod("offset", long.class).invoke(builder, 10L);
      builder.getClass().getMethod("limit", long.class).invoke(builder, 100L);
      Object options = builder.getClass().getMethod("build").invoke(builder);
      return (QueryDataSet)
          reader
              .getClass()
              .getMethod("query", QueryExpression.class, optionsClass)
              .invoke(reader, queryExpression, options);
    } catch (ClassNotFoundException | NoSuchMethodException e) {
      // Frozen B0 predates TsFileQueryOptions; use the public pagination API available there.
      QueryDataSet dataSet = reader.query(queryExpression);
      dataSet.setRowOffset(10);
      dataSet.setRowLimit(100);
      return dataSet;
    } catch (InvocationTargetException e) {
      throw rethrow(e);
    }
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static QueryOutcome engineAggregate(
      TsFileReader reader,
      EncodingCase encodingCase,
      Workload workload,
      QueryExpression queryExpression)
      throws Exception {
    Class<? extends Enum> aggregationClass;
    try {
      aggregationClass =
          Class.forName("org.apache.tsfile.read.query.executor.TsFileAggregation")
              .asSubclass(Enum.class);
    } catch (ClassNotFoundException e) {
      return null;
    }
    Object aggregation = Enum.valueOf(aggregationClass, workload.kind.name());
    java.lang.reflect.Method aggregate;
    try {
      aggregate = reader.getClass().getMethod("aggregate", QueryExpression.class, aggregationClass);
    } catch (NoSuchMethodException e) {
      return null;
    }
    Object result;
    try {
      result = aggregate.invoke(reader, queryExpression, aggregation);
    } catch (InvocationTargetException e) {
      throw rethrow(e);
    }
    Object value = result.getClass().getMethod("getValue").invoke(result);
    Object layer = result.getClass().getMethod("getExecutionLayer").invoke(result);
    if (!"ENGINE".equals(layer.toString())) {
      throw new AssertionError("Production aggregation did not report ENGINE");
    }
    QueryExecution execution = queryExecution(reader);
    return new QueryOutcome(
        1,
        aggregateChecksum(workload, encodingCase, value),
        aggregateOutputBytes(encodingCase, value),
        execution.selectedCiphertextBytes,
        execution.availableCiphertextBytes,
        execution.openedSegmentCount,
        execution.authenticatedBytesOpened,
        execution.executionMode,
        execution.fallbackReason,
        "ENGINE");
  }

  private static QueryOutcome referenceAggregate(
      TsFileReader reader,
      EncodingCase encodingCase,
      Workload workload,
      QueryExpression queryExpression)
      throws Exception {
    QueryDataSet dataSet = reader.query(queryExpression);
    long count = 0;
    double sum = 0;
    Field extreme = null;
    while (dataSet.hasNext()) {
      Field field = dataSet.next().getFields().get(0);
      if (field == null) {
        continue;
      }
      count++;
      if (workload.kind == QueryKind.SUM || workload.kind == QueryKind.AVG) {
        sum += encodingCase.numericValue(field);
      } else if (workload.kind == QueryKind.MIN || workload.kind == QueryKind.MAX) {
        if (extreme == null
            || (workload.kind == QueryKind.MIN
                ? encodingCase.compare(field, extreme) < 0
                : encodingCase.compare(field, extreme) > 0)) {
          extreme = field;
        }
      }
    }
    Object value;
    switch (workload.kind) {
      case COUNT:
        value = count;
        break;
      case SUM:
        value = sum;
        break;
      case AVG:
        value = count == 0 ? null : sum / count;
        break;
      case MIN:
      case MAX:
        value = extreme;
        break;
      default:
        throw new IllegalStateException();
    }
    QueryExecution execution = queryExecution(reader);
    return new QueryOutcome(
        1,
        aggregateChecksum(workload, encodingCase, value),
        aggregateOutputBytes(encodingCase, value),
        execution.selectedCiphertextBytes,
        execution.availableCiphertextBytes,
        execution.openedSegmentCount,
        execution.authenticatedBytesOpened,
        execution.executionMode,
        execution.fallbackReason,
        "HARNESS_REFERENCE");
  }

  private static long aggregateChecksum(
      Workload workload, EncodingCase encodingCase, Object value) {
    if (value == null) {
      return 0;
    }
    switch (workload.kind) {
      case COUNT:
        return ((Number) value).longValue();
      case SUM:
      case AVG:
        return Double.doubleToLongBits(((Number) value).doubleValue());
      case MIN:
      case MAX:
        return encodingCase.aggregateValueHash(value);
      default:
        throw new IllegalStateException();
    }
  }

  private static long aggregateOutputBytes(EncodingCase encodingCase, Object value) {
    if (value == null) {
      return 1;
    }
    if (value instanceof Field) {
      return encodingCase.outputBytes((Field) value);
    }
    if (value instanceof Binary) {
      return ((Binary) value).getLength();
    }
    return value instanceof Integer || value instanceof Float ? Integer.BYTES : Long.BYTES;
  }

  private static QueryExecution queryExecution(TsFileReader reader) throws Exception {
    try {
      Object report = reader.getClass().getMethod("getLastQueryExecutionReport").invoke(reader);
      Object mode = report.getClass().getMethod("getMode").invoke(report);
      Object reason = report.getClass().getMethod("getFallbackReason").invoke(report);
      long selected =
          ((Number) report.getClass().getMethod("getSelectedCiphertextBytes").invoke(report))
              .longValue();
      long available =
          ((Number) report.getClass().getMethod("getAvailableCiphertextBytes").invoke(report))
              .longValue();
      long opened =
          ((Number) report.getClass().getMethod("getOpenedSegmentCount").invoke(report))
              .longValue();
      long physical =
          ((Number) report.getClass().getMethod("getPhysicalBytesRead").invoke(report)).longValue();
      return new QueryExecution(
          mode.toString(), reason.toString(), selected, available, opened, physical);
    } catch (NoSuchMethodException e) {
      return QueryExecution.LEGACY;
    }
  }

  private enum QueryKind {
    TIME,
    PROJECTION,
    VALUE,
    COMBINED,
    PAGINATION,
    COUNT,
    SUM,
    AVG,
    MIN,
    MAX
  }

  private static final class Workload {
    private final String name;
    private final double selectivity;
    private final QueryKind kind;
    private final int fixedCount;

    private Workload(String name, double selectivity, QueryKind kind, int fixedCount) {
      this.name = name;
      this.selectivity = selectivity;
      this.kind = kind;
      this.fixedCount = fixedCount;
    }

    private boolean isAggregation() {
      return kind == QueryKind.COUNT
          || kind == QueryKind.SUM
          || kind == QueryKind.AVG
          || kind == QueryKind.MIN
          || kind == QueryKind.MAX;
    }

    private IExpression expression(Path path, EncodingCase encodingCase, int valueCount) {
      switch (kind) {
        case TIME:
          int count = fixedCount > 0 ? fixedCount : Math.max(1, (int) (valueCount * selectivity));
          int start = selectivity >= 1.0 ? 0 : Math.max(0, (valueCount - count) / 2);
          return new GlobalTimeExpression(TimeFilterApi.between(start, start + count - 1L));
        case VALUE:
          return new SingleSeriesExpression(
              path, encodingCase.halfWindowValueFilter(0, valueCount));
        case COMBINED:
          return BinaryExpression.and(
              new GlobalTimeExpression(TimeFilterApi.between(0, valueCount / 2L - 1)),
              new SingleSeriesExpression(
                  path, encodingCase.halfWindowValueFilter(0, valueCount / 2)));
        default:
          return null;
      }
    }
  }

  private static final class EncodingCase {
    private final String measurement;
    private final TSDataType dataType;
    private final TSEncoding encoding;
    private final String distribution;
    private final double[] externalDoubleValues;

    private EncodingCase(
        String measurement, TSDataType dataType, TSEncoding encoding, String distribution) {
      this(measurement, dataType, encoding, distribution, null);
    }

    private EncodingCase(
        String measurement,
        TSDataType dataType,
        TSEncoding encoding,
        String distribution,
        double[] externalDoubleValues) {
      this.measurement = measurement;
      this.dataType = dataType;
      this.encoding = encoding;
      this.distribution = distribution;
      this.externalDoubleValues = externalDoubleValues;
    }

    private static EncodingCase realSensor(
        String measurement, TSEncoding encoding, String distribution, double[] values) {
      return new EncodingCase(measurement, TSDataType.DOUBLE, encoding, distribution, values);
    }

    private int valueCount(int requested) {
      return externalDoubleValues == null
          ? requested
          : Math.min(requested, externalDoubleValues.length);
    }

    private int intValue(int position) {
      switch (distribution) {
        case "random_walk":
          return position * 2 + ((position * 31) & 15);
        case "jumps":
          return position + (position / 1024) * 100_000;
        default:
          return position * 3;
      }
    }

    private long longValue(int position) {
      switch (distribution) {
        case "alternating":
          return position & 1;
        case "pseudo_random":
          return Integer.toUnsignedLong(position * 1103515245 + 12345) & 1023;
        default:
          return position / 512;
      }
    }

    private float floatValue(int position) {
      return (float) ((position / 512) * 0.25);
    }

    private double doubleValue(int position) {
      if (externalDoubleValues != null) {
        return externalDoubleValues[position];
      }
      return (position / 512) * 0.125;
    }

    private String textValue(int position) {
      int cardinality;
      switch (distribution) {
        case "cardinality_64":
          cardinality = 64;
          break;
        case "high_cardinality":
          cardinality = 4096;
          break;
        default:
          cardinality = 4;
      }
      return String.format(Locale.ROOT, "label-%04d", position % cardinality);
    }

    private org.apache.tsfile.read.filter.basic.Filter halfWindowValueFilter(
        int windowStart, int windowCount) {
      Object threshold;
      switch (dataType) {
        case INT32:
          threshold = intValue(windowStart + windowCount / 2 - 1);
          break;
        case INT64:
          if ("alternating".equals(distribution)) {
            threshold = 0L;
          } else if ("pseudo_random".equals(distribution)) {
            threshold = 511L;
          } else {
            threshold = longValue(windowStart + windowCount / 2 - 1);
          }
          break;
        case FLOAT:
          threshold = floatValue(windowStart + windowCount / 2 - 1);
          break;
        case DOUBLE:
          threshold =
              externalDoubleValues == null
                  ? doubleValue(windowStart + windowCount / 2 - 1)
                  : medianDoubleValue(windowStart, windowCount);
          break;
        case TEXT:
          int cardinality =
              "cardinality_64".equals(distribution)
                  ? 64
                  : ("high_cardinality".equals(distribution) ? 4096 : 4);
          threshold =
              new Binary(
                  String.format(Locale.ROOT, "label-%04d", cardinality / 2 - 1),
                  StandardCharsets.UTF_8);
          break;
        default:
          throw new IllegalStateException();
      }
      return ValueFilterApi.gt(ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, threshold, dataType);
    }

    private double medianDoubleValue(int windowStart, int windowCount) {
      double[] values =
          Arrays.copyOfRange(
              externalDoubleValues, windowStart, Math.addExact(windowStart, windowCount));
      Arrays.sort(values);
      return values[(values.length - 1) / 2];
    }

    private long valueHash(Field field) {
      switch (dataType) {
        case INT32:
          return field.getIntV();
        case INT64:
          return field.getLongV();
        case TEXT:
          return field.getBinaryV().hashCode();
        case FLOAT:
          return Float.floatToRawIntBits(field.getFloatV());
        case DOUBLE:
          return Double.doubleToRawLongBits(field.getDoubleV());
        default:
          throw new IllegalStateException();
      }
    }

    private double numericValue(Field field) {
      switch (dataType) {
        case INT32:
          return field.getIntV();
        case INT64:
          return field.getLongV();
        case FLOAT:
          return field.getFloatV();
        case DOUBLE:
          return field.getDoubleV();
        default:
          return 0;
      }
    }

    private int compare(Field left, Field right) {
      switch (dataType) {
        case INT32:
          return Integer.compare(left.getIntV(), right.getIntV());
        case INT64:
          return Long.compare(left.getLongV(), right.getLongV());
        case FLOAT:
          return Float.compare(left.getFloatV(), right.getFloatV());
        case DOUBLE:
          return Double.compare(left.getDoubleV(), right.getDoubleV());
        case TEXT:
          return left.getBinaryV().compareTo(right.getBinaryV());
        default:
          throw new IllegalStateException();
      }
    }

    private long aggregateValueHash(Object value) {
      if (value instanceof Field) {
        return valueHash((Field) value);
      }
      switch (dataType) {
        case INT32:
          return ((Number) value).intValue();
        case INT64:
          return ((Number) value).longValue();
        case FLOAT:
          return Float.floatToRawIntBits(((Number) value).floatValue());
        case DOUBLE:
          return Double.doubleToRawLongBits(((Number) value).doubleValue());
        case TEXT:
          return ((Binary) value).hashCode();
        default:
          throw new IllegalStateException();
      }
    }

    private long outputBytes(Field field) {
      if (field == null) {
        return 1;
      }
      switch (dataType) {
        case INT32:
        case FLOAT:
          return Integer.BYTES;
        case INT64:
        case DOUBLE:
          return Long.BYTES;
        case TEXT:
          return field.getBinaryV().getLength();
        default:
          throw new IllegalStateException();
      }
    }

    private long logicalRawBytes(int valueCount) {
      long valueBytes;
      switch (dataType) {
        case INT32:
        case FLOAT:
          valueBytes = (long) valueCount * Integer.BYTES;
          break;
        case INT64:
        case DOUBLE:
          valueBytes = (long) valueCount * Long.BYTES;
          break;
        case TEXT:
          valueBytes = 0;
          for (int i = 0; i < valueCount; i++) {
            valueBytes += textValue(i).getBytes(StandardCharsets.UTF_8).length;
          }
          break;
        default:
          throw new IllegalStateException();
      }
      return Math.addExact((long) valueCount * Long.BYTES, valueBytes);
    }

    private String logicalDataSha256(int valueCount) {
      MessageDigest digest;
      try {
        digest = MessageDigest.getInstance("SHA-256");
      } catch (java.security.NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
      ByteBuffer number = ByteBuffer.allocate(Long.BYTES);
      for (int position = 0; position < valueCount; position++) {
        number.clear();
        digest.update(number.putLong(position).array());
        number.clear();
        switch (dataType) {
          case INT32:
            digest.update(number.putLong(intValue(position)).array());
            break;
          case INT64:
            digest.update(number.putLong(longValue(position)).array());
            break;
          case FLOAT:
            digest.update(number.putLong(Float.floatToRawIntBits(floatValue(position))).array());
            break;
          case DOUBLE:
            digest.update(
                number.putLong(Double.doubleToRawLongBits(doubleValue(position))).array());
            break;
          case TEXT:
            byte[] text = textValue(position).getBytes(StandardCharsets.UTF_8);
            number.clear();
            digest.update(number.putLong(text.length).array());
            digest.update(text);
            break;
          default:
            throw new IllegalStateException();
        }
      }
      return hex(digest.digest());
    }
  }

  private static final class QueryOutcome {
    private final long rows;
    private final long checksum;
    private final long outputBytes;
    private final long selectedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;
    private final long authenticatedBytesOpened;
    private final String executionMode;
    private final String fallbackReason;
    private final String aggregationExecutionLayer;

    private QueryOutcome(
        long rows,
        long checksum,
        long outputBytes,
        long selectedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount,
        long authenticatedBytesOpened,
        String executionMode,
        String fallbackReason,
        String aggregationExecutionLayer) {
      this.rows = rows;
      this.checksum = checksum;
      this.outputBytes = outputBytes;
      this.selectedCiphertextBytes = selectedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.openedSegmentCount = openedSegmentCount;
      this.authenticatedBytesOpened = authenticatedBytesOpened;
      this.executionMode = executionMode;
      this.fallbackReason = fallbackReason;
      this.aggregationExecutionLayer = aggregationExecutionLayer;
    }
  }

  private static final class QueryExecution {
    private static final QueryExecution LEGACY =
        new QueryExecution("LEGACY_V4", "NONE", 0, 0, 0, 0);

    private final String executionMode;
    private final String fallbackReason;
    private final long selectedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;
    private final long authenticatedBytesOpened;

    private QueryExecution(
        String executionMode,
        String fallbackReason,
        long selectedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount,
        long authenticatedBytesOpened) {
      if (selectedCiphertextBytes < 0
          || availableCiphertextBytes < selectedCiphertextBytes
          || openedSegmentCount < 0
          || authenticatedBytesOpened < 0) {
        throw new IllegalArgumentException("Invalid authenticated query telemetry");
      }
      this.executionMode = executionMode;
      this.fallbackReason = fallbackReason;
      this.selectedCiphertextBytes = selectedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.openedSegmentCount = openedSegmentCount;
      this.authenticatedBytesOpened = authenticatedBytesOpened;
    }
  }

  private static final class WorkerResult {
    private final long[] latencies;
    private final long allocatedBytes;
    private final long rows;
    private final long checksum;
    private final long outputBytes;
    private final long selectedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;
    private final long authenticatedBytesOpened;
    private final String executionMode;
    private final String fallbackReason;
    private final String aggregationExecutionLayer;

    private WorkerResult(
        long[] latencies,
        long allocatedBytes,
        long rows,
        long checksum,
        long outputBytes,
        long selectedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount,
        long authenticatedBytesOpened,
        String executionMode,
        String fallbackReason,
        String aggregationExecutionLayer) {
      this.latencies = latencies;
      this.allocatedBytes = allocatedBytes;
      this.rows = rows;
      this.checksum = checksum;
      this.outputBytes = outputBytes;
      this.selectedCiphertextBytes = selectedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.openedSegmentCount = openedSegmentCount;
      this.authenticatedBytesOpened = authenticatedBytesOpened;
      this.executionMode = executionMode;
      this.fallbackReason = fallbackReason;
      this.aggregationExecutionLayer = aggregationExecutionLayer;
    }
  }

  private static final class Measurement {
    private final long rows;
    private final long checksum;
    private final double qps;
    private final long medianLatencyNanos;
    private final long p95LatencyNanos;
    private final long p99LatencyNanos;
    private final long allocatedBytes;
    private final long peakHeapBytes;
    private final long peakOldGenBytes;
    private final long rssBytes;
    private final long directBufferBytes;
    private final long gcTimeMillis;
    private final long gcCollections;
    private final long selectedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;
    private final long authenticatedBytesOpened;
    private final long directoryCacheHits;
    private final long directoryCacheMisses;
    private final long queryFallbacks;
    private final long elapsedNanos;
    private final long processCpuNanos;
    private final long physicalBytesRead;
    private final long outputBytes;
    private final String executionMode;
    private final String fallbackReason;
    private final String aggregationExecutionLayer;

    private Measurement(
        long rows,
        long checksum,
        double qps,
        long medianLatencyNanos,
        long p95LatencyNanos,
        long p99LatencyNanos,
        long allocatedBytes,
        long peakHeapBytes,
        long peakOldGenBytes,
        long rssBytes,
        long directBufferBytes,
        long gcTimeMillis,
        long gcCollections,
        long selectedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount,
        long authenticatedBytesOpened,
        long directoryCacheHits,
        long directoryCacheMisses,
        long queryFallbacks,
        long elapsedNanos,
        long processCpuNanos,
        long physicalBytesRead,
        long outputBytes,
        String executionMode,
        String fallbackReason,
        String aggregationExecutionLayer) {
      this.rows = rows;
      this.checksum = checksum;
      this.qps = qps;
      this.medianLatencyNanos = medianLatencyNanos;
      this.p95LatencyNanos = p95LatencyNanos;
      this.p99LatencyNanos = p99LatencyNanos;
      this.allocatedBytes = allocatedBytes;
      this.peakHeapBytes = peakHeapBytes;
      this.peakOldGenBytes = peakOldGenBytes;
      this.rssBytes = rssBytes;
      this.directBufferBytes = directBufferBytes;
      this.gcTimeMillis = gcTimeMillis;
      this.gcCollections = gcCollections;
      this.selectedCiphertextBytes = selectedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.openedSegmentCount = openedSegmentCount;
      this.authenticatedBytesOpened = authenticatedBytesOpened;
      this.directoryCacheHits = directoryCacheHits;
      this.directoryCacheMisses = directoryCacheMisses;
      this.queryFallbacks = queryFallbacks;
      this.elapsedNanos = elapsedNanos;
      this.processCpuNanos = processCpuNanos;
      this.physicalBytesRead = physicalBytesRead;
      this.outputBytes = outputBytes;
      this.executionMode = executionMode;
      this.fallbackReason = fallbackReason;
      this.aggregationExecutionLayer = aggregationExecutionLayer;
    }
  }

  private static final class TelemetryCounters {
    private static final TelemetryCounters ZERO = new TelemetryCounters(0, 0, 0);

    private final long directoryCacheHits;
    private final long directoryCacheMisses;
    private final long queryFallbacks;

    private TelemetryCounters(
        long directoryCacheHits, long directoryCacheMisses, long queryFallbacks) {
      this.directoryCacheHits = directoryCacheHits;
      this.directoryCacheMisses = directoryCacheMisses;
      this.queryFallbacks = queryFallbacks;
    }

    private TelemetryCounters minus(TelemetryCounters before) {
      return new TelemetryCounters(
          Math.max(0, directoryCacheHits - before.directoryCacheHits),
          Math.max(0, directoryCacheMisses - before.directoryCacheMisses),
          Math.max(0, queryFallbacks - before.queryFallbacks));
    }
  }
}
