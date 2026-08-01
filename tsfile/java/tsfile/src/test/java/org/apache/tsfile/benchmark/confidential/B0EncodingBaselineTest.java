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

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.encoding.decoder.Decoder;
import org.apache.tsfile.encoding.decoder.DeltaBinaryDecoder;
import org.apache.tsfile.encoding.decoder.DictionaryDecoder;
import org.apache.tsfile.encoding.decoder.FloatDecoder;
import org.apache.tsfile.encoding.decoder.LongRleDecoder;
import org.apache.tsfile.encoding.encoder.DeltaBinaryEncoder;
import org.apache.tsfile.encoding.encoder.DictionaryEncoder;
import org.apache.tsfile.encoding.encoder.FloatEncoder;
import org.apache.tsfile.encoding.encoder.LongRleEncoder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.utils.Binary;

import org.junit.Assume;
import org.junit.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.IntFunction;
import java.util.function.IntToDoubleFunction;
import java.util.function.IntToLongFunction;
import java.util.function.IntUnaryOperator;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Small, opt-in M0 baseline for the encoded-column paths used by confidential segments.
 *
 * <p>This is not the G1/G2/G3 acceptance benchmark. It exists to pin the B0 environment and catch
 * order-of-magnitude changes while the final randomized end-to-end harness is being built. Enable
 * it with {@code -Dconfidential.baseline.enabled=true}.
 */
public class B0EncodingBaselineTest {

  private static final int VALUE_COUNT = 131_072;
  private static final int WARMUP_ITERATIONS = 3;
  private static final int MEASURED_ITERATIONS = 10;

  @Test
  public void testFullPayloadMatrixHasUniqueKeysAndRoundTrips() throws Exception {
    boolean hasSensor = !System.getProperty("confidential.m8.sensorCsv", "").trim().isEmpty();
    List<EncodedPayload> payloads = payloads(4_096);
    assertEquals(hasSensor ? 12 : 11, payloads.size());
    Set<String> keys = new HashSet<>();
    for (EncodedPayload payload : payloads) {
      assertTrue(keys.add(payload.encoding + "/" + payload.dataType + "/" + payload.distribution));
      assertEquals(
          payload.valueCount, decode(payload.newDecoder(), payload.dataType, payload.encoded));
    }
  }

  @Test
  public void measureEncodingBaselines() throws Exception {
    Assume.assumeTrue(Boolean.getBoolean("confidential.baseline.enabled"));

    List<String> rows = new ArrayList<>();
    rows.add(
        "baseline,commit,encoding,data_type,distribution,logical_values,logical_raw_bytes,"
            + "encoded_plaintext_bytes,c_payload,median_decode_mib_per_second,"
            + "median_allocated_bytes,payload_sha256");
    for (EncodedPayload payload : payloads(VALUE_COUNT)) {
      rows.add(measure(payload));
    }
    String csv = String.join(System.lineSeparator(), rows) + System.lineSeparator();
    System.out.print(csv);
    String outputProperty = System.getProperty("confidential.baseline.output", "").trim();
    if (!outputProperty.isEmpty()) {
      Path output = Path.of(outputProperty).toAbsolutePath().normalize();
      if (output.getParent() != null) {
        Files.createDirectories(output.getParent());
      }
      Files.writeString(output, csv);
    }
  }

  static List<EncodedPayload> payloads(int valueCount) throws Exception {
    if (valueCount <= 0) {
      throw new IllegalArgumentException("G2 value count must be positive");
    }
    List<EncodedPayload> payloads = new ArrayList<>();
    payloads.add(
        intTs2DiffPayload("stable", valueCount, position -> Math.multiplyExact(position, 3)));
    payloads.add(
        intTs2DiffPayload(
            "random_walk", valueCount, position -> position * 2 + ((position * 31) & 15)));
    payloads.add(
        intTs2DiffPayload(
            "jumps", valueCount, position -> position + (position / 1_024) * 100_000));
    payloads.add(longRlePayload("long_runs", valueCount, position -> position / 512L));
    payloads.add(longRlePayload("alternating", valueCount, position -> position & 1L));
    payloads.add(
        longRlePayload(
            "pseudo_random",
            valueCount,
            position -> Integer.toUnsignedLong(position * 1_103_515_245 + 12_345) & 1_023));
    payloads.add(floatRlePayload("long_runs", valueCount, position -> (position / 512) * 0.25));
    payloads.add(doubleRlePayload("long_runs", valueCount, position -> (position / 512) * 0.125));
    payloads.add(dictionaryPayload("cardinality_4", valueCount, 4));
    payloads.add(dictionaryPayload("cardinality_64", valueCount, 64));
    payloads.add(dictionaryPayload("high_cardinality", valueCount, 4_096));
    double[] sensorValues = sensorValues();
    if (sensorValues != null) {
      payloads.add(
          new EncodedPayload(
              TSEncoding.TS_2DIFF,
              TSDataType.DOUBLE,
              "nab_machine_temperature_system_failure",
              sensorValues.length,
              (long) sensorValues.length * Double.BYTES,
              encodeFloatingPoint(TSEncoding.TS_2DIFF, TSDataType.DOUBLE, sensorValues),
              () -> new FloatDecoder(TSEncoding.TS_2DIFF, TSDataType.DOUBLE)));
    }
    return payloads;
  }

  private static EncodedPayload intTs2DiffPayload(
      String distribution, int valueCount, IntUnaryOperator values) {
    DeltaBinaryEncoder.IntDeltaEncoder encoder = new DeltaBinaryEncoder.IntDeltaEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int i = 0; i < valueCount; i++) {
      encoder.encode(values.applyAsInt(i), output);
    }
    encoder.flush(output);
    return new EncodedPayload(
        TSEncoding.TS_2DIFF,
        TSDataType.INT32,
        distribution,
        valueCount,
        (long) valueCount * Integer.BYTES,
        output.toByteArray(),
        DeltaBinaryDecoder.IntDeltaDecoder::new);
  }

  private static EncodedPayload longRlePayload(
      String distribution, int valueCount, IntToLongFunction values) throws Exception {
    LongRleEncoder encoder = new LongRleEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int i = 0; i < valueCount; i++) {
      encoder.encode(values.applyAsLong(i), output);
    }
    encoder.flush(output);
    return new EncodedPayload(
        TSEncoding.RLE,
        TSDataType.INT64,
        distribution,
        valueCount,
        (long) valueCount * Long.BYTES,
        output.toByteArray(),
        LongRleDecoder::new);
  }

  private static EncodedPayload floatRlePayload(
      String distribution, int valueCount, IntToDoubleFunction values) throws Exception {
    double[] encodedValues = new double[valueCount];
    for (int i = 0; i < valueCount; i++) {
      encodedValues[i] = (float) values.applyAsDouble(i);
    }
    return new EncodedPayload(
        TSEncoding.RLE,
        TSDataType.FLOAT,
        distribution,
        valueCount,
        (long) valueCount * Float.BYTES,
        encodeFloatingPoint(TSEncoding.RLE, TSDataType.FLOAT, encodedValues),
        () -> new FloatDecoder(TSEncoding.RLE, TSDataType.FLOAT));
  }

  private static EncodedPayload doubleRlePayload(
      String distribution, int valueCount, IntToDoubleFunction values) throws Exception {
    double[] encodedValues = new double[valueCount];
    for (int i = 0; i < valueCount; i++) {
      encodedValues[i] = values.applyAsDouble(i);
    }
    return new EncodedPayload(
        TSEncoding.RLE,
        TSDataType.DOUBLE,
        distribution,
        valueCount,
        (long) valueCount * Double.BYTES,
        encodeFloatingPoint(TSEncoding.RLE, TSDataType.DOUBLE, encodedValues),
        () -> new FloatDecoder(TSEncoding.RLE, TSDataType.DOUBLE));
  }

  private static EncodedPayload dictionaryPayload(
      String distribution, int valueCount, int cardinality) {
    DictionaryEncoder encoder = new DictionaryEncoder();
    IntFunction<Binary> values =
        position ->
            new Binary(
                String.format(Locale.ROOT, "label-%04d", position % cardinality),
                StandardCharsets.UTF_8);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    long logicalBytes = 0;
    for (int i = 0; i < valueCount; i++) {
      Binary value = values.apply(i);
      encoder.encode(value, output);
      logicalBytes += value.getLength();
    }
    encoder.flush(output);
    return new EncodedPayload(
        TSEncoding.DICTIONARY,
        TSDataType.TEXT,
        distribution,
        valueCount,
        logicalBytes,
        output.toByteArray(),
        DictionaryDecoder::new);
  }

  private static byte[] encodeFloatingPoint(
      TSEncoding encoding, TSDataType dataType, double[] values) throws Exception {
    FloatEncoder encoder =
        new FloatEncoder(
            encoding, dataType, TSFileDescriptor.getInstance().getConfig().getFloatPrecision());
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (double value : values) {
      if (dataType == TSDataType.FLOAT) {
        encoder.encode((float) value, output);
      } else {
        encoder.encode(value, output);
      }
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static double[] sensorValues() throws Exception {
    String sourceProperty = System.getProperty("confidential.m8.sensorCsv", "").trim();
    if (sourceProperty.isEmpty()) {
      return null;
    }
    Path source = Path.of(sourceProperty).toAbsolutePath().normalize();
    if (!Files.isRegularFile(source)) {
      throw new IllegalStateException("Missing G2 real sensor CSV: " + source);
    }
    List<Double> values = new ArrayList<>();
    try (BufferedReader reader = Files.newBufferedReader(source, StandardCharsets.UTF_8)) {
      if (!"timestamp,value".equals(reader.readLine())) {
        throw new IllegalArgumentException("Unexpected G2 real sensor CSV header");
      }
      String line;
      while ((line = reader.readLine()) != null) {
        int separator = line.lastIndexOf(',');
        if (separator <= 0 || separator == line.length() - 1) {
          throw new IllegalArgumentException("Malformed G2 real sensor CSV row");
        }
        double value = Double.parseDouble(line.substring(separator + 1));
        if (!Double.isFinite(value)) {
          throw new IllegalArgumentException("Non-finite G2 real sensor value");
        }
        values.add(value);
      }
    }
    if (values.size() < 1_024 || values.size() > 1_000_000) {
      throw new IllegalArgumentException("Unexpected G2 real sensor row count: " + values.size());
    }
    double[] result = new double[values.size()];
    for (int i = 0; i < values.size(); i++) {
      result[i] = values.get(i);
    }
    return result;
  }

  private static String measure(EncodedPayload payload) throws Exception {
    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
      assertEquals(
          payload.valueCount, decode(payload.newDecoder(), payload.dataType, payload.encoded));
    }

    long[] elapsedNanos = new long[MEASURED_ITERATIONS];
    long[] allocatedBytes = new long[MEASURED_ITERATIONS];
    com.sun.management.ThreadMXBean allocationBean = allocationBean();
    long threadId = Thread.currentThread().getId();
    for (int i = 0; i < MEASURED_ITERATIONS; i++) {
      long allocatedBefore = allocatedBytes(allocationBean, threadId);
      long start = System.nanoTime();
      int decodedValues = decode(payload.newDecoder(), payload.dataType, payload.encoded);
      elapsedNanos[i] = System.nanoTime() - start;
      allocatedBytes[i] = allocatedBytes(allocationBean, threadId) - allocatedBefore;
      assertEquals(payload.valueCount, decodedValues);
    }

    Arrays.sort(elapsedNanos);
    Arrays.sort(allocatedBytes);
    long medianNanos = elapsedNanos[elapsedNanos.length / 2];
    long medianAllocated = allocatedBytes[allocatedBytes.length / 2];
    double throughputMiBPerSecond =
        payload.logicalRawBytes / (1024.0 * 1024.0) / (medianNanos / 1_000_000_000.0);
    double compressionRatio = payload.logicalRawBytes / (double) payload.encoded.length;

    System.out.printf(
        "CONFIDENTIAL_B0_MICRO,%s,%s,%s,%d,%d,%d,%.6f,%.6f,%d%n",
        payload.encoding,
        payload.dataType,
        payload.distribution,
        payload.valueCount,
        payload.logicalRawBytes,
        payload.encoded.length,
        compressionRatio,
        throughputMiBPerSecond,
        medianAllocated);
    return String.format(
        Locale.ROOT,
        "B0,%s,%s,%s,%s,%d,%d,%d,%.9f,%.9f,%d,%s",
        System.getProperty("confidential.baseline.commit", "7894a9a"),
        payload.encoding,
        payload.dataType,
        payload.distribution,
        payload.valueCount,
        payload.logicalRawBytes,
        payload.encoded.length,
        compressionRatio,
        throughputMiBPerSecond,
        medianAllocated,
        hex(MessageDigest.getInstance("SHA-256").digest(payload.encoded)));
  }

  private static String hex(byte[] value) {
    StringBuilder result = new StringBuilder(value.length * 2);
    for (byte element : value) {
      result.append(String.format(Locale.ROOT, "%02x", Byte.toUnsignedInt(element)));
    }
    return result.toString();
  }

  private static int decode(Decoder decoder, TSDataType dataType, byte[] encoded) throws Exception {
    ByteBuffer input = ByteBuffer.wrap(encoded);
    int decodedValues = 0;
    while (decoder.hasNext(input)) {
      Column column = decoder.readColumn(input, dataType);
      decodedValues += column.getPositionCount();
    }
    return decodedValues;
  }

  private static com.sun.management.ThreadMXBean allocationBean() {
    java.lang.management.ThreadMXBean bean = ManagementFactory.getThreadMXBean();
    if (!(bean instanceof com.sun.management.ThreadMXBean)) {
      return null;
    }
    com.sun.management.ThreadMXBean allocationBean = (com.sun.management.ThreadMXBean) bean;
    if (allocationBean.isThreadAllocatedMemorySupported()
        && !allocationBean.isThreadAllocatedMemoryEnabled()) {
      allocationBean.setThreadAllocatedMemoryEnabled(true);
    }
    return allocationBean.isThreadAllocatedMemorySupported() ? allocationBean : null;
  }

  private static long allocatedBytes(com.sun.management.ThreadMXBean bean, long threadId) {
    return bean == null ? 0 : bean.getThreadAllocatedBytes(threadId);
  }

  static final class EncodedPayload {
    final TSEncoding encoding;
    final TSDataType dataType;
    final String distribution;
    final int valueCount;
    final long logicalRawBytes;
    final byte[] encoded;
    private final DecoderFactory decoderFactory;

    private EncodedPayload(
        TSEncoding encoding,
        TSDataType dataType,
        String distribution,
        int valueCount,
        long logicalRawBytes,
        byte[] encoded,
        DecoderFactory decoderFactory) {
      this.encoding = encoding;
      this.dataType = dataType;
      this.distribution = distribution;
      this.valueCount = valueCount;
      this.logicalRawBytes = logicalRawBytes;
      this.encoded = encoded;
      this.decoderFactory = decoderFactory;
    }

    Decoder newDecoder() {
      return decoderFactory.create();
    }
  }

  @FunctionalInterface
  interface DecoderFactory {
    Decoder create();
  }
}
