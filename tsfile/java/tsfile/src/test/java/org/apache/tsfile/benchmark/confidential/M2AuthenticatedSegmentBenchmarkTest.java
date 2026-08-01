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
import org.apache.tsfile.encoding.decoder.Decoder;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainerCodec;
import org.apache.tsfile.encrypt.segment.EncryptedSegment;
import org.apache.tsfile.encrypt.segment.FileCryptoContext;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentDirectory;
import org.apache.tsfile.encrypt.segment.SegmentHashes;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;

import org.junit.Assume;
import org.junit.Test;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * M2 contract and opt-in microbenchmark for the encoding-agnostic authenticated-segment path.
 *
 * <p>The always-on test feeds real RLE, Dictionary and TS_2DIFF encoder output through the same
 * direct-buffer, directory, AEAD and verified-input adapter path. The opt-in benchmark emits raw
 * per-repetition correctness, throughput, payload compression, storage and allocation fields. It is
 * infrastructure evidence only and is not a G1/G2/G3 system-level acceptance result. Enable it with
 * {@code -Dconfidential.m2.benchmark.enabled=true}; optionally set {@code
 * -Dconfidential.m2.benchmark.output=/absolute/path/to/raw.csv}. Passing the verified {@code
 * -Dconfidential.m8.sensorCsv} also adds the real DOUBLE/TS_2DIFF payload used by the full M8
 * profile.
 */
public class M2AuthenticatedSegmentBenchmarkTest {

  private static final byte[] FILE_ID = hex("102132435465768798a9bacbdcedfe0f");
  private static final byte[] ROOT_DEK =
      hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x6B);
  private static final long FILE_EPOCH = 73;
  private static final int KEY_EPOCH = 1;
  private static final int NONCE_DOMAIN = 0x4d320001;

  @Test
  public void testAdaptersConsumeOnlyVerifiedDirectBufferInput() throws Exception {
    List<SyntheticPayload> payloads = payloads(4_096);
    try (FileCryptoContext context = context()) {
      for (int i = 0; i < payloads.size(); i++) {
        RunResult result = runOnce(payloads.get(i), context, i, 1_000L + i, LeakageMode.STRICT);
        assertEquals(payloads.get(i).valueCount, result.decodedValues);
        assertEquals(payloads.get(i).encoded.length, result.encodedPlaintextBytes);
      }
    }
  }

  @Test
  public void measureUnifiedCorrectnessThroughputCompressionAndMemory() throws Exception {
    Assume.assumeTrue(Boolean.getBoolean("confidential.m2.benchmark.enabled"));
    int valueCount = Integer.getInteger("confidential.m2.benchmark.values", 131_072);
    int warmups = Integer.getInteger("confidential.m2.benchmark.warmups", 3);
    int repetitions = Integer.getInteger("confidential.m2.benchmark.repetitions", 10);
    LeakageMode mode =
        LeakageMode.valueOf(
            System.getProperty("confidential.m2.benchmark.leakage", "STRICT")
                .toUpperCase(Locale.ROOT));
    List<String> rows = new ArrayList<>();
    rows.add(
        "design_id,variant,leakage_mode,encoding,data_type,distribution,repetition,value_count,"
            + "logical_raw_bytes,encoded_plaintext_bytes,container_bytes,c_payload,"
            + "storage_amplification,seal_nanos,open_decode_nanos,total_nanos,"
            + "throughput_mib_per_second,allocated_bytes,payload_sha256,decoded_values");

    com.sun.management.ThreadMXBean allocationBean = allocationBean();
    long threadId = Thread.currentThread().getId();
    try (FileCryptoContext context = context()) {
      List<SyntheticPayload> payloads = payloads(valueCount);
      for (int payloadIndex = 0; payloadIndex < payloads.size(); payloadIndex++) {
        SyntheticPayload payload = payloads.get(payloadIndex);
        long baseCounter = 100_000L + payloadIndex * 10_000L;
        for (int i = 0; i < warmups; i++) {
          RunResult result = runOnce(payload, context, payloadIndex, baseCounter + i, mode);
          assertEquals(payload.valueCount, result.decodedValues);
        }
        for (int repetition = 0; repetition < repetitions; repetition++) {
          long allocatedBefore = allocatedBytes(allocationBean, threadId);
          RunResult result =
              runOnce(payload, context, payloadIndex, baseCounter + warmups + repetition, mode);
          long allocated = allocatedBytes(allocationBean, threadId) - allocatedBefore;
          assertEquals(payload.valueCount, result.decodedValues);
          double compressionRatio = payload.logicalRawBytes / (double) payload.encoded.length;
          double storageAmplification = result.containerBytes / (double) payload.encoded.length;
          double throughput =
              payload.logicalRawBytes / (1024.0 * 1024.0) / (result.totalNanos / 1_000_000_000.0);
          rows.add(
              String.format(
                  Locale.ROOT,
                  "CCDB-AS-1.0,M2_AUTHENTICATED_SEGMENT,%s,%s,%s,%s,%d,%d,%d,%d,%d,"
                      + "%.9f,%.9f,%d,%d,%d,%.9f,%d,%s,%d",
                  mode,
                  payload.encoding,
                  payload.dataType,
                  payload.distribution,
                  repetition,
                  payload.valueCount,
                  payload.logicalRawBytes,
                  result.encodedPlaintextBytes,
                  result.containerBytes,
                  compressionRatio,
                  storageAmplification,
                  result.sealNanos,
                  result.openDecodeNanos,
                  result.totalNanos,
                  throughput,
                  allocated,
                  hex(SegmentHashes.sha256(ByteBuffer.wrap(payload.encoded))),
                  result.decodedValues));
        }
      }
    }

    String csv = String.join(System.lineSeparator(), rows) + System.lineSeparator();
    System.out.print(csv);
    String outputProperty = System.getProperty("confidential.m2.benchmark.output", "").trim();
    if (!outputProperty.isEmpty()) {
      Path output = Path.of(outputProperty).toAbsolutePath().normalize();
      if (output.getParent() != null) {
        Files.createDirectories(output.getParent());
      }
      Files.writeString(output, csv);
    }
  }

  private static RunResult runOnce(
      SyntheticPayload payload,
      FileCryptoContext context,
      int pageOrdinal,
      long nonceCounter,
      LeakageMode mode)
      throws Exception {
    PageIdentity identity =
        new PageIdentity(FILE_ID, FILE_EPOCH, 1, 0, 0, pageOrdinal, 0, MEASUREMENT);
    SegmentDescriptor descriptor =
        SegmentDescriptor.builder()
            .segmentKind(payload.kind)
            .fileId(FILE_ID)
            .fileEpoch(FILE_EPOCH)
            .manifestGeneration(1)
            .keyEpoch(KEY_EPOCH)
            .chunkGroupOrdinal(0)
            .chunkOrdinal(0)
            .pageOrdinal(pageOrdinal)
            .columnOrdinal(0)
            .measurementIdentityCommitment(MEASUREMENT)
            .encodingId(payload.encodingId)
            .dataTypeId(payload.dataTypeId)
            .compressionId(0)
            .segmentOrdinal(0)
            .logicalStart(0)
            .logicalCount(payload.valueCount)
            .ciphertextOffset(0)
            .ciphertextLength(payload.encoded.length + SegmentDescriptor.GCM_TAG_SIZE)
            .plaintextLength(payload.encoded.length)
            .nonceCounter(nonceCounter)
            .codecParameters(0, 0)
            .build();

    ByteBuffer directPlaintext = ByteBuffer.allocateDirect(payload.encoded.length);
    directPlaintext.put(payload.encoded).flip();
    AuthenticatedSegmentCodec segmentCodec = new AuthenticatedSegmentCodec(context);
    AuthenticatedSegmentContainerCodec containerCodec =
        new AuthenticatedSegmentContainerCodec(context);

    long sealStart = System.nanoTime();
    EncryptedSegment encrypted = segmentCodec.seal(descriptor, directPlaintext);
    SegmentDirectory directory =
        SegmentDirectory.builder(identity)
            .logicalRange(0, payload.valueCount)
            .ciphertextAreaLength(descriptor.getCiphertextLength())
            .addEntry(
                new SegmentDirectory.Entry(
                    descriptor, SegmentHashes.sha256(encrypted.getCiphertext())))
            .build();
    ByteBuffer container =
        containerCodec.seal(directory, List.of(encrypted), mode, KEY_EPOCH, nonceCounter);
    int containerBytes = container.remaining();
    long sealNanos = System.nanoTime() - sealStart;

    long openStart = System.nanoTime();
    ByteBuffer directContainer = ByteBuffer.allocateDirect(containerBytes);
    directContainer.put(container.duplicate()).flip();
    AuthenticatedSegmentContainer opened = containerCodec.open(directContainer, identity);
    int decodedValues;
    try (VerifiedCompressedSegment verified = segmentCodec.open(opened.getSegments().get(0))) {
      assertArrayEquals(payload.encoded, bytes(verified.getPlaintext()));
      decodedValues = payload.adapter.decode(verified);
    }
    long openDecodeNanos = System.nanoTime() - openStart;
    return new RunResult(
        payload.encoded.length, containerBytes, decodedValues, sealNanos, openDecodeNanos);
  }

  private static List<SyntheticPayload> payloads(int valueCount) throws Exception {
    List<SyntheticPayload> payloads = new ArrayList<>();
    for (B0EncodingBaselineTest.EncodedPayload encodedPayload :
        B0EncodingBaselineTest.payloads(valueCount)) {
      SegmentKind kind = segmentKind(encodedPayload.encoding);
      payloads.add(
          new SyntheticPayload(
              encodedPayload.encoding.toString(),
              encodedPayload.dataType.toString(),
              encodedPayload.distribution,
              kind,
              Byte.toUnsignedInt(encodedPayload.encoding.serialize()),
              Byte.toUnsignedInt(encodedPayload.dataType.serialize()),
              encodedPayload.valueCount,
              encodedPayload.logicalRawBytes,
              encodedPayload.encoded,
              new VerifiedDecoderAdapter(
                  kind, encodedPayload::newDecoder, encodedPayload.dataType)));
    }
    return payloads;
  }

  private static SegmentKind segmentKind(TSEncoding encoding) {
    switch (encoding) {
      case RLE:
        return SegmentKind.RLE_RUNS;
      case DICTIONARY:
        return SegmentKind.DICT_IDS;
      case TS_2DIFF:
        return SegmentKind.TS2DIFF_PACKS;
      default:
        throw new IllegalArgumentException("Unsupported G2 encoding: " + encoding);
    }
  }

  private static int decode(Decoder decoder, TSDataType dataType, ByteBuffer input)
      throws Exception {
    ByteBuffer encoded = input.duplicate();
    int decodedValues = 0;
    while (decoder.hasNext(encoded)) {
      Column column = decoder.readColumn(encoded, dataType);
      decodedValues += column.getPositionCount();
    }
    return decodedValues;
  }

  private static FileCryptoContext context() {
    FileCryptoContext context = new FileCryptoContext(FILE_ID, FILE_EPOCH, ROOT_DEK);
    context.registerEpoch(KEY_EPOCH, NONCE_DOMAIN);
    return context;
  }

  private static byte[] bytes(ByteBuffer input) {
    ByteBuffer copy = input.duplicate();
    byte[] result = new byte[copy.remaining()];
    copy.get(result);
    return result;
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

  private static byte[] repeated(int length, byte value) {
    byte[] result = new byte[length];
    Arrays.fill(result, value);
    return result;
  }

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
    }
    return result;
  }

  private static String hex(byte[] value) {
    StringBuilder result = new StringBuilder(value.length * 2);
    for (byte current : value) {
      result.append(String.format(Locale.ROOT, "%02x", current & 0xff));
    }
    return result.toString();
  }

  @FunctionalInterface
  private interface DecoderFactory {
    Decoder create();
  }

  private interface SyntheticAdapter {
    int decode(VerifiedCompressedSegment verified) throws Exception;
  }

  private static final class VerifiedDecoderAdapter implements SyntheticAdapter {
    private final SegmentKind expectedKind;
    private final DecoderFactory decoderFactory;
    private final TSDataType dataType;

    private VerifiedDecoderAdapter(
        SegmentKind expectedKind, DecoderFactory decoderFactory, TSDataType dataType) {
      this.expectedKind = expectedKind;
      this.decoderFactory = decoderFactory;
      this.dataType = dataType;
    }

    @Override
    public int decode(VerifiedCompressedSegment verified) throws Exception {
      assertEquals(expectedKind, verified.getDescriptor().getSegmentKind());
      return M2AuthenticatedSegmentBenchmarkTest.decode(
          decoderFactory.create(), dataType, verified.getPlaintext());
    }
  }

  private static final class SyntheticPayload {
    private final String encoding;
    private final String dataType;
    private final String distribution;
    private final SegmentKind kind;
    private final int encodingId;
    private final int dataTypeId;
    private final int valueCount;
    private final long logicalRawBytes;
    private final byte[] encoded;
    private final SyntheticAdapter adapter;

    private SyntheticPayload(
        String encoding,
        String dataType,
        String distribution,
        SegmentKind kind,
        int encodingId,
        int dataTypeId,
        int valueCount,
        long logicalRawBytes,
        byte[] encoded,
        SyntheticAdapter adapter) {
      this.encoding = encoding;
      this.dataType = dataType;
      this.distribution = distribution;
      this.kind = kind;
      this.encodingId = encodingId;
      this.dataTypeId = dataTypeId;
      this.valueCount = valueCount;
      this.logicalRawBytes = logicalRawBytes;
      this.encoded = encoded;
      this.adapter = adapter;
    }
  }

  private static final class RunResult {
    private final int encodedPlaintextBytes;
    private final int containerBytes;
    private final int decodedValues;
    private final long sealNanos;
    private final long openDecodeNanos;
    private final long totalNanos;

    private RunResult(
        int encodedPlaintextBytes,
        int containerBytes,
        int decodedValues,
        long sealNanos,
        long openDecodeNanos) {
      this.encodedPlaintextBytes = encodedPlaintextBytes;
      this.containerBytes = containerBytes;
      this.decodedValues = decodedValues;
      this.sealNanos = sealNanos;
      this.openDecodeNanos = openDecodeNanos;
      this.totalNanos = sealNanos + openDecodeNanos;
    }
  }
}
