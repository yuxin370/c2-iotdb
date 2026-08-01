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
import org.apache.tsfile.encoding.encoder.IntRleEncoder;
import org.apache.tsfile.encoding.segment.AuthenticatedEncodingPageCodec;
import org.apache.tsfile.encoding.segment.EncodingAnalysis;
import org.apache.tsfile.encoding.segment.RleSegmentAdapter;
import org.apache.tsfile.encoding.segment.SegmentPolicy;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentSelector;
import org.apache.tsfile.encrypt.segment.FileCryptoContext;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.NonceAllocator;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.SegmentSelection;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;

import org.junit.Assume;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.junit.Assert.assertEquals;

/** Opt-in, reproducible M4 report for RLE target size and authentication-tag amplification. */
public class M4RleSegmentBenchmarkTest {

  private static final byte[] FILE_ID = hex("20112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x7C);
  private static final long FILE_EPOCH = 94;
  private static final int KEY_EPOCH = 1;
  private static final int NONCE_DOMAIN = 0x4d340002;

  @Test
  public void measureRleTagAmplificationByTargetSize() throws Exception {
    Assume.assumeTrue(Boolean.getBoolean("confidential.m4.benchmark.enabled"));
    int valueCount = Integer.getInteger("confidential.m4.benchmark.values", 131_072);
    List<Dataset> datasets = new ArrayList<>();
    datasets.add(new Dataset("long_runs_512", values(valueCount, false)));
    datasets.add(new Dataset("alternating_bitpacked", values(valueCount, true)));
    List<PolicyCase> policies = new ArrayList<>();
    policies.add(new PolicyCase("one_natural_run", SegmentPolicy.oneNaturalUnit()));
    for (int kib : new int[] {4, 8, 16, 32, 64}) {
      policies.add(new PolicyCase(kib + "_kib", SegmentPolicy.targetBytes(kib * 1024)));
    }
    List<String> rows = new ArrayList<>();
    rows.add(
        "design_id,encoding,distribution,target,logical_values,encoded_plaintext_bytes,"
            + "natural_run_segments,data_segments,total_segments,tag_bytes,tag_amplification,"
            + "container_bytes,storage_amplification,decoded_values");
    for (int datasetIndex = 0; datasetIndex < datasets.size(); datasetIndex++) {
      Dataset dataset = datasets.get(datasetIndex);
      byte[] encoded = encode(dataset.values);
      int naturalRunSegments = policiesRunCount(encoded);
      for (int i = 0; i < policies.size(); i++) {
        PolicyCase policyCase = policies.get(i);
        int pageOrdinal = datasetIndex * policies.size() + i;
        PageIdentity identity =
            new PageIdentity(FILE_ID, FILE_EPOCH, 1, 0, 0, pageOrdinal, 0, MEASUREMENT);
        RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
        EncodingAnalysis analysis =
            adapter.analyze(ByteBuffer.wrap(encoded), identity, policyCase.policy);
        int dataSegments =
            (int)
                analysis.getSegments().stream()
                    .filter(segment -> segment.getKind() == SegmentKind.RLE_RUNS)
                    .count();
        int totalSegments = analysis.getSegments().size();
        int tagBytes = totalSegments * 16;

        int containerBytes;
        int decodedValues;
        try (FileCryptoContext context = new FileCryptoContext(FILE_ID, FILE_EPOCH, ROOT_DEK)) {
          context.registerEpoch(KEY_EPOCH, NONCE_DOMAIN);
          AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
          AuthenticatedEncodingPageCodec.SealedPage sealed =
              codec.seal(
                  analysis,
                  identity,
                  new NonceAllocator(
                      KEY_EPOCH,
                      NONCE_DOMAIN,
                      100_000L + pageOrdinal * 10_000L,
                      109_999L + pageOrdinal * 10_000L),
                  Byte.toUnsignedInt(TSEncoding.RLE.serialize()),
                  Byte.toUnsignedInt(TSDataType.INT32.getType()),
                  0,
                  0,
                  LeakageMode.STRICT);
          containerBytes = sealed.getContainer().remaining();
          AuthenticatedSegmentContainer opened = codec.open(sealed.getContainer(), identity);
          SegmentSelection selection =
              new AuthenticatedSegmentSelector()
                  .select(opened.getDirectory(), QueryRequirement.builder().build());
          Column decoded = codec.openColumns(opened, selection, adapter, TSDataType.INT32);
          decodedValues = decoded.getPositionCount();
          assertEquals(dataset.values.length, decodedValues);
          for (int position = 0; position < dataset.values.length; position += 509) {
            assertEquals(dataset.values[position], decoded.getInt(position));
          }
        }

        rows.add(
            String.format(
                Locale.ROOT,
                "CCDB-AS-1.0,RLE,%s,%s,%d,%d,%d,%d,%d,%d,%.9f,%d,%.9f,%d",
                dataset.name,
                policyCase.name,
                dataset.values.length,
                encoded.length,
                naturalRunSegments,
                dataSegments,
                totalSegments,
                tagBytes,
                tagBytes / (double) encoded.length,
                containerBytes,
                containerBytes / (double) encoded.length,
                decodedValues));
      }
    }

    String csv = String.join(System.lineSeparator(), rows) + System.lineSeparator();
    System.out.print(csv);
    String outputProperty = System.getProperty("confidential.m4.benchmark.output", "").trim();
    if (!outputProperty.isEmpty()) {
      Path output = Path.of(outputProperty).toAbsolutePath().normalize();
      if (output.getParent() != null) {
        Files.createDirectories(output.getParent());
      }
      Files.writeString(output, csv);
    }
  }

  private static int policiesRunCount(byte[] encoded) {
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    PageIdentity identity = new PageIdentity(FILE_ID, FILE_EPOCH, 1, 0, 0, 100, 0, MEASUREMENT);
    return (int)
        adapter
            .analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit())
            .getSegments()
            .stream()
            .filter(segment -> segment.getKind() == SegmentKind.RLE_RUNS)
            .count();
  }

  private static byte[] encode(int[] values) throws Exception {
    IntRleEncoder encoder = new IntRleEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static int[] values(int valueCount, boolean alternating) {
    int[] values = new int[valueCount];
    for (int i = 0; i < values.length; i++) {
      values[i] = alternating ? i & 1 : (i / 512) & 31;
    }
    return values;
  }

  private static byte[] repeated(int length, byte value) {
    byte[] result = new byte[length];
    java.util.Arrays.fill(result, value);
    return result;
  }

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
    }
    return result;
  }

  private static final class PolicyCase {
    private final String name;
    private final SegmentPolicy policy;

    private PolicyCase(String name, SegmentPolicy policy) {
      this.name = name;
      this.policy = policy;
    }
  }

  private static final class Dataset {
    private final String name;
    private final int[] values;

    private Dataset(String name, int[] values) {
      this.name = name;
      this.values = values;
    }
  }
}
