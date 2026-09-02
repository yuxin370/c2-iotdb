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
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentHashes;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Splits one non-aligned page into independently selectable time and value encoding streams. */
public final class NonAlignedPageSegmentAdapter implements EncodingSegmentAdapter {

  private final TSEncoding timeEncoding;
  private final TSEncoding valueEncoding;
  private final TSDataType valueDataType;
  private final EncodingSegmentAdapter timeAdapter;
  private final EncodingSegmentAdapter valueAdapter;

  public NonAlignedPageSegmentAdapter(
      TSEncoding timeEncoding, TSEncoding valueEncoding, TSDataType valueDataType) {
    this.timeEncoding = timeEncoding;
    this.valueEncoding = valueEncoding;
    this.valueDataType = valueDataType;
    timeAdapter = EncodingSegmentAdapters.create(timeEncoding, TSDataType.INT64, false, true);
    valueAdapter = EncodingSegmentAdapters.create(valueEncoding, valueDataType, false, false);
    if (timeAdapter == null || valueAdapter == null) {
      malformed();
    }
  }

  @Override
  public EncodingAnalysis analyze(
      ByteBuffer originalEncodedPage, PageIdentity pageIdentity, SegmentPolicy policy) {
    if (originalEncodedPage == null || pageIdentity == null || policy == null) {
      malformed();
    }
    try {
      ByteBuffer original = originalEncodedPage.slice();
      ByteBuffer parser = original.duplicate();
      int timeLength = ReadWriteForEncodingUtils.readUnsignedVarInt(parser);
      int framingLength = parser.position();
      if (timeLength <= 0 || timeLength >= parser.remaining()) {
        malformed();
      }
      ByteBuffer time = parser.slice();
      time.limit(timeLength);
      parser.position(parser.position() + timeLength);
      ByteBuffer values = parser.slice();

      EncodingAnalysis timeAnalysis = timeAdapter.analyze(time, pageIdentity, policy);
      EncodingAnalysis valueAnalysis = valueAdapter.analyze(values, pageIdentity, policy);
      if (timeAnalysis.getDirectoryLogicalCount() != valueAnalysis.getDirectoryLogicalCount()
          || !timeAnalysis.hasTimeRange()) {
        malformed();
      }

      List<PlaintextSegmentSpec> segments = new ArrayList<>();
      List<DirectoryDependency> dependencies = new ArrayList<>();
      ByteBuffer framing = original.duplicate();
      framing.limit(framingLength);
      segments.add(
          new PlaintextSegmentSpec(
              SegmentKind.ENCODING_PREFIX,
              framing,
              0,
              timeAnalysis.getDirectoryLogicalCount(),
              false,
              0,
              0,
              timeLength,
              0,
              null,
              SegmentDescriptor.STREAM_ROLE_FRAMING,
              Byte.toUnsignedInt(timeEncoding.serialize()),
              Byte.toUnsignedInt(TSDataType.INT64.serialize())));
      appendAnalysis(
          pageIdentity,
          timeAnalysis,
          SegmentDescriptor.STREAM_ROLE_TIME,
          timeEncoding,
          TSDataType.INT64,
          segments,
          dependencies);
      appendAnalysis(
          pageIdentity,
          valueAnalysis,
          SegmentDescriptor.STREAM_ROLE_VALUE,
          valueEncoding,
          valueDataType,
          segments,
          dependencies);
      if (!timeAnalysis.isBytePreserving() || !valueAnalysis.isBytePreserving()) {
        return EncodingAnalysis.losslesslyReframed(
            original,
            segments,
            dependencies,
            timeAnalysis.getDirectoryLogicalCount(),
            true,
            timeAnalysis.getTimeMin(),
            timeAnalysis.getTimeMax());
      }
      return new EncodingAnalysis(
          original,
          segments,
          dependencies,
          timeAnalysis.getDirectoryLogicalCount(),
          true,
          timeAnalysis.getTimeMin(),
          timeAnalysis.getTimeMax());
    } catch (BufferUnderflowException | ArithmeticException | IllegalArgumentException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  @Override
  public Column toColumn(
      VerifiedCompressedSegment segment, VerifiedDependencySet verifiedDependencies)
      throws IOException {
    throw new UnsupportedOperationException();
  }

  private static void appendAnalysis(
      PageIdentity identity,
      EncodingAnalysis analysis,
      int streamRole,
      TSEncoding encoding,
      TSDataType dataType,
      List<PlaintextSegmentSpec> output,
      List<DirectoryDependency> outputDependencies) {
    Map<DependencyId, SegmentDependency> rebasedDependencies = new HashMap<>();
    List<PlaintextSegmentSpec> source = analysis.getSegments();
    for (int sourceOrdinal = 0; sourceOrdinal < source.size(); sourceOrdinal++) {
      PlaintextSegmentSpec spec = source.get(sourceOrdinal);
      byte[] root = SegmentHashes.sha256(spec.getPlaintext());
      for (DirectoryDependency dependency : analysis.getDependencies()) {
        if (SegmentDependency.matchesProducer(
            identity, spec.getKind(), sourceOrdinal, dependency, root)) {
          SegmentDependency rebased =
              SegmentDependency.forProducer(
                  identity, spec.getKind(), output.size(), spec.getPlaintext());
          rebasedDependencies.put(new DependencyId(dependency.getId()), rebased);
          outputDependencies.add(rebased.getDirectoryRecord());
        }
      }
      SegmentDependency dependency = null;
      if (spec.getDependency() != null) {
        dependency =
            rebasedDependencies.get(
                new DependencyId(spec.getDependency().getDirectoryRecord().getId()));
        if (dependency == null) {
          throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
        }
      }
      output.add(
          new PlaintextSegmentSpec(
              spec.getKind(),
              spec.getPlaintext(),
              spec.getLogicalStart(),
              spec.getLogicalCount(),
              spec.hasTimeRange(),
              spec.getTimeMin(),
              spec.getTimeMax(),
              spec.getCodecParameter0(),
              spec.getCodecParameter1(),
              dependency,
              streamRole,
              Byte.toUnsignedInt(encoding.serialize()),
              Byte.toUnsignedInt(dataType.serialize())));
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  private static final class DependencyId {
    private final byte[] value;

    private DependencyId(byte[] value) {
      this.value = value;
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof DependencyId
          && java.security.MessageDigest.isEqual(value, ((DependencyId) other).value);
    }

    @Override
    public int hashCode() {
      return java.util.Arrays.hashCode(value);
    }
  }
}
