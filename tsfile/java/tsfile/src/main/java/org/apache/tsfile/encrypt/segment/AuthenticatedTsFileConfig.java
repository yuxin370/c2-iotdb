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

package org.apache.tsfile.encrypt.segment;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Explicit feature-on configuration for a CCDB-AS-1.0 TsFile version-5 writer or reader. */
public final class AuthenticatedTsFileConfig implements AutoCloseable {

  public static final long EXTERNAL_GENERATION_UNAVAILABLE = -1L;
  public static final int ADAPTIVE_SEGMENT_LOGICAL_POSITIONS = 0;
  public static final int MAX_SEGMENT_LOGICAL_POSITIONS = 16 * 1024 * 1024;
  private static final String DEFAULT_KEY_ID = "local-aes-gcm-v1";

  private final byte[] masterKey;
  private final byte[] keyId;
  private final LeakageMode leakageMode;
  private final long externalGeneration;
  private final Long fileEpoch;
  private final SecureTelemetry telemetry;
  private final SegmentLayoutMode segmentLayoutMode;
  private final AuthenticatedQueryExecutionMode queryExecutionMode;
  private final int segmentTargetLogicalPositions;
  private boolean closed;

  private AuthenticatedTsFileConfig(Builder builder) {
    if (builder.masterKey == null
        || builder.masterKey.length < 16
        || builder.keyId == null
        || builder.keyId.length == 0
        || builder.keyId.length > 4096
        || builder.leakageMode == null
        || builder.telemetry == null
        || builder.segmentLayoutMode == null
        || builder.queryExecutionMode == null
        || builder.externalGeneration < EXTERNAL_GENERATION_UNAVAILABLE) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    if (builder.segmentTargetLogicalPositions < ADAPTIVE_SEGMENT_LOGICAL_POSITIONS
        || builder.segmentTargetLogicalPositions > MAX_SEGMENT_LOGICAL_POSITIONS) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    masterKey = Arrays.copyOf(builder.masterKey, builder.masterKey.length);
    keyId = Arrays.copyOf(builder.keyId, builder.keyId.length);
    leakageMode = builder.leakageMode;
    externalGeneration = builder.externalGeneration;
    fileEpoch = builder.fileEpoch;
    telemetry = builder.telemetry;
    segmentLayoutMode = builder.segmentLayoutMode;
    queryExecutionMode = builder.queryExecutionMode;
    segmentTargetLogicalPositions = builder.segmentTargetLogicalPositions;
  }

  public static Builder builder(byte[] masterKey) {
    return new Builder(masterKey);
  }

  public synchronized byte[] getMasterKey() {
    if (closed) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    return Arrays.copyOf(masterKey, masterKey.length);
  }

  @Override
  public synchronized void close() {
    if (!closed) {
      Arrays.fill(masterKey, (byte) 0);
      closed = true;
    }
  }

  public byte[] getKeyId() {
    return Arrays.copyOf(keyId, keyId.length);
  }

  public LeakageMode getLeakageMode() {
    return leakageMode;
  }

  public long getExternalGeneration() {
    return externalGeneration;
  }

  public boolean hasExternalGeneration() {
    return externalGeneration != EXTERNAL_GENERATION_UNAVAILABLE;
  }

  public Long getFileEpoch() {
    return fileEpoch;
  }

  public SecureTelemetry getTelemetry() {
    return telemetry;
  }

  public SegmentLayoutMode getSegmentLayoutMode() {
    return segmentLayoutMode;
  }

  public AuthenticatedQueryExecutionMode getQueryExecutionMode() {
    return queryExecutionMode;
  }

  /** Zero keeps the cost-model default; positive values are controlled writer-side granularity. */
  public int getSegmentTargetLogicalPositions() {
    return segmentTargetLogicalPositions;
  }

  /** Mutable construction helper; the resulting configuration owns defensive key copies. */
  public static final class Builder {
    private final byte[] masterKey;
    private byte[] keyId = DEFAULT_KEY_ID.getBytes(StandardCharsets.UTF_8);
    private LeakageMode leakageMode = LeakageMode.STRICT;
    private long externalGeneration = EXTERNAL_GENERATION_UNAVAILABLE;
    private Long fileEpoch;
    private SecureTelemetry telemetry = SecureTelemetry.NONE;
    private SegmentLayoutMode segmentLayoutMode = SegmentLayoutMode.ADAPTIVE;
    private AuthenticatedQueryExecutionMode queryExecutionMode =
        AuthenticatedQueryExecutionMode.AUTO;
    private int segmentTargetLogicalPositions = ADAPTIVE_SEGMENT_LOGICAL_POSITIONS;

    private Builder(byte[] masterKey) {
      this.masterKey = masterKey == null ? null : Arrays.copyOf(masterKey, masterKey.length);
    }

    public Builder keyId(String value) {
      keyId = value == null ? null : value.getBytes(StandardCharsets.UTF_8);
      return this;
    }

    public Builder leakageMode(LeakageMode value) {
      leakageMode = value;
      return this;
    }

    public Builder externalGeneration(long value) {
      externalGeneration = value;
      return this;
    }

    public Builder fileEpoch(long value) {
      fileEpoch = value;
      return this;
    }

    public Builder telemetry(SecureTelemetry value) {
      telemetry = value;
      return this;
    }

    /** Overrides the adaptive persisted layout only for controlled experiments or migrations. */
    public Builder segmentLayoutMode(SegmentLayoutMode value) {
      segmentLayoutMode = value;
      return this;
    }

    /** Overrides automatic query execution only for controlled M8 ablation experiments. */
    public Builder queryExecutionMode(AuthenticatedQueryExecutionMode value) {
      queryExecutionMode = value;
      return this;
    }

    /** Overrides only the logical-position cap; encryption and on-disk semantics are unchanged. */
    public Builder segmentTargetLogicalPositions(int value) {
      segmentTargetLogicalPositions = value;
      return this;
    }

    public AuthenticatedTsFileConfig build() {
      return new AuthenticatedTsFileConfig(this);
    }
  }
}
