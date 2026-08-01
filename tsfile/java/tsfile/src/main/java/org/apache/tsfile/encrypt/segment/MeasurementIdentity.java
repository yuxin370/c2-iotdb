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

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;

/** Canonical CCDB-AS-1.0 measurement identity commitment. */
public final class MeasurementIdentity {

  private MeasurementIdentity() {}

  public static byte[] commitment(
      String table,
      byte[] serializedDeviceId,
      String measurement,
      int dataTypeId,
      int encodingId,
      boolean aligned) {
    if (serializedDeviceId == null
        || measurement == null
        || dataTypeId < 0
        || dataTypeId > 0xFFFF
        || encodingId < 0
        || encodingId > 0xFFFF) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    byte[] tableBytes = utf8(table == null ? "" : table);
    byte[] measurementBytes = utf8(measurement);
    int length;
    try {
      length =
          Math.addExact(
              Integer.BYTES * 3 + Short.BYTES * 2 + Byte.BYTES,
              Math.addExact(
                  tableBytes.length,
                  Math.addExact(serializedDeviceId.length, measurementBytes.length)));
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
    ByteBuffer canonical = ByteBuffer.allocate(length).order(ByteOrder.BIG_ENDIAN);
    canonical
        .putInt(tableBytes.length)
        .put(tableBytes)
        .putInt(serializedDeviceId.length)
        .put(serializedDeviceId)
        .putInt(measurementBytes.length)
        .put(measurementBytes)
        .putShort((short) dataTypeId)
        .putShort((short) encodingId)
        .put((byte) (aligned ? 1 : 0));
    canonical.flip();
    return SegmentHashes.sha256(canonical);
  }

  private static byte[] utf8(String value) {
    return Normalizer.normalize(value, Normalizer.Form.NFC).getBytes(StandardCharsets.UTF_8);
  }
}
