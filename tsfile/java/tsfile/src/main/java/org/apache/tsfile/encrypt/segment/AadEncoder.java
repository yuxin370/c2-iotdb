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

/** Canonical, locale-independent CCDB-AS-1.0 AAD serialization. */
public final class AadEncoder {

  private static final byte[] SEGMENT_DOMAIN =
      "CCDB-AUTHSEG-V1\0".getBytes(StandardCharsets.US_ASCII);

  public static final int SEGMENT_AAD_SIZE = 16 + Integer.BYTES + SegmentDescriptor.SERIALIZED_SIZE;

  static {
    if (SEGMENT_DOMAIN.length != 16) {
      throw new ExceptionInInitializerError("Invalid authenticated-segment domain separator");
    }
  }

  private AadEncoder() {}

  public static byte[] encodeSegment(SegmentDescriptor descriptor) {
    byte[] encoded = new byte[SEGMENT_AAD_SIZE];
    encodeSegment(descriptor, encoded);
    return encoded;
  }

  static void encodeSegment(SegmentDescriptor descriptor, byte[] destination) {
    if (descriptor == null || destination == null || destination.length != SEGMENT_AAD_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer output = ByteBuffer.wrap(destination).order(ByteOrder.BIG_ENDIAN);
    output.put(SEGMENT_DOMAIN);
    output.putInt(SegmentDescriptor.SERIALIZED_SIZE);
    descriptor.serializeTo(output);
  }
}
