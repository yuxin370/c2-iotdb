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

package org.apache.iotdb.db.queryengine.plan.execution;

import org.junit.Assert;
import org.junit.Test;

import java.nio.ByteBuffer;

public class QueryExecutionResultTelemetryTest {

  @Test
  public void testSerializedPositionCountDoesNotAdvanceSource() {
    ByteBuffer serialized = ByteBuffer.allocate(16);
    serialized.putInt(2).put((byte) 1).put((byte) 2).putInt(37).flip();
    int originalPosition = serialized.position();

    Assert.assertEquals(37, QueryExecution.serializedPositionCount(serialized));
    Assert.assertEquals(originalPosition, serialized.position());
  }
}
