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

import org.junit.Assume;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/** Java-side admission check for the generated, immutable M6 P0 definition. */
public class M6P0MatrixEnumerationTest {

  @Test
  public void testFrozenMatrixHasEveryRequiredDimensionAndUniqueKey() throws Exception {
    String configured = System.getProperty("confidential.m6.matrix", "").trim();
    Assume.assumeTrue("matrix enumeration is opt-in", !configured.isEmpty());
    List<String> lines = Files.readAllLines(Path.of(configured));
    assertEquals("header plus 8352 matrix rows", 8_353, lines.size());
    String[] header = lines.get(0).split(",", -1);
    assertEquals("schema_version", header[0]);
    assertEquals("matrix_key", header[1]);
    Set<String> keys = new HashSet<>();
    Set<String> formats = new HashSet<>();
    Set<String> types = new HashSet<>();
    Set<String> orders = new HashSet<>();
    Set<String> alignments = new HashSet<>();
    for (String line : lines.subList(1, lines.size())) {
      String[] fields = line.split(",", -1);
      assertEquals(header.length, fields.length);
      assertEquals("CCDB-M6-P0-MATRIX-1", fields[0]);
      assertTrue("duplicate matrix key", keys.add(fields[1]));
      formats.add(fields[2]);
      types.add(fields[4]);
      alignments.add(fields[7]);
      orders.add(fields[11]);
    }
    assertEquals(
        new HashSet<>(Arrays.asList("B0_V4", "FINAL_FEATURE_OFF_V4", "SECURE_V5")), formats);
    assertEquals(
        new HashSet<>(
            Arrays.asList(
                "BOOLEAN",
                "INT32",
                "INT64",
                "FLOAT",
                "DOUBLE",
                "DATE",
                "TIMESTAMP",
                "TEXT",
                "STRING")),
        types);
    assertEquals(new HashSet<>(Arrays.asList("true", "false")), alignments);
    assertEquals(new HashSet<>(Arrays.asList("ascending", "descending")), orders);
  }
}
