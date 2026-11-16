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

package org.apache.tsfile.read.reader;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ReadOnlyBufferException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

public class AuthenticatedMetadataInputTest {
  @Rule public TemporaryFolder temporary = new TemporaryFolder();

  @Test
  public void testPositionalAndStreamReadsUseVerifiedBytesAcrossRangeBoundaries() throws Exception {
    Path file = temporary.newFile().toPath();
    byte[] original = new byte[] {0, 1, 2, 3, 4, 5, 6, 7};
    Files.write(file, original);
    AuthenticatedMetadataInput input =
        new AuthenticatedMetadataInput(
            new LocalTsFileInput(file), 2, ByteBuffer.wrap(Arrays.copyOfRange(original, 2, 5)));
    try (InputStream stream = input.wrapAsInputStream()) {
      byte[] modified = original.clone();
      Arrays.fill(modified, 2, 5, (byte) 99);
      Files.write(file, modified);
      ByteBuffer read = ByteBuffer.allocate(original.length);
      while (read.hasRemaining()) {
        int offset = read.position();
        input.read(read, offset);
      }
      assertArrayEquals(original, read.array());
      assertEquals(0, input.position());

      input.position(1);
      assertArrayEquals(Arrays.copyOfRange(original, 1, 7), stream.readNBytes(6));
      assertEquals(7, stream.read());
      assertEquals(-1, stream.read());
      input.position(1);
      assertEquals(3, stream.skip(3));
      assertEquals(4, stream.read());
      assertThrows(ReadOnlyBufferException.class, () -> input.metadataSlice(2, 3).put((byte) 9));
    }
  }
}
