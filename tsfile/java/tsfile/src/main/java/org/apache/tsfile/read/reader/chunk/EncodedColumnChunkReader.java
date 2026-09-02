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

package org.apache.tsfile.read.reader.chunk;

import org.apache.tsfile.read.common.BatchData;
import org.apache.tsfile.read.reader.IChunkReader;
import org.apache.tsfile.read.reader.IPageReader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Minimal standard {@link IChunkReader} over verified encoded-column page readers. */
public final class EncodedColumnChunkReader implements IChunkReader {

  private final List<IPageReader> pageReaders;
  private int nextPage;

  public EncodedColumnChunkReader(List<IPageReader> pageReaders) {
    if (pageReaders == null) {
      throw new IllegalArgumentException("pageReaders");
    }
    this.pageReaders = Collections.unmodifiableList(new ArrayList<>(pageReaders));
  }

  @Override
  public boolean hasNextSatisfiedPage() {
    return nextPage < pageReaders.size();
  }

  @Override
  public BatchData nextPageData() throws IOException {
    if (!hasNextSatisfiedPage()) {
      throw new IllegalStateException();
    }
    return pageReaders.get(nextPage++).getAllSatisfiedPageData();
  }

  @Override
  public void close() {
    // Query-scoped verified buffers are owned by their columns.
  }

  @Override
  public void markDataTypeModifiedAndCannotUseStatistics() {
    pageReaders.forEach(reader -> reader.setModified(true));
  }

  @Override
  public List<IPageReader> loadPageReaderList() {
    return pageReaders;
  }
}
