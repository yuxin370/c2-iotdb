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

package org.apache.tsfile.write.writer;

import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;

import java.io.File;
import java.io.IOException;

/**
 * Converts version-3 or version-4 pages into independently authenticated encoded segments.
 *
 * <p>The conversion may remove and reapply the physical page compressor around encoded segments,
 * but never decodes logical column values. This is the storage preparation path for the selective
 * security extension, not the page-preserving paper layout.
 */
public final class AuthenticatedTsFileSelectiveConverter {

  private AuthenticatedTsFileSelectiveConverter() {}

  public static AuthenticatedTsFileInspector.Report convert(
      File source, File target, AuthenticatedTsFileConfig targetConfig) throws IOException {
    return AuthenticatedTsFilePagePreservingConverter.convertEncodedPages(
        source, target, targetConfig, SegmentLayoutMode.FORCE_SEGMENTED);
  }
}
