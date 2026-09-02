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

package org.apache.tsfile.read;

import org.junit.After;
import org.junit.Assert;
import org.junit.Test;

public class CompressedDomainReadConfigTest {

  @After
  public void clearProperties() {
    System.clearProperty(CompressedDomainReadConfig.COMPRESSED_DOMAIN_ENABLED_PROPERTY);
    System.clearProperty(CompressedDomainReadConfig.LATE_DECOMPRESSION_ENABLED_PROPERTY);
    System.clearProperty(CompressedDomainReadConfig.HINT_INDEX_ENABLED_PROPERTY);
  }

  @Test
  public void testDefaultsAndExplicitAblations() {
    Assert.assertTrue(CompressedDomainReadConfig.isCompressedDomainEnabled());
    Assert.assertTrue(CompressedDomainReadConfig.isLateDecompressionEnabled());
    Assert.assertTrue(CompressedDomainReadConfig.isHintIndexEnabled());

    System.setProperty(CompressedDomainReadConfig.COMPRESSED_DOMAIN_ENABLED_PROPERTY, "false");
    System.setProperty(CompressedDomainReadConfig.LATE_DECOMPRESSION_ENABLED_PROPERTY, "false");
    System.setProperty(CompressedDomainReadConfig.HINT_INDEX_ENABLED_PROPERTY, "false");

    Assert.assertFalse(CompressedDomainReadConfig.isCompressedDomainEnabled());
    Assert.assertFalse(CompressedDomainReadConfig.isLateDecompressionEnabled());
    Assert.assertFalse(CompressedDomainReadConfig.isHintIndexEnabled());
  }

  @Test(expected = IllegalArgumentException.class)
  public void testRejectsAmbiguousBooleanValue() {
    System.setProperty(CompressedDomainReadConfig.LATE_DECOMPRESSION_ENABLED_PROPERTY, "enabled");
    CompressedDomainReadConfig.isLateDecompressionEnabled();
  }
}
