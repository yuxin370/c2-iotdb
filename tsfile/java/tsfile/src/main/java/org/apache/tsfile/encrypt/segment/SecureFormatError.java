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

/** Stable fail-closed categories for the CCDB-AS authenticated-segment format. */
public enum SecureFormatError {
  MALFORMED_SECURE_FORMAT("malformed"),
  UNSUPPORTED_SECURE_VERSION("unsupported_version"),
  KEY_UNAVAILABLE("key_unavailable"),
  AUTHENTICATION_FAILED("authentication_failed"),
  IDENTITY_MISMATCH("identity_mismatch"),
  DEPENDENCY_FAILED("dependency_failed"),
  MANIFEST_INCOMPLETE("manifest_incomplete"),
  NONCE_EXHAUSTED("nonce_exhausted"),
  ROLLBACK_DETECTED("rollback_detected"),
  PROTOTYPE_FORMAT_UNSUPPORTED("prototype_unsupported");

  private final String messageSuffix;

  SecureFormatError(String messageSuffix) {
    this.messageSuffix = messageSuffix;
  }

  String getMessageKey() {
    return "error.encrypt.secure." + messageSuffix;
  }
}
