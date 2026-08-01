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

import java.security.MessageDigest;
import java.util.Arrays;

/** Authenticated dependency-table record shared by segment descriptors. */
public final class DirectoryDependency {

  private final SegmentKind kind;
  private final byte[] id;
  private final int version;
  private final byte[] root;

  public DirectoryDependency(SegmentKind kind, byte[] id, int version, byte[] root) {
    if (kind == null
        || id == null
        || id.length != 16
        || version <= 0
        || root == null
        || root.length != 32) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.kind = kind;
    this.id = Arrays.copyOf(id, id.length);
    this.version = version;
    this.root = Arrays.copyOf(root, root.length);
  }

  public SegmentKind getKind() {
    return kind;
  }

  public byte[] getId() {
    return Arrays.copyOf(id, id.length);
  }

  public int getVersion() {
    return version;
  }

  public byte[] getRoot() {
    return Arrays.copyOf(root, root.length);
  }

  boolean matches(SegmentDescriptor descriptor) {
    return version == descriptor.getDependencyVersion()
        && MessageDigest.isEqual(id, descriptor.getDependencyId())
        && MessageDigest.isEqual(root, descriptor.getDependencyRoot());
  }

  boolean sameIdentity(DirectoryDependency other) {
    return MessageDigest.isEqual(id, other.id);
  }

  boolean sameRecord(DirectoryDependency other) {
    return kind == other.kind
        && version == other.version
        && MessageDigest.isEqual(id, other.id)
        && MessageDigest.isEqual(root, other.root);
  }
}
