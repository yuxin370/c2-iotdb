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
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.exception.write.WriteProcessException;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;

import java.io.File;
import java.io.IOException;
import java.util.List;

/**
 * Fail-closed repair policy for authenticated TsFiles. Corrupt ciphertext or metadata is never
 * truncated, retagged, or interpreted as missing data. Recovery requires an explicit rewrite from
 * independently verified trusted sources.
 */
public final class AuthenticatedTsFileRepair {

  private AuthenticatedTsFileRepair() {}

  public static Assessment assess(File file, AuthenticatedTsFileConfig config) throws IOException {
    if (file == null || config == null) {
      throw new IllegalArgumentException();
    }
    try {
      return Assessment.healthy(AuthenticatedTsFileInspector.inspect(file, config));
    } catch (SecureFormatException e) {
      return Assessment.rewriteRequired(e.getError());
    }
  }

  public static AuthenticatedTsFileInspector.Report rewriteFromTrustedSources(
      RepairDecision decision,
      List<AuthenticatedTsFileRewriter.Source> trustedSources,
      File target,
      AuthenticatedTsFileConfig targetConfig,
      AuthenticatedTsFileRewriter.RewriteAction action)
      throws IOException, WriteProcessException {
    if (decision != RepairDecision.REWRITE_FROM_FULLY_VERIFIED_TRUSTED_SOURCES) {
      throw new IllegalArgumentException("Explicit trusted-source repair decision is required");
    }
    return AuthenticatedTsFileRewriter.rewriteAtomically(
        trustedSources, target, targetConfig, action);
  }

  public enum RepairDecision {
    REWRITE_FROM_FULLY_VERIFIED_TRUSTED_SOURCES
  }

  public enum Status {
    COMPLETE_AND_VERIFIED,
    REWRITE_FROM_TRUSTED_SOURCE_REQUIRED
  }

  /** Key-free diagnosis; no method mutates the assessed file. */
  public static final class Assessment {
    private final Status status;
    private final SecureFormatError failure;
    private final AuthenticatedTsFileInspector.Report report;

    private Assessment(
        Status status, SecureFormatError failure, AuthenticatedTsFileInspector.Report report) {
      this.status = status;
      this.failure = failure;
      this.report = report;
    }

    private static Assessment healthy(AuthenticatedTsFileInspector.Report report) {
      return new Assessment(Status.COMPLETE_AND_VERIFIED, null, report);
    }

    private static Assessment rewriteRequired(SecureFormatError failure) {
      return new Assessment(Status.REWRITE_FROM_TRUSTED_SOURCE_REQUIRED, failure, null);
    }

    public Status getStatus() {
      return status;
    }

    public SecureFormatError getFailure() {
      return failure;
    }

    public boolean hasVerifiedReport() {
      return report != null;
    }

    public AuthenticatedTsFileInspector.Report getVerifiedReport() {
      if (report == null) {
        throw new IllegalStateException("No verified report is available");
      }
      return report;
    }
  }
}
