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

package org.apache.tsfile.tools;

import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;

import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.HelpFormatter;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;

import java.io.File;
import java.util.Arrays;

/** Verifies a completed authenticated TsFile and prints a key-free JSON report. */
public final class AuthenticatedTsFileInspectTool {

  private static final String DEFAULT_KEY_ENV = "TSFILE_AUTH_MASTER_KEY_HEX";

  private AuthenticatedTsFileInspectTool() {}

  public static void main(String[] args) {
    Options options = options();
    byte[] masterKey = null;
    try {
      CommandLine commandLine = new DefaultParser().parse(options, args);
      String environmentName = commandLine.getOptionValue("master-key-env", DEFAULT_KEY_ENV);
      masterKey = decodeHex(System.getenv(environmentName));
      AuthenticatedTsFileConfig.Builder builder = AuthenticatedTsFileConfig.builder(masterKey);
      if (commandLine.hasOption("key-id")) {
        builder.keyId(commandLine.getOptionValue("key-id"));
      }
      if (commandLine.hasOption("external-generation")) {
        builder.externalGeneration(
            Long.parseLong(commandLine.getOptionValue("external-generation")));
      }
      builder.leakageMode(
          LeakageMode.valueOf(commandLine.getOptionValue("leakage-mode", "STRICT")));
      try (AuthenticatedTsFileConfig config = builder.build()) {
        AuthenticatedTsFileInspector.Report report =
            AuthenticatedTsFileInspector.inspect(
                new File(commandLine.getOptionValue("file")), config);
        System.out.println(report.toJson());
      }
    } catch (SecureFormatException e) {
      System.err.println(e.getError().name());
      System.exit(2);
    } catch (Exception e) {
      System.err.println(e.getClass().getSimpleName());
      new HelpFormatter().printHelp("authenticated-tsfile-inspect", options, true);
      System.exit(1);
    } finally {
      if (masterKey != null) {
        Arrays.fill(masterKey, (byte) 0);
      }
    }
  }

  private static Options options() {
    Options options = new Options();
    options.addOption(
        Option.builder("f").longOpt("file").hasArg().required().desc("TsFile path").build());
    options.addOption(
        Option.builder()
            .longOpt("master-key-env")
            .hasArg()
            .desc("environment variable containing a hex master key")
            .build());
    options.addOption(Option.builder().longOpt("key-id").hasArg().build());
    options.addOption(Option.builder().longOpt("external-generation").hasArg().build());
    options.addOption(
        Option.builder().longOpt("leakage-mode").hasArg().desc("STRICT or PERFORMANCE").build());
    return options;
  }

  private static byte[] decodeHex(String value) {
    if (value == null
        || value.length() < 32
        || value.length() > 8192
        || (value.length() & 1) != 0) {
      throw new IllegalArgumentException();
    }
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      int high = Character.digit(value.charAt(i * 2), 16);
      int low = Character.digit(value.charAt(i * 2 + 1), 16);
      if (high < 0 || low < 0) {
        Arrays.fill(result, (byte) 0);
        throw new IllegalArgumentException();
      }
      result[i] = (byte) ((high << 4) | low);
    }
    return result;
  }
}
