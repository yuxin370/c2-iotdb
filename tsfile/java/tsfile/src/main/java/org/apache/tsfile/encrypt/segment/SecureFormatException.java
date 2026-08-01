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

import org.apache.tsfile.exception.encrypt.EncryptException;
import org.apache.tsfile.i18n.Messages;

/** Exception that preserves a stable security failure category independent of localization. */
public final class SecureFormatException extends EncryptException {

  private final SecureFormatError error;

  public SecureFormatException(SecureFormatError error) {
    super(Messages.get(error.getMessageKey()));
    this.error = error;
  }

  public SecureFormatException(SecureFormatError error, Throwable cause) {
    super(Messages.get(error.getMessageKey()), cause);
    this.error = error;
  }

  public SecureFormatError getError() {
    return error;
  }
}
