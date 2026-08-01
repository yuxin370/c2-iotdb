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
package org.apache.tsfile.encrypt;

import org.apache.tsfile.encrypt.segment.PrototypeFormatGuard;
import org.apache.tsfile.file.metadata.enums.EncryptionType;

import java.nio.ByteBuffer;

/**
 * Prototype-only AGCM page dispatch retained for explicit offline migration and regression tests.
 * PGCM is reject-only. Production CCDB-AS-1.0 paths use the authenticated-segment package.
 */
@Deprecated
public final class PageDataCrypto {

  private PageDataCrypto() {}

  public static ByteBuffer encrypt(ByteBuffer plaintext, EncryptParameter encryptParameter) {
    IEncryptor encryptor = IEncryptor.getEncryptor(encryptParameter);
    if (encryptor.getEncryptionType() == EncryptionType.UNENCRYPTED) {
      return plaintext.duplicate();
    }
    if (encryptor.getEncryptionType() == EncryptionType.AES_GCM) {
      PrototypeFormatGuard.requireMigrationMode();
    }
    ByteBuffer ciphertext = ByteBuffer.allocate(encryptor.getEncryptedSize(plaintext.remaining()));
    encryptor.encrypt(plaintext.duplicate(), ciphertext);
    ciphertext.flip();
    return ciphertext;
  }

  public static ByteBuffer decrypt(ByteBuffer ciphertext, IDecryptor decryptor) {
    if (decryptor == null || decryptor.getEncryptionType() == EncryptionType.UNENCRYPTED) {
      return ciphertext.duplicate();
    }
    if (decryptor.getEncryptionType() == EncryptionType.AES_GCM) {
      PrototypeFormatGuard.rejectProductionPrototype(ciphertext);
    }
    ByteBuffer plaintext = ByteBuffer.allocate(decryptor.getDecryptedSize(ciphertext));
    decryptor.decrypt(ciphertext.duplicate(), plaintext);
    plaintext.flip();
    return plaintext;
  }
}
