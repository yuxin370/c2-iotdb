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

#define _POSIX_C_SOURCE 200112L

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  int failed = 0;
  int i;

  if (argc < 2) {
    fprintf(stderr, "usage: %s FILE...\n", argv[0]);
    return 2;
  }
  for (i = 1; i < argc; ++i) {
    int fd = open(argv[i], O_RDONLY);
    int advice_status;
    if (fd < 0) {
      fprintf(stderr, "%s: open: %s\n", argv[i], strerror(errno));
      failed = 1;
      continue;
    }
    if (fsync(fd) != 0) {
      fprintf(stderr, "%s: fsync: %s\n", argv[i], strerror(errno));
      failed = 1;
    }
    advice_status = posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    if (advice_status != 0) {
      fprintf(stderr, "%s: posix_fadvise: %s\n", argv[i], strerror(advice_status));
      failed = 1;
    }
    if (close(fd) != 0) {
      fprintf(stderr, "%s: close: %s\n", argv[i], strerror(errno));
      failed = 1;
    }
  }
  return failed;
}
