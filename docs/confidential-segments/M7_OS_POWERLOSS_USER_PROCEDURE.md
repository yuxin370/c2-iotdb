<!--

    Licensed to the Apache Software Foundation (ASF) under one
    or more contributor license agreements.  See the NOTICE file
    distributed with this work for additional information
    regarding copyright ownership.  The ASF licenses this file
    to you under the Apache License, Version 2.0 (the
    "License"); you may not use this file except in compliance
    with the License.  You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing,
    software distributed under the License is distributed on an
    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
    KIND, either express or implied.  See the License for the
    specific language governing permissions and limitations
    under the License.

-->

# M7 OS/power-loss scope record

Status: **OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED**

Updated: 2026-08-03

## Project-owner decision

Real operating-system power loss, host interruption and device-failure validation are outside the
scope of this paper prototype. Preparation for the former dedicated-host experiment is stopped.
Do not execute a host interruption, guest power-loss workload, device operation, shutdown, reboot
or filesystem-failure experiment for this project.

The repository retains `run_m7_powerloss_guest_workload.sh`,
`inspect_m7_powerloss_recovery.sh`, `M7PowerLossGuestHarnessTest` and
`analyze_m7_powerloss_evidence.py` as historical harness and local-contract material. Their
presence and local tests do not constitute an OS/power-loss evaluation and are not an instruction
to run the former experiment.

## Evaluated lifecycle evidence

The paper may report only the evidence actually collected:

- the twelve-point independent-JVM process failpoint matrix around authenticated persistence
  boundaries;
- the 1000-cycle append/rewrap/reopen lifecycle and nonce audit;
- the Frozen B0 eleven-case compatibility matrix.

These results do not evaluate real power loss, device-cache loss, virtual or physical disk cache
behavior, or filesystem crash consistency.

## Status discipline

The OS/power-loss item uses only the scope status below. It is not an M7 completion condition, an
M8 admission prerequisite or a G1/G2/G3 result. G4 is separately out of scope. Paper and artifact
limitations must use the exact status:

```text
OS/POWER-LOSS: OUT OF SCOPE — NOT EVALUATED
```
