# Reading the hosted runner heartbeat

The [study workflow](../../.github/workflows/study.yml) starts a separate
[observer](telemetry.py) on the outer runner during SDK acquisition and
during worker execution. Each observer receives an empty lifecycle pipe
and a cleared environment with a fixed locale and path. The worker has no
handle to that pipe. The observer never reads worker output, client files,
process arguments, environment secrets or the exchange.

Look for `PROVEN_HOST ` records in the step log. The same JSON objects are
stored in `evidence/host-fetch.jsonl` and `evidence/host-run.jsonl` inside
the normal checksummed session archive when a runner survives to upload it.
During each step the observer emits an initial sample, one every 20 seconds
and a final sample on pipe closure. The cap per step is 1,037 records of
2,048 bytes each, derived from the workflow timeout and the constants in
[telemetry.py](telemetry.py). Either stream can be incomplete after a lost
runner. Preserve partial observations.

| Field | Interpretation |
| --- | --- |
| `phase`, `seq`, `end` | Fixed step, zero-based sequence, and whether the shell closed the pipe. Closure says nothing about the worker exit. |
| `unixNs`, `uptimeNs` | Outer host wall time and Linux boot time counter in nanoseconds. Compare nearby deltas to identify pauses and clock changes. |
| `vendor` | DMI system vendor classification. Microsoft Corporation maps to 1, Amazon EC2 to 2, all other or unavailable values to 0. This does not identify a service outage. |
| `cpus`, `cpuTicks` | Available CPU count and the host totals for user, nice, system, idle, I/O wait, IRQ, soft IRQ and steal. |
| `memKiB`, `vm` | Host memory and swap levels, global OOM kills, swap pages and major page faults. |
| `psiUs` | Cumulative time under some or full CPU, memory and I/O pressure, in microseconds. |
| `netErrorsDrops` | Receive errors, receive drops, transmit errors and transmit drops summed over non-loopback interfaces. No peer details or volumes are recorded. |
| `workspaceFree`, `tmpFree` | Bytes and inodes available to this user on the two filesystems. They may refer to the same device. |
| `cgroup` | Current outer cgroup v2 memory and swap bytes, process counts, memory events and CPU counters. `cpuMax` is the quota and period in microseconds. An unlimited value is encoded as −1. Unavailable counters are null. |

Use deltas within one worker. A rising OOM counter alone cannot identify a
victim. A quiet network counter cannot establish reachability. Loss of
communication can interrupt log delivery even when the VM is still working.
The observer makes no external requests and changes no resource limits.
It preserves the original process exit and supplies no assessment, retry,
clock extension, or success evidence.

Run the inert tests from the repository root.

```sh
python3 -IBS toolchain/trials/test_telemetry.py -v
```
