# Developer engineering pilot

This workflow measures a provisional host on a disposable Linux x86-64-v3
worker. **It cannot qualify, sign or publish an SDK.** An observed result
leaves the [developer release condition](../../docs/POC-DEVELOPER-SCOPE.md)
open. Run acceptance separately on an unchanged, independently authenticated
release.

## Input and trigger

Review the host, harness, workflow and locked dependencies before a run.
The branch is `feat/proven-native` in `hculap/Proven`. The trigger is a
push by the owner changing only the desired selection in
`toolchain/developer/pilot.txt`. For example, the first check pilot uses
the following single LF-terminated line.

```text
checks 1
```

The other suite names are `dev`, `background`, `strict` and `all`.
Use a fresh positive decimal number without leading zeros for each change.
Each attempt has an independent checkout and installation. The workflow
accepts only the first GitHub attempt. An `all` run starts a separate
guest and private working tree per suite. The marker cannot supply build
commands, paths, policy or release identities.

Before submitting, run the data-only tests from the repository root.

```sh
python3 -IBS toolchain/developer/pilot_tests.py -v
bash -n toolchain/developer/pilot-build.sh
bash -n toolchain/developer/pilot-seal.sh
```

## What is measured

The controller imports the [pinned R8 descriptor](../../docs/evidence/sdk-r8/descriptor.json)
using the same signed release acquisition, installer and inventory checks
as the installed controls. The original installation stays intact. The
controller checks both inventories before and after the exercise. Only the
fetch step gets read access to authenticated GitHub metadata. Cargo fetches
locked dependencies separately. The actual build runs offline with the
source mounted read-only. The pilot records the exact checkout commit,
tree, tracked-file SHA-256 list and compiler event.

Three files differ in the separate disposable copy.

| File | Derivation |
|---|---|
| `bin/proven` | Fresh offline release-profile build of version 0.1.9 at the recorded GitHub commit. The controller checks the embedded `PROVEN_SDK_DIGEST` against the derived inventory. |
| `share/locks/Cargo.lock` | Exact dependency lock for that host commit. |
| `sdk.lock.json` | The signed R8 inventory with only the origin version, origin Cargo digest and Cargo entry digest changed. |

The starter, reviews, checker, compiler, native libraries and original
R8 origin revision stay pinned. Accordingly, the guest plan identifies
the R8 policies while the outer receipt identifies the provisional CLI.
R8 signatures, notices and bill of materials cover the original package
only. Never distribute the pilot workspace or use its results as release
evidence. The independent guest receives the original three-file timing
controls for the measured view and the external plan digest. The installed
SDK view is read-only and the guest has loopback only.

## Artifacts

The quick archive `pilot-quick.tar.zst` contains build logs, harness
sources, the selection and input pins, stdout, stderr, per-command records,
diagnostics and any session or failure. The full `pilot.tar.zst` also
contains the signed installation records, both locks, the control files,
the guest project including `out/`, and both development cache locations.
The full SDK, download area, home folders and unrelated caches are omitted.
Authenticate the GitHub attempt and artifact digest independently before
inspecting records in an isolated empty directory. Check `pilot.sha256`
or `pilot-quick.sha256` from that directory with `sha256sum --strict -c`.
Never execute files from either capture.

Inspect `developer-pilot/evidence/{pilot,derived,unsigned-inventory,summary}.json`
and `build/evidence/distribution/proven.build.json`. The guest status is
0 for an observed run, 5 for over budget and 6 for an observation error.
Failures propagate to the job. Inspect partial captures and GitHub logs
when no summary exists. Preserve every failed attempt.
