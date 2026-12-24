# Building and qualifying Rattle

[PRD §04.4](../Proven-PRD.md#044-m0-experiment-and-stop-conditions) defines the experiment.
Keep the full [upstream pin](pins.env), including symlinks, in a separate
directory. Never run shell code, a verifier or a program from an unreviewed
contribution. The GitHub workflows here run only controlled owner pushes.

## One disposable Linux machine

Use an unprivileged user on an isolated Linux x86-64-v3 VM with AVX2.
Budget 12 cores, at least 32 GiB of memory and 100 GB of scratch space
(§04.4). The smoke tests below assume the Ubuntu 24.04 system packages
listed in the [host probe](host.sh), Python 3.12.3 with venv and pip,
file, curl, iproute2, tar, gzip, xz, zstd, GNU time and util-linux with
unshare and setpriv. The network wrapper uses noninteractive sudo only
to create the namespace and drop privileges. Keep the system free of
tokens, real data and shared caches. Use an audited clean Git checkout
with the script executable bits intact.

From the repository root, set `IMAGE` to the immutable VM image file
used for this worker to include its digest. Omission leaves an unverified
machine record. The scratch directory must be empty.

```bash
set -euo pipefail
repo=$PWD
work=$(mktemp -d)
cd "$work"
"$repo/toolchain/qualify.sh" "$IMAGE"
sha256sum -c checksums.txt
```

[qualify.sh](qualify.sh) performs network-enabled dependency preparation,
then runs the unmodified upstream `./bootstrap.sh` without a seed. It compares
the last two stages, runs the upstream cat with `hello` and verifies the
separate external project. A failure here stops dependent work. On success
it explicitly invokes both manual network tests and a separate TCP probe,
then collects the good, faulty, bad-syntax, timeout and unchanged numerical
cases. All children of the offline wrapper see only loopback.

Keep the checkout, evidence directory, checksums and compiler together.
Inspect the actual rejected theorem clause and compare it with the syntax
and timeout cases. The experiment deliberately leaves the diagnostic
decision open until this has been done. A transport exception needs the
clean repeat and specific evidence in §08.1.

## Hosted execution

The [ordinary bootstrap](../.github/workflows/bootstrap.yml) checks the source
from a clean VM, creates AnTT using Rust, then runs the upstream reference
compiler. Only an interrupted reference stage may transfer its completed
WORK. The receiving VM rebuilds stage 0, checks its hashes, and uses the
upstream resume path. A separate VM runs the original self-host stages
and the recursive comparison.

The [independent build](../.github/workflows/repeat.yml) starts again from
the source. [reference.sh](reference.sh) archives the SHA-checked script
sections it invokes. It evaluates the reference through the MIR batch
list, partitions that list across four fresh workers and restores the
computed values by name. Each worker uses the pinned AnTT evaluator and
a fresh cache. The receiving script reruns the full upstream reference,
whose WORK interface trusts completed terms and regenerates missing modules.
It checks the backend, assembly, and skipped and uncompiled lists. The
first proof.log is the backend theorem. The later one in resume records
the Compiled check. Stage 2 builds the image. One more worker runs stages
3 to 5, compares the full stage directories and verifies the installed
compiler. Archive digests, the ordered MIR subsets, corresponding value
digests and the identical stage handoffs must agree.

The [guest launcher](guest.sh) runs in fresh mount, process and network
namespaces on GitHub Ubuntu x64 VMs. It exposes a read-only system image
and repository, a new HOME, work and tmp, loopback and kernel interfaces.
[image.py](image.py) hashes the actual system paths, file modes, symlinks
and file contents. The VM's image version, CPU, kernel, packages, downloaded
tools, work inputs and artifacts have separate records. The digest covers
the mounted user space. GitHub does not provide a complete VM disk here.
The initial ordinary bootstrap predates this launcher and records its
package and OS digests instead. Inspect every worker independently. A guest
running a different kernel still requires A04 model correspondence.

## Pinning a completed workflow

Authenticate the operator's GitHub CLI outside the test environment.
Check the workflow revision and the full logs before importing anything.
Supply the reviewed commit independently. Keep the credentials out of
the guest. Choose `bootstrap` for the ordinary workflow or `repeat` for
the independent one.

```bash
mkdir -p out/input
python3 -IB toolchain/artifacts.py pin --workflow "$WORKFLOW" \
  "$RUN_NUMBER" "$REVIEWED_COMMIT" "out/input/$RUN_NUMBER" \
  > "out/input/$RUN_NUMBER.lock.json"
```

Compare the compiler bytes and component identities across the independent
runs. Only after inspection should the controller copy the accepted lock to
`toolchain/compiler.lock.json`. The [M0 workflow](../.github/workflows/m0.yml)
uses that lock for download, checks the archive and ELF again and binds all
subsequent phases to the original tools receipt. Artifact expiration does
not authorize a replacement compiler. Rebuild from source and record a new
identity if needed.

GitHub deletes the files of a run after a while. The release
[build-inputs-1](https://github.com/proven-api/Proven/releases/tag/build-inputs-1)
keeps the compiler and the library cache that the two locks pin, as the same
ZIP files. `fetch` reads them there. `COPIES` in [artifacts.py](artifacts.py)
holds what GitHub listed for them in their runs. A lock must agree with that
record, and the bytes must agree with the lock. `pin` and `capture` always read
the run.

Before GitHub deletes the files behind a new pin, make a new release that holds
every file `COPIES` names, the unchanged one included. Then change `KEPT`,
replace the old record in `COPIES` and change the release name in the tests.
Never replace a file in an old release, because older commits still read it. The
import also asks GitHub for the runs themselves: these two and the one in
[acceptance.lock.json](cycle/acceptance.lock.json). Their records can disappear
90 days after the run, for the first ones from 19 March 2027 on.

The repository was `hculap/Proven` until 22 December 2026. The locks keep that
name, because other records contain their digests. `artifacts.py` recognises
the repository by its GitHub ID, which did not change.

## Reading the evidence

* The upstream [checked rule](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/checked.bzl)
  uses ordinary Bazel actions for `--define checked=off`. This prevents
  the `take` substitution. It permits ordinary Bazel cache hits. Never use
  it as an execution receipt.
* [stdlib.json](stdlib.json) records the exact standard-library proof command
  digests and logic names common to all three external plans in
  [preflight 50525561527](https://github.com/hculap/Proven/actions/runs/50525561527).
  [actions.py](actions.py) compares the graph, program arguments, declared
  files, named library exclusions and executed spawns. A program's own
  contracts are checked by its theorem, and its own typing by its verdict.
  The checked build also needs successful validation of the test closure.
  The optional axioms file alone cannot establish the axiom set.
* Inspect the build events, raw execution log, theorem and validation
  digests, verdict input edges, publish action and archived ELF. Every live
  server observation is checked against the selected executable. The
  separate `.dev` timing has no verdict.
* GNU time reports the maximum RSS of a process. The measured runner also
  samples the command session every 200 ms. The latter can miss brief peaks
  and counts shared resident pages once per process. Report both quantities
  with their scope.
* The notices collector uses the locked yanked crate version in the
  upstream helper's scratch resolution. It does not edit the checkout.
  Ship `notices.tar.gz` with the corresponding binaries. See [NOTICE](../NOTICE).

## Checking an isolated AnTT module during development

A reviewed mathematical module can be edited before packaging it into
a Rattle crate. This helper is optional. It cannot provide a program verdict,
a Rattle proof record, a mutation kill or an acceptance result. Use only a
clean, pinned tree, private dependency and build caches, an unprivileged user
with a systemd user manager, and Linux with bubblewrap. After fetching
the locked Cargo dependencies in a controlled environment, build offline.

```bash
export PROVEN_UPSTREAM="$PWD/out/upstream"
export CARGO_TARGET_DIR="$PWD/out/dev-tools"
(cd "$PROVEN_UPSTREAM/antt" && cargo build --offline --locked -p antt)
export PROVEN_ANTT="$CARGO_TARGET_DIR/debug/antt"
sha256sum "$PROVEN_ANTT"
toolchain/dev-antt.sh framework/specs/Generality.antt --no-cache -j 1
```

[dev-antt.sh](dev-antt.sh) copies one reviewed file and an optional
same-stem subdirectory into an isolated, read-only module tree. The user
namespace mounts the pinned AnTT libraries. The AnTT project enables the
native extensions for numbers, characters and strings. The development
cache is private per path. Use `--no-cache` to avoid trusting it.
Use `info LINE:COLUMN` or `type NAME` instead of check options to inspect
an error or a type. AnTT accepts some constructs that Rattle rejects.
Only the full Rattle build on the supported host can check actual use.

## Execution evidence checks

The [edge pin](edges.json) covers the input paths, directory flags,
outputs, environment and command for every upstream Rattle action in
the external module graph. The three probe graphs in each of runs
50525561527, 50529044405 and 50546877336 agreed. The M0 application
pins also cover external inputs to its body, theorem and verdict.
[plan_check.py](m0/plan_check.py) tests omissions and substitutions on
copies of the actual graphs. The output beside a theorem or verdict
must include its own cache directory. This is how the pinned
`proofs.bzl` asks Bazel to clear the trusted cache for that action.

[experiment.py](m0/experiment.py) checks the fresh library producers,
including contract files, typing, upstream test proofs and both logic
trees. The application audit checks the full input set on each executed
step and ties consumed artifacts to those producers. The digest of a
`.rtb` checks the optimizer input. The verdict compiles the proved MIR.
An exported development cache is sealed after B01, outside the later
guest, and identified separately from the evidence archive.

## Rechecking a qualification and using its development cache

The [capture tool](m0/library.py) imports only a successful run of the
reviewed M0 workflow at the specified commit. Supply the numeric Actions
run ID, not its sequence number. It verifies the Actions digest, checks
every extracted byte against the measured manifest and replays the
external program, socket probe and positive numerical action audits.
The replay keeps the original runner paths for the recorded commands
and uses the pristine inputs on the reviewing machine. It never runs
a downloaded executable. Interpretation of the negative goals is a
separate acceptance step.

```bash
python3 -IB toolchain/m0/library.py capture "$M0_RUN_ID" "$M0_SHA" \
    "out/input/$M0_RUN_ID" > "out/input/$M0_RUN_ID.library.json"
```

Retain the archive, the extracted `review/evidence/` and the controller
logs. After reviewing the results including the actual B03 failure and
positive control, pin the accepted record as `toolchain/library.lock.json`
outside application changes. Only the operator can authenticate or
replace the pin. The controller can then download a private copy for
a fresh worker.

```bash
python3 -IB toolchain/m0/library.py fetch toolchain/library.lock.json out/stdlib
```

In that worker's offline phase, give [warm.py](m0/warm.py) an already
resolved external module, the authenticated `ready/library-cache`
directory, trusted lock and a new log path. This step requests only
the two upstream targets. It checks every active proof product against
the original fresh build, classifies disk hits as reuse, and records the
source receipt. Following application builds must omit the disk cache and
supply their own actual theorem, validation, verdict and publish actions.
T14 still requires a clean independent reproduction. A missing, changed
or expired cache is never evidence.
