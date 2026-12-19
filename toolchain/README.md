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
