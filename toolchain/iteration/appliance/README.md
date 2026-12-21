# Optional SDK mount for an isolated iteration guest

The ordinary guest keeps its existing read-only bind and verification path.
This helper is an explicit final handoff inside the **operator's** hosted
guest. It supplies the dedicated tmpfs required by
[`VerifiedSdk`](../../../tools/proven/src/integrity/resident.rs). It grants
no signing, release, reuse or latency credit.

## Engineering integration

Start with a separate unsigned exercise in
[`rehearse.py`](../rehearse.py). Keep the existing pinned build, installation,
full `package.inspect` before and after the guest, independently pinned plan,
operator checks, guest input restrictions, failure capture and replay.
Select the profile explicitly in the reviewed controller. Carry that choice
through both argument checks in the existing guest wrapper. Keep the
original argument list as the ordinary default. Do not select this profile
using an environment variable or an application file.

In the privileged inner branch of
[`tests/sdk/iteration/guest.sh`](../../../tests/sdk/iteration/guest.sh), skip
only `bind_ro "$sdk" /sdk` for the selected profile. Finish the normal
controls, work, temporary and result mounts first. In that branch replace
the final handoff with the following code.

```bash
exec /usr/bin/setpriv --no-new-privs /usr/bin/python3 -IBS \
    "$here/../../../toolchain/iteration/appliance/enter.py" \
    "$uid" "$gid" "$sdk" "$suite" "$pin"
```

For [the separate admission preflight](../admission/guest.sh) retain the
same manifest copy and all three pins. Use this handoff in its selected
branch instead.

```bash
exec /usr/bin/setpriv --no-new-privs /usr/bin/python3 -IBS \
    "$here/../appliance/enter.py" "$uid" "$gid" "$sdk" \
    admission "$plan" "$mode" "$manifest_sha" "$lock_sha"
```

Both require the existing clean environment and dedicated PID, mount and
loopback namespaces. Never invoke the entry point directly on the host.
Failure of a selected profile aborts that attempt. Never retry a failed
measurement under a different profile.

## CLI opt-in is separate

The handoff alone exercises the mount. For a resident `dev` rehearsal,
the reviewed observer must also pass `PROVEN_RESIDENT_SDK=1` in the
**CLI spawn environment** and expect it in offline replay.
[`watch.rs`](../../../tools/proven/src/host/watch.rs) checks that opt-in
and requires absent authority variables.
[`Process`](../../../tests/sdk/developer/capture.py) supplies an explicit
environment from [`Fixtures.environment`](../../../tests/sdk/iteration/fixtures.py).
An export in the enclosing shell or observer would be discarded.
Bind the choice independently on both passes, retain ordinary defaults,
and keep the standalone application environment unchanged. A successful
admission preflight alone does not exercise the resident watcher.

## Custody and scope

* The external controller authenticates the source, installation, CLI, lock,
  operator and plan. An unsigned build is engineering evidence only. The
  reviewed plan binds the installed CLI and lock separately. Neither field
  is taken from the application.
* PID 1 checks the existing private guest root. An unprivileged helper
  sizes the full inventory. The operator creates one fresh, bounded,
  executable `nosuid,nodev` tmpfs. A second unprivileged helper copies every
  directory, file and link, preserving signed modes, without copying
  privileges, xattrs or ACLs. Only these trusted helpers see the original
  installation. No SDK code runs before sealing.
* After the writer exits, the operator remounts the superblock read-only,
  makes it unbindable, enters the existing chroot and drops all capabilities
  including the bounding set. The guard checks procfs identities, the CLI
  mount and the complete sealed inventory. It rechecks custody and replaces
  itself with the original observer as unprivileged PID 1. No file is added
  to `/operator/tools`, `/work`, `/result` or the SDK. No credential, cache,
  host mount, disk image, service or additional swap file is needed.
* The operator must keep exclusive control of the guest, namespaces, ancestor
  paths, processes and real procfs throughout. A process cannot exclude
  hidden aliases or transient changes by an external privileged writer.
  The observer's inherited profile does not establish that a CLI actually
  acquired a resident handle. The installed coordinator must check its own
  executable, process and mount, run the full cold verifier and revalidate
  custody before use and publication.

## Capacity and evidence

`enter.budget` uses page-rounded file sizes and a page per link, with
64 MiB block slack and 4,096 spare inodes. It reserves a page per inode
and 4 GiB for processes. Available physical memory must cover this reserve.
Available memory plus existing free swap must cover the reserve and the
whole image. Both are capped by enclosing cgroup v2 limits. Require 3 GiB
free for work and 512 MiB for results after installation. Combine both
reserves when they share a filesystem. These are
engineering preflight limits. Actual guest usage can still exceed them.
No component is omitted to fit.

Keep the capacity preflight in `guest/stderr`. On successful handoff the
first line of `guest/stdout` is a canonical `proven.iteration.appliance.v1`
record with the original plan pin, CLI and lock digests, inventory digest,
capacity, monotonic setup boundaries, helper file hashes, procfs profile,
mount and exact observer arguments. It precedes the original cold and warm
measurements. Retain all later output and failures. Compare the inventory
digest to the operator's compact, sorted UTF-8 SHA-256 of
`package.locks(manifest, locked)` without a final newline.

Pin and retain `enter.py`, `guard.py`, `inventory.py` and the selected
wrapper in the reviewed operator source and engineering capture. Before
signed use, include the helpers in both observer rosters
[`assignment.py`](../assignment.py) and [`eligibility.py`](../eligibility.py)
and enforce the selected profile and its evidence in the acquisition and
replay readers. Keep the independent signature and timing gates.

Run the inert controls with no guest permissions.

```bash
python3 -IBS toolchain/iteration/appliance/test_offline.py -v
```
