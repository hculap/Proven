# Editing an installed Proven project

Use the [installation and project guide](USER-GUIDE.md) with a verified 0.1.9 SDK or a later compatible version. The development loop needs a private writable home and any x86-64-v3 Linux machine with AVX2. The services listen only on `127.0.0.1`. The [acceptance log](../DEVELOPER-ACCEPTANCE.md) distinguishes engineering timings from the signed results.

## Run and reload

Start in a new directory with port 8080 free.

~~~sh
proven new my-api
cd my-api
proven dev --json
~~~

Leave this command open. Each event is a complete JSON line. The first one is normally `PREVIEW_UNVERIFIED`. Your source has compiled and already answers at `data.preview.address`. **No proof covers this program.** The full proof of the same source runs behind it. Wait for `STARTING` with the checked executable, its SHA-256, process ID and address before you rely on the service. From another terminal on the same machine, run

~~~sh
curl --noproxy '*' --fail --silent --show-error http://127.0.0.1:8080/hello
~~~

Hello initially returns `{"message":"Hello, world!"}`. On an edit, the supervisor retires the running program before it builds the new source. These events follow.

| Event | Program at the address |
|---|---|
| `SUPERSEDED` | None. The edit came before the previous source had a proof result. |
| `RELOADING` | None. The supervisor is reading the new source. |
| `PREVIEW_UNVERIFIED` | The new source, compiled without a proof. `data.preview` names its address, process ID and digest. |
| `PREVIEW_FAILED` | None. The diagnostics give the reason, such as a compile error with its location. |
| `STARTING`, `RELOADED` | The checked executable of a finished full proof. It has replaced the preview. |
| `RELOAD_FAILED` | The full proof failed or was refused. The event describes no checked program. If `data.preview` is present, that unverified preview is still running. |
| `UNREVIEWED` | The preview, if it compiled. This SDK has no review for the source, so no proof runs. `data.unreviewed` counts the files that differ from the reviewed starter and names the first ones. |

Use a preview to try out an edit. It can behave in ways that the proof then rejects, and upstream [makes no guarantees](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md) for a build without a proof. Tests, reports and publication accept only a checked executable. The first preview of a session also compiles the standard library, so later ones arrive sooner. The digest of a preview can differ between two builds of the same source.

Compare `data.generation`, the run ID, the input digest, the executable digest and `data.servicePid` across `STARTING` and `RELOADED` events. Each new server starts with initial state. Equal checked binaries are possible after restoring an earlier version.

Correct the source and save it again after a failed event. Keep the supervisor alive through the repair. Use Ctrl-C to stop the session. If the enclosing machine or supervisor is killed abruptly, terminate the whole isolated process group before restarting.

The preview needs version 0.1.9. Up to 0.1.8 the first event is `STARTING`, and an edit goes from `RELOADING` straight to `RELOADED` or `RELOAD_FAILED`.

## Work on your own API

A preview accepts any source. [Add an endpoint](USER-GUIDE.md#add-your-own-endpoint) to Hello, or start `proven dev` in a project of your own. The installed starter's review covers only a bounded set of changes to Hello. For everything else the event `UNREVIEWED` says so once per save. It normally follows the preview. After the start it can come first, because the first preview takes longer. It is no failure. It means that nothing beyond compilation was checked, and that `build`, `prove`, `test` and `check` refuse the same source with exit 3. Under an operator's grant a preview accepts only what the grant accepts, and the machine must have no network interface except loopback.

Such a preview is unproved code. It runs with all your rights and without a sandbox, like any program that you compile yourself. While `proven dev` is open, whoever can write to the project can run code as you, and that includes a coding agent. Open only projects that you trust.

Every save reads and copies the whole project directory. Keep secrets, large data and other dependencies outside it. The directories `.git` and `out` do not count. Neither do the swap, lock and backup files that Vim, Emacs or Kate keep beside an open file.

An own project needs `api.toml`, `policy/catalogue.json`, `policy/bindings.json`, `policy/documentation.json`, the state type in `state/` and one body per handler in `bodies/`. Add the files under `specs/`, `proofs/` and `tests/` when you prepare the proof. Follow the [edit rules](USER-GUIDE.md#before-editing) for a source that has a review. A change to a protected declaration, witness, dependency, grant or project identity can require a new review or a new session. An old binary cannot satisfy the new source.

Only one program can listen on port 8080. If another one already does, the session ends with `PORT_IN_USE`.

## Get feedback on a proof

In a disposable Hello project with the reviewed starter, open `proofs/Lib.antt`. First run the complete check to populate the native diagnostic state. A cold check includes tool setup and can take minutes.

~~~sh
proven check --json
~~~

For a reversible broken edit, replace just `specs.witnesses` on the right of `initial-returns-clause-examples known =` with `?`. Save and run

~~~sh
proven check --only initial --json
~~~

Inspect the open goal and its source location. The expected proof failure exits 4. Restore the original expression, save, then run

~~~sh
proven check --only initial --json
proven check --json
~~~

The first command selects one function. The second uses the complete diagnostic targets. For MCP, start `proven mcp` over stdio and invoke the advertised check tool with the same project and function filter. Keep measurements of tool startup separate from time spent in the check.

A warm check reuses the installed native development launchers and AnTT's checked module cache. The proof transcript and cache observations for a check are under `out/RUN/check/`, including `incremental.json`. A source change causes the verifier to re-evaluate dependent modules. A changed grant, SDK, target layout or missing diagnostic state can require another cold check. An interrupted update has no trusted reusable seal. Keep this cache local to the same trusted operator and filesystem.

## Run proof work in the background

Submit from a fully reviewed installed project with the local CLI. Copy the exact `data.background.jobId` from the JSON reply. It matches the run ID.

~~~sh
proven prove --background --json
~~~

Enter that ID after the next command prompts for input. Repeat the status command to follow the job.

~~~sh
read -r job
proven prove --status "$job" --json
~~~

Use the following command only when you want to stop an active job.

~~~sh
proven prove --cancel "$job" --json
~~~

`QUEUED` and `RUNNING` are provisional. The worker first performs an incremental proof check. Success still requires the full program verdict and corresponding publication. `PROVED` can be used only with current inputs and an authenticated receipt. The CLI rechecks the installation and stored evidence. A subsequent submission supersedes an unfinished older job. `FAILED`, `STALE`, `CANCELLED` and `SUPERSEDED` cannot grant a verdict. A revoked grant or a changed source can also prevent the status request itself from being authorized.

## Make a strict build

~~~sh
proven build --strict --json
~~~

This runs full verification in a fresh workspace and identifies the published ELF and its digest on success. A warm diagnostic, a queued job or a previous publication is insufficient. Run the [strict acceptance sequence](USER-GUIDE.md) on unchanged inputs for a report. A successful build alone does not certify HTTP byte behavior, the whole test suite or release readiness.
