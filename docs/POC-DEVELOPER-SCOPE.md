# Developer workflow required before public release

**Release blocked.** On 21 December 2026 the owner made the following
workflow a condition of shipping Proven, including the first public PoC.
Preserve the original gates and the signed candidate history. Report this
condition separately from the original SI05 timing observations.

* `proven dev` watches for edits and reloads automatically on loopback.
  Exercise an edit, a broken edit and a repair in one session. Match the
  response to the new checked executable. Clearly identify a failed reload
  and never attribute an old executable to changed source.
* `proven check` returns actionable diagnostics in seconds. Use a provisional
  engineering budget of five seconds for each warm edit and repair check.
  The owner requested seconds and has not specified a precise cutoff.
  Exercise the CLI and MCP with the same changed function.
* `proven prove` supports incremental background verification. Show that
  unrelated work is reused and changes invalidate the affected dependency
  closure. Superseded, cancelled and failed jobs cannot confer a verdict.
* `proven build --strict` runs full verification and publishes only the
  corresponding ELF. Keep existing strict commands and their evidence
  requirements. A warm diagnostic or previous proof cannot stand in for
  the required executed verdict and publication.

Use the installed SDK on a clean supported host. Record cold and warm
measurements separately, with input hashes, commands, cache origin,
diagnostics, action records and executable identities. Include broken
proof and stale dependency controls. Require independent review before
lifting the release hold.

The [R8 measurements](evidence/sdk-r8/timings.json) already fail the warm
diagnostic budget. To check that part of the requirement locally, run

```bash
python3 -IBS tests/sdk/warm_latency.py docs/evidence/sdk-r8/timings.json
```

This checks timing only. A passing timing check cannot authorize release.
