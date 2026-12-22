# Native AnTT interface experiment

[Run 50947314110](https://github.com/hculap/Proven/actions/runs/50947314110)
used `409c932a6c18b636e10af9ad89b2b121daedb7c6`.
The [workflow](../../../../.github/workflows/worker-link.yml) runs a separate
native AnTT test process in a disconnected guest. The
[experiment](../../../../toolchain/worker/link/prefix.rs) compares checking a
small complete project with first checking lower libraries and then checking
the final project against those interfaces. It has no Rattle Program, ELF,
SDK, or LAT authority.

## What the archive establishes

* The five named upstream linking checks in
  [guest.sh](../../../../toolchain/worker/link/guest.sh) passed. Six other
  upstream tests were outside that invocation.
* [The independent reader](observations.json) found 21 accepted and 13
  refused checks. A second export of the same lower library had the same
  bytes. A broken export produced no interface. Both split modes rejected
  missing and mixed owners and a lost record. Their first diagnostics on
  both changed proof mismatches matched the unsplit checks.
* [The input replay](inputs.json) covers the original upstream tree and
  ten rejected changes to observer fixtures. The initial local interface
  reader omitted the length field in the native hash input. The first
  failed decode and correction are preserved in
  `r10/antt-hot/independent-prefix/link/audit/{attempt1.log,attempt2.log}`.
  The original archive was unchanged.

## Replay

Under `r10/interfaces/50947314110`, check the ZIP and tar hashes against
`observations.json` and the authenticated GitHub artifact digest. Then run

```sh
cd worker-link/evidence
sha256sum --strict --quiet -c ../files.sha256
grep '^test result:' original.log controls.log
grep '^link-v1 end ' controls.log
cmp interfaces/case-first.interface interfaces/case-again.interface
```

The captured `proven.sha256` matches all 4,423 Git blobs in the controller
and hashes to `ea0f1d36a6ee3c3844f3bf2e17ba8e798c24b698809606deb0be23a7527525b3`.
The two independently produced JSON files have SHA-256
`ff250911726a1ca80a5804fb6bd707d2f4cc24cc81a2c45ecf63470ed60ba774`
and `844e4b6772b4278a69eeb1d6c89bf6e1b8d5719c6bce7e818de9c90cbfce702c`.
