# Admission compiler control

**Disposition.** The direct compiler control has the same Admission source, application action descriptions after the compiler substitution, successful publication hashes and rejection outcome as the earlier native measurements. The intermediate bytes differ. This is unsigned evidence for planning, with no release, latency, signing, owner approval or worker session credit.

## Evidence and bounds

* The externally pinned [control 50967785862](https://github.com/hculap/Proven/actions/runs/50967785862), job 157345518828, artifact 17509693122, is at `7bc62a01b1b08e1fb3c0bacc7dedac2c9d8c3068`. The control ZIP SHA-256 is `d246d1842753743543e631e67b266d1067e370c28dc9a281a7d73f8bd1a8a7fe`. The enclosed zstd SHA-256 is `1c6547521713a1b1df102a55d5be378136b7bd54a3bf021f2a0b51e7bae04dfd`. `archive.py` joins run, job, upload log, object metadata and original bytes. Its Git blob roster recreates the captured `engineering/proven.sha256` for 4,486 tracked files and checks 21 retained controller sources against that revision.
* The original [native 50933176059](https://github.com/hculap/Proven/actions/runs/50933176059) covers all four views. Its anchor is `docs/evidence/iteration-loopback/DRIVER.md` at that control revision. The original [domain 50856660266](https://github.com/hculap/Proven/actions/runs/50856660266) covers the three successful views only. Its separate anchors are in `toolchain/iteration/admission_sources.py`. The reader verifies both levels of archive hashes and their member inventories. The raw reference BEPs, spawns, programs and verdict copies agree. The native run also retains publications and a failed build directory without a publication.
* The worker SHA-256 is `c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8` from `control/worker`, `ticket-build.json` for [50929203742](https://github.com/hculap/Proven/actions/runs/50929203742), the control Genrule and consumed inputs. The original SHA-256 is `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` from the original Genrule, measured program inputs and the control's before/after record. The control archives no separate copy of the final ELF. Its BEP and spawn digests are corroborated by the live check in `toolchain/iteration/admission_control.py` lines 133–150. The original ELF copies were hashed here.
* All five original archives were read as data only. Metadata is checked locally against the specified anchors. This procedure does not authenticate a remote service, redo an SDK signature ceremony, execute any guest binary or independently reobserve the original filesystem.

## Comparisons

The reader reconstructs the graphs, build arguments, source bytes, generated inputs, role and target, flags, environment, tool, runner, cache use, direct outputs and private tree members for every executed Admission action. In `RESULT.json`, `productsSha256` is SHA-256 over compact sorted UTF-8 JSON with full paths as keys and direct SHA-256 values, without a final newline. The per-action file commitments cover the full path, hash and length. All product counts below come from the corresponding `spawns.json` across the control and native runs. The two positive terminal products in each accepted row also match the domain bytes.

| View | Direct | Private tree files | Different hashes | Published ELF SHA-256 |
| --- | ---: | ---: | ---: | --- |
| baseline | 6 | 474 | 478 | `ca87d68fbadd74ae8dc2527604debfaacf57698392df62f4b726cfe6a807291d` |
| edited | 6 | 474 | 478 | `da97fe7e048d9c15a301d7e7025b2be9254bc8a53110307ab2d7efbc6809e3f0` |
| broken | 2 | 309 | 311 | absent |
| repair | 6 | 474 | 478 | `b68ceda38aa4ef7bafb7b8b54746c0a54278c0a5235c74c657b8cbdf7727fbab` |

* Each positive has identical verdict and publication bytes. The body pair, both theorem outputs and every private cache member have different hashes. Use separate intermediate expectations for the worker and keep the original controls.
* Broken is the repair source with the single specified hole in `proofs/Lib.antt`, derived from `admission_control.py` lines 36–49. The generic `control/edit.json` belongs to the Hello flow and supplies no Admission source. Both theorem actions exit 1 with matching command, location and diagnostic in the BEP and stderr. The failed control retains the body pair and private tree files. It has no successful theorem, verdict, publish action or published target. The controller also checks the absence of the terminal paths and further axioms in the live directory.
* The `program.json` graph has 750 actions in the control, 749 in native and 747 in domain. All 27 application records agree after changing only the 22 compiler executable slots and their declared inputs. This comparison covers owner, mnemonic, arguments, environment, input and output paths. The original graph checksum stays distinct from the override's. All 59 shared baseline spawn methods agree. These comprise 5 Admission actions and 54 dependencies, including 2 external RattleLogic shell wrappers whose compiler slot is the script's exec operand. Original captures use a disk-cache upstream restore. The control uses a direct compiler override, no disk cache and a separate Genrule. It never demonstrates dispatch, process reuse or a worker identity in the installed session.
* Of 10,984 direct products in the independent [cold 50965199490](https://github.com/hculap/Proven/actions/runs/50965199490) projection `e71a5ef7d3f5da2cb6ab7b86ab58e22af1502fded5eb555ffc74d4d6f7423be7`, all 10,976 in the control's external library scope have the same path and hash. The other paths are the client and seven library object files. Those eight need their own cold and restore evidence. This comparison cannot enroll any cache.

## Reproduction

Supply the trusted Git directory, read-only raw run directories containing the metadata, logs, ZIPs and enclosed zstd payloads, and the separately replayed cold projection. Run from a host with Bubblewrap, Python, GNU coreutils, Git and zstd. The command keeps evidence read-only, isolates the network, limits memory and time, and prints results only after the refusal suite. The replay has 26 commands from the launch records, including 23 with archived BEPs and three original domain analyses represented by their recorded launch, exit and pinned graph. All 14 in-memory alterations in `controls.py` must refuse at the intended check. These include compiler, argument and environment drift, wrong job count, stale publication, source and digest mismatches, duplicate input, cache hit, false success, missing proof, added theorem output and inconsistent failure evidence.

```bash
/bin/bash verify.sh "$GIT_DIRECTORY" "$CONTROL_50967785862" "$NATIVE_50933176059" \
    "$DOMAIN_50856660266" "$COLD_PROJECTION" >replayed.json 2>replayed.log
cmp RESULT.json replayed.json
cmp RESULT.log replayed.log
```

The reference result is `RESULT.json` SHA-256 `e5d21dbe66f1a6c57028dd7b979a864ed1369e0de98b72cbe5daefeb9e401228`. See `SHA256SUMS` for the reader, notes and log.
