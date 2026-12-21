# Resident compiler observation, phase 07

**Failed.** No difference is waived. The original controller stopped comparing at the first differing product. An independent offline projection of the retained hashes checks the other products too.

## Scope of verification

The run is 50876579650, worker 157036909960, push attempt 1 on a2a9e015c82dff6c3c63244ab8baede4c7d6203c. The supplied GitHub snapshots identify worker-study-1 artifact 17471644610. audit.py rehashes the ZIP b4092444e79a1acb49e595431fd7836008d27007982dd65210a72d2cf4d92c0b and sole compressed tar bae34d66f4f607749ca09642ca823e929fb22286673045f425befa7688647ebb, checks the expanded bytes against 257 ordinary archived entries, and reads only data. audit.json SHA-256 a2011c1a009ba6a120cf5b104f8ac3ca305e2b5c03eabd064787df81c5583cae preserves the detailed identity map. I used the supplied API receipts offline. No downloaded executable was launched.

Production and independent spawns both have fresh successful bodies, application and tests theorems, verdict and publication under the observed compiler 155c60e730438e3bb5ee58bff0422865f2f0fea1f134a269dd1e8ea571624c31. I checked the application source inputs listed by the actions against the per-stage input manifest. The common edited snapshot differs from baseline in specs/Lib.antt, src/main.rt, src/openapi.json and src/witnesses.rt. Change, repeat and detail imported identical baseline caches. Broken and repair imported the changed caches. Broken changed only proofs/Lib.antt, activated only the theorem worker and exited 1 without a current output. The diagnostic reports a hole at proofs/Lib.antt:9:41. The first role processes were retired. Repair began with new processes and the edited source. These observations come from result/{production,independent}/spawns.json, *.inputs.json, *.outputs.json, */session.json, sessions/*/{end.json,stderr} and broken-theorem/stderr.

Across the 735 retained file digests, change and repeat are identical. The serialized detail control and repair are identical. Their six products match the independent producer. The original six baseline products match production. Exactly two hashes differ between the resident edited pair and the fresh controls. The other 733, including all 729 cache members, agree.

| Product | Edited and repeated | Detail, repair and independent |
|---|---|---|
| hello.theorem | ac694ddee51ba649181e0b4d85cc4a7830536e43e01d5f0e1be0f3affb256bcd | 4ee21057eb3cf5204c309922cd75d35789e1e6b9059e3d8a65d072be41f76e5b |
| hello.tests.theorem | 4ef25109e6f9b5c8a776cd07d15e131fa51ed4d6d23c8409afaa2d559dc30e8d | c4fdc7007cc4165d0917cdab0f7d9633fb9b888ce5f556b5c17cfbe3bc2f9c44 |

The changed verdict and executable both hash to eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f, distinct from baseline. This agreement never substitutes for the theorem comparison. There are no raw .theorem payloads in the original ZIP. The actual generated project and role output bytes are represented by their recorded digests. Source and producer identity checks are bounded to those records.

## Diagnosis

Pinned Rattle 3237c1496bb7566637d2bacf51c67d8c984d4e56 compiler/base/src/item/claims.rt:19–45 creates a SetOnce log for a process. Repeating start_claims on the same image never resets it. Deduplication at lines 132–161 keeps the same names already present. A newly edited program can acquire entries from a prior step. Ids::with_own in compiler/cli/rattle/src/ids.rt:53–63 merges the process log, checks collisions and serializes the origins in sorted order. The proof step writes these IDs with the layers and records at proofs.rt:405–420. An old origin can therefore affect the theorem envelope while the current proof artifacts and executable stay byte-identical. An old origin could also cause a spurious collision or exhaust capacity. This is a genuine process-lifetime defect. Neither the symptom alone nor the synthetic controls proves that it caused the exact original bytes. Serial order variation, other process state and nonreproducing differences need the hosted control.

## Proposed experiment

project.py SHA-256 e5f6ac037ded4e25cca9ee6e47505d94b35eb71197ecb9c062217ec5e1f39dc8 runs in a fresh disposable copy/rattle after interior.py including the non-discard timing pass, then session.py. The phase 07 input hashes c5052055… for proofs.rt and a7960299… for main.rt were exactly reproduced. projected.sha256 SHA-256 6c04d8826af920294557051872af32b84d61c5156c8b4d03485c50fed2944d42 pins all five changed sources. Ordinary starts retain stock behavior. The worker explicitly propagates its bounded ticket to the original claim start site. Later steps require the immediately preceding ticket and proof-log read, retain the prior capacity check, invalidate every old deduplication slot, clear used words and reset length. No current declarations are filtered. The prior pool joins before the next request via Pool::end with set_brief(false), from compiler/pool/src/lib.rt:105–135. The controller's serial single-role execution and fail-stop behavior are prerequisites. The theorem uses ids.with_own as before. The executable verdict has its own check at compiler/cli/rattle/src/proved.rt:39.

After pin verification and the new source identifier, the following compile-only check uses the genuine x86 guest and isolated compiler. The assignment of compiler and the bootstrap helpers is as in observe-build.sh. The early probe takes the preexisting lower interfaces. Follow it with the complete affected rebuild and a fresh production and independent action comparison.

```bash
cp -R build/stage5 build/check-claims
for step_name in interface codegen-interface bodies
do
  source_step "$compiler" build/check-claims compiler/base "$step_name"
done
```

checks.log records thirteen private offline checks via checks.py and fixture.rs. The old and projected log algorithms were compiled with the Rattle drop-only annotation removed and a Rust one-shot cell, tiny fixture IDs and a deliberately shared synthetic collision key. Repeated commands reproduced the old extra ID. The proposed reset made the new IDs equal to a fresh process. Controls covered a current collision, excess capacity, unchanged ordinary behavior, a previous unconsumed log, sequence bounds, simultaneous writers and repeated empty names. This is an ownership test, with no native Rattle proof credit.

theorem_diff.py is a private structural diagnostic for any later retained pair. It requires two preauthenticated file hashes, identifies the input, claim, later payload and tail sections, and exits 1 on any difference. It validates no proof or internal checksum. diff.log covers synthetic layout examples only. Keep both samples and all original negative evidence. Require live matching proofs, denial on damage, unchanged previous publications, rejection of the broken source and full independent outputs before proceeding.

```
python3 -IBS theorem_diff.py RESIDENT_FILE RESIDENT_SHA256 FRESH_FILE FRESH_SHA256
```
