# Pinned language notes

These project instructions track the Rattle and AnTT [upstream revision](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56). For full source work, consult `skills/rattle/SKILL.md` and `skills/antt/SKILL.md` at that exact revision. For an installed project use the local instructions and the project’s checked example. Do not import code or proofs from outside a trial.

## Rattle

* Inspect the generated signature and `#[total]` annotation. A body file includes its braces. Use Rattle’s expression syntax and explicit constructors. Match every decision. Keep arithmetic in the declared machine type, prove bounds before doing arithmetic and avoid unchecked conversions. The logic exposes natural values for unsigned integers.
* A borrowed value has a logical projection. The framework uses `a.now` for the current arguments in a handler contract and the reference in executable code. Clone a permitted owned value before returning it if that type requires ownership. Check actual derives on the generated type.
* A loop needs preserved facts for each iteration. For total functions, show termination. Keep reads free of state assignments. A transition returns both decision and proposed state. Commit belongs to the reviewed dispatcher.

## AnTT

* The starter’s `specs/Contract.antt` supplies a seed, invariant and logical value. `specs/Witnesses.antt` proves a conjunction with a pair. `refl` closes a definitional equality. Use equality substitution with an explicit motive where reduction is insufficient.
* Look up the generated `needs` name from the current diagnostic. Keep the module header, target parameter, named imports and universe parameter intact. Explicit theorem annotations refer to the current target’s goal family. The argument record contains only facts available on that path. Eliminate a branch before projecting facts specific to that branch.
* A changed branch can change the shape of the goal record. A type mismatch in a proof record does not refute an arithmetic clause. Check named facts against the actual diagnostic. If automation cannot close a valid result, use a small checked lemma within the allowed proof scope.
* A filtered check has diagnostic scope only. An ordinary verdict covers the whole program including its current imports. Reject assumed or skipped local goals and preserve the publisher’s evidence.

Use the [error example](diagnostics.md) for a concrete missing term and its repair.
