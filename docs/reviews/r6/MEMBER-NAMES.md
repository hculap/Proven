# Verification review of general-v1 JSON member names

**Decision — support the proposed interpretation.** In a general-v1 request a decoded member name must match an exact declared ASCII field identifier. Apply the existing whole-body limit to the encoded document. Keep the decoded size limit on string values and enum labels. This changes acceptance of some requests. It requires the separate domain-owner decision in [PRD §11](../../../Proven-PRD.md#11-agent-workflow-and-specification-protection), line 547.

This independent pre-implementation judgment concerns SDK `64916fd78fb5caae1594e6f947affdd383a748bf` and target `e622f4cd2a2f13959a33a4510a006a1796a455c6`. Locations below use the target. It grants no implementation permission, domain approval, issuer authority or release status.

## Why this interpretation fits

- `docs/sdk/USER-GUIDE.md:132–149,177–189` distinguishes field identifiers, scalar value types, closed objects and the encoded body limit. `tools/proven/src/manifest/mod.rs:131–135` and `manifest/validation.rs:71–86,125–135` enforce ASCII spelling, reserved names and normalized uniqueness. Field name length has no independent cap there.
- `framework/specs/Generality.antt:121–134,233–234,249–269,294–299,1138,1191` uses identifier bytes in the field constructor, with a separate 256-byte predicate on string values and enum options. The interpretation leaves shape validity, typed candidates, validator equivalence and local contracts intact. The theorem starts after raw decoding.
- `tools/proven/src/generation/openapi.rs:26–45,83–94` emits exact properties and required names. It applies the string constraint to a property value schema. `generation/wire.rs:192–214` and `runtime/src/json.rt:25–47` reject undeclared keys and look up required fields by exact decoded spelling. Case folding and removal of underscores serve declaration collision checks only.
- Existing wording permits a broader reading. `runtime/README.md:97–103`, `tests/general/README.md:16`, `framework/GENERALITY.md:98–105`, `skills/proven-endpoint/references/application.md:31` and the default profile in `tools/proven/src/generation/openapi.rs:203` refer to strings generically. JSON names use string syntax. Clarify the value/name distinction in current public descriptions and generated metadata if the owner agrees. Keep archived materials immutable.

## Witness and effect

Use a POST body model with a sole required boolean field whose ASCII name is the letter `k` repeated 257 times. Supply the value `true` in any valid state. Compact JSON uses 266 bytes from 257 name bytes and 9 bytes for punctuation and value. Spelling the first letter as `\u006b` gives 271 bytes by replacing one byte with six. Both fit the 1024-byte cap in `docs/sdk/USER-GUIDE.md:179` and `runtime/src/json.rt:58–61`.

In the target, `runtime/src/json/reader.rt:96–99,157–160,210–235` sends both keys and string values through the same length check. The first excess byte sets the violation flag. `runtime/src/json.rt:62–75` and the guide at line 189 give HTTP 422 for the otherwise valid document. The required field cannot reach its typed call. Under the proposed interpretation both spellings project the same boolean to the declared handler, subject to all other route and input checks. Its domain response remains determined by its contract.

## Conditions and evidence still needed

- Preserve UTF-8 and escape checks, surrogate handling, syntax precedence, exact duplicate detection after decoding, closed-object membership and required-field checks at every level. Keep the 8-container and 64-element limits under `runtime/src/json/reader.rt:28–41,108–154,238–280`. Retain the 256-byte value limit under `runtime/src/schema.rt:73–83`, `manifest/validation.rs:190–195` and the formal value predicates above.
- Check the witness as a declared property through generation, OpenAPI, verified dispatch and a native request. Include an escaped equivalent, an unknown long name, a duplicate combining both spellings, a missing required field, malformed syntax, strings at and immediately over the byte limit, enum limits and the whole-body boundary. An unknown long key alone cannot discriminate the old parser from the proposed decoder.
- Retain the original flat-v1 profile, existing rejection cases, proof premises and protected expectations. Recheck affected stages against the new digest and retain both report views. HTTP observations remain TESTED. This review covers the interpretation alone. It records no native run for the proposed change.
