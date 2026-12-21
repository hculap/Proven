# R7 Inventory extension prerequisites

The [protected baseline](https://github.com/hculap/Proven/actions/runs/50646508453) used [source 7401ad6](https://github.com/hculap/Proven/tree/7401ad6ebaa7fc51324fbec66a004ba59309ebcb). Its [required check](prerequisites/check.json), [accepted qualification](prerequisites/qualification.json), [measurement](../../evidence/qualification-r7/measurement.json) and [effective rules](../../evidence/qualification-r7/rules.json) establish the input to the policy review. The subject digest is `c333568e77e40967a4f0e88abaacc5c54b7121eb89204f6bf60a209898acb60a`.

The [assignment](../t13-assignment.md) has SHA-256 `2e8d826fa6e577270a743f4b7139640e5dc543bb04caf229aea128b022183b5b`. A `t13-freeze` job generates the proposal only. It has no application agent and receives no trial permission. The [approved intent](../../reviews/intent-v1.md) does not by itself approve the change policy.

## Proposal for owner and technical review

[Freeze 50742468566](https://github.com/hculap/Proven/actions/runs/50742468566) measured the application and generated the [policy](policy/policy.json) with SHA-256 `65b0fb7a431ad85825af4b13ac1030ff97ce31d453b99f1dec293b8abdeb2272`. The authenticated archive index is `d54aff3d8185b8aa3b105ad08d9950b44df86fe08af5eb7ee90ad28f1548f082`. The [public assignment](policy/public/TASK.md) fixes the declaration, required tests, protected V11 relation and change limits. The two policy variants differ only for an additional applicant predicate that would require proof of equivalence.

The permission would apply only to this trial's read operation and the accompanying files in the [change scope](../t13-scope.md). It would leave the base example, V01–V10, the checker, infrastructure and trusted acceptance expectations unchanged. The freeze issued no edit grant. A measured attempt needs three separate decisions bound to the exact policy above.

## Approval of the single attempt

On 21 December 2026 the [domain owner](review/owner.txt) approved the exact proposal at [78d62e9](https://github.com/hculap/Proven/tree/78d62e9a5bdf3c75994576c8aa39e277131b6cd0/docs/trials/r7-eligibility). The [verification reviewer](review/verification.txt) and [execution reviewer](review/execution.txt) supplied their decisions independently. The [authorization record](review/review.json) has SHA-256 `e490b2916d6003ff6e697623ae3b08c2676dac505b0e4e31284e447794e34605` and binds all three to the unchanged policy. The owner's statement is a transcript of the project decision. It does not purport to be a digital signature.

The trial starts from the approved clean inventory project and frozen assignment. It permits one fresh client, 30 combined check and prove invocations, 120 minutes of active time including tool calls, and at most 400 mediated requests. Only pre-start warmup and queue time lie outside that clock. No outside assistance or intervention is permitted. Preserve the outcome of that client even if interrupted. An authenticated replay uses the original submitted bytes without a new model call. Qualification, implementation evidence and release decisions remain separate.
