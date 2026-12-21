# R7 Inventory extension prerequisites

The [protected baseline](https://github.com/hculap/Proven/actions/runs/50646508453) used [source 7401ad6](https://github.com/hculap/Proven/tree/7401ad6ebaa7fc51324fbec66a004ba59309ebcb). Its [required check](prerequisites/check.json), [accepted qualification](prerequisites/qualification.json), [measurement](../../evidence/qualification-r7/measurement.json) and [effective rules](../../evidence/qualification-r7/rules.json) establish the input to the policy review. The subject digest is `c333568e77e40967a4f0e88abaacc5c54b7121eb89204f6bf60a209898acb60a`.

The [assignment](../t13-assignment.md) has SHA-256 `2e8d826fa6e577270a743f4b7139640e5dc543bb04caf229aea128b022183b5b`. A `t13-freeze` job generates the proposal only. It has no application agent and receives no trial permission. The [approved intent](../../reviews/intent-v1.md) does not by itself approve the change policy.

## Proposal for owner and technical review

[Freeze 50742468566](https://github.com/hculap/Proven/actions/runs/50742468566) measured the application and generated the [policy](policy/policy.json) with SHA-256 `65b0fb7a431ad85825af4b13ac1030ff97ce31d453b99f1dec293b8abdeb2272`. The authenticated archive index is `d54aff3d8185b8aa3b105ad08d9950b44df86fe08af5eb7ee90ad28f1548f082`. The [public assignment](policy/public/TASK.md) fixes the declaration, required tests, protected V11 relation and change limits. The two policy variants differ only for an additional applicant predicate that would require proof of equivalence.

The permission would apply only to this trial's read operation and the accompanying files in the [change scope](../t13-scope.md). It would leave the base example, V01–V10, the checker, infrastructure and trusted acceptance expectations unchanged. The freeze issued no edit grant. A measured attempt needs three separate decisions bound to the exact policy above.
