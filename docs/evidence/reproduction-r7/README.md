# R7 clean base reproduction

**FAIL at input equality.** The [second Linux qualification](https://github.com/hculap/Proven/actions/runs/50742950640) succeeded from a fresh checkout of `7401ad6ebaa7fc51324fbec66a004ba59309ebcb` using the [documented procedure](https://github.com/hculap/Proven/blob/7dde37421827058d57ae24aa291c838d573a4dab/docs/operator/reproduce.md) and [same signed SDK](../sdk-r7/descriptor.json). No model participated. The [first run](../qualification-r7/README.md) and [second measurement](measurement.json) agree on the program, generated output, tests, mutations and PR decision. The [independent review](REVIEW.md) and [guest comparison](guest-diff.json) establish a difference in the environment. The first runner used an Azure kernel and the second used an AWS kernel. A04 and the hashed toolchain settings carry this difference into release inputs.

| Item | SHA-256 or identity |
|---|---|
| Second controller | `1a52b13c52926f85e5420f4a5e6f128225254ae6` |
| Second ticket | `0c5d671a79c23685c2575390f47359a25972084eeb690e0f680b09edaaaabc2f` |
| Second measurement | `861699deb7fd6aa4c9c19e5d706e5e0efeb152587ff0af339e4231ffee996f6b` |
| Second qualification archive | `8658665e2e3332328922b49bb0400402dba1464197fe5772e3ca41ec6a7d1f45` |
| Second run | `p-519f449ebdad47f4d900db2985685dda` |
| Second report | `1bc716727b5c7674a140c74c50b14c7019bf9e96704a4046825b297eb118bce0` |
| Both measured inventory executables | `315ba9e01ea8d167e9f93e1d96081db945fcbe57f07cccbb9dfaf6c6e9af022d` |
| First and second operator descriptors | `d606b36ccb47961e5b7b8378741833c7038d26a59b0d787e1b56b6c25fa758ba` and `2324756d6a91cc4644bbdadc3de91cda647c1eafc7150264fb0d58e8fe694aa4` |

For the comparison, both archives were reopened, their manifests checked and both complete run trees reconciled against the independent descriptors. Running `adjudicate compare` on those two authenticated run directories with their report SHA-256 values returned [exit 3](compare.exit). The [comparison log](compare.log) records the digests and [error](compare.stderr). This compatibility replay used the local ARM64 build of the reader at `b7d0697fab4effd6552ca9917ee98c455f1c3e6f`, SHA-256 `0706eff0783cbbfb0aece21bb9f156e6da64f5f03ff8f2bf413ab7074b8cd622`. It confers no release authority.

The [independent index](index.json) and [checksums](SHA256SUMS) cover the independent review packet. Both runs also exhibit the refusal reporting defect documented in [N05-A](N05-A.json) and [N05-B](N05-B.json). The [single R7 T13 submission](../eligibility-r7/README.md) failed. No successful extension existed to replay. T14 therefore fails beyond the environment comparison as well.
