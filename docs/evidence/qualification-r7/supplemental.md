# Two failed supplemental observations

Both standalone CLI jobs on [the signed source](https://github.com/hculap/Proven/tree/7401ad6ebaa7fc51324fbec66a004ba59309ebcb) failed the T11/T12 suite. I retained both failures. The same source and [independent acceptance scripts](../../../toolchain/cli/acceptance/) passed the entire suite in the [protected PR job](README.md). Nothing in these two jobs fills a missing case in that job.

| Observation | Attempt 1 | Attempt 2 |
| --- | --- | --- |
| Job | [156278038430](https://github.com/hculap/Proven/actions/runs/50646451944/job/156278038430) | [156320605476](https://github.com/hculap/Proven/actions/runs/50646451944/job/156320605476) |
| Capture | `cli/commands/prove.timeout.json` | `cli/commands/prove.open.json` |
| CLI response | Exit 6, TIMEOUT | Exit 4, OPEN_GOAL on V03 balance |
| CLI run | `p-5e22e510ae2326e28d3efde42845acc7` | `p-d90ae735c680ff607ace58cd74382eaa` |
| Artifact ID | 17378214611 | 17386499459 |
| ZIP SHA-256 | `501f585a833a4fc16c36a916bd45193264740df32aebee2933c27d869ddf8ae3` | `5820123959b091644e8f3990712fd7969dc03b4a62d5999f512cb953bd826dd3` |
| Original checksum list SHA-256 | `4a97107045f405816a025f621445a22c2b417c802dcf90856589fa8a9bf25c50` | `7407abb758da80f95561967a24d379eaeef76c180164f2a1935245601105af8e` |
| T12 workflows archive SHA-256 | `cf206aae327729e2c1af3094637dcaa56ef9d15998aef2171116c5585da4f361` | `1d75f9f4d365f00b7fa06fb7699b37cf6d3f71ac1f8b1f1708c102e9977944e6` |
| Trace SHA-256 | `7e9af2838863874311ea6363dadbea131335b990c09c335189f95dc4d2839cb7` | `1f86045c2771943782efbd1df45ddc90ed9574462a8c951220baff734156da16` |

The [trace reader](../../../toolchain/cli/acceptance/capture.py#L451-L544) requires the actual numeric result of each task creation. In attempt 1, lines 2001 and 2008 show a split `clone3` returning `?`. A separate unfinished `execve` ends at line 2010 and the trace records SIGKILL. In attempt 2, line 2899 shows a `clone` with `<unfinished ...>) = ?`. The missing open-goal capture then left three priority comparisons without their input. The command messages alone cannot account for all launches.

I reproduced `incomplete task creation` from both complete traces and their minimal excerpts. An independent positive fixture with a complete child launch counted that launch. The [reproducer](../../../tests/evidence/trace_refusals.py) accepts the two direct files from the original authenticated workflows archives. It executes no content from them.

```sh
python3 -IBS tests/evidence/trace_refusals.py "$FIRST/launch.trace" "$SECOND/launch.trace"
```

Both traces, requests, stdout, stderr, outer checksum manifests and metadata were retained in the private evidence store. The first artifact returned HTTP 404 on 21 December after the rerun. Its retained copy supplied the first trace. The second artifact was reacquired and all 2,355 entries and the nested file digests were checked. The [separate validation pilot](../controls-r7/diagnostics.md#standalone-validation-pilot) does not change either suite outcome.
