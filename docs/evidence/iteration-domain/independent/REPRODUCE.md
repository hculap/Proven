# Offline comparison

Use a reviewed local Git object store that contains the revisions named in [the review](REVIEW.md). The separate acquisition directory holds the supplied API snapshots, raw job logs, a read-only controller tree and all three untouched archives. For each of `baseline`, `edited` and `repair` it contains `iteration-domain-VIEW.zip`, `iteration-domain-VIEW.tar.zst` and `iteration-domain-VIEW/` with the original `checksums.txt` and `evidence/`.

Run from the review directory with the two absolute roots already set. Review the checker and verify its manifest against an independently held digest before use.

```bash
umask 077
sha256sum --check SHA256SUMS
/bin/bash --noprofile --norc offline.sh "$REPOSITORY" "$RUN_DIRECTORY" > replay.json
cmp observations.json replay.json
```

The launcher uses read-only mounts, network isolation and resource limits. It needs Linux, Bash, bubblewrap, Git, zstd, coreutils and Python 3.11 or newer. It reads only the named acquisition files, the Git objects, local system tools and its own review directory. It does not import or launch anything from the acquisition.

The report's `source` section names the historical comparison and acquisition anchors. In each view, `acquisition` describes its original ZIP, inner tar and file ledger. The paths in `preparation.sha256`, `domain.sha256` and `rejection.<case>.sha256` are relative to `evidence/`, `evidence/domain/` and `evidence/rejection/<case>/` respectively. The repository cache comparison normalizes only generated UUID components in contents-cache names and retains each content digest. Test-only harness sources are compared across this capture. Their consistency cannot confer separate trust.

The checker establishes the recorded relationships. It does not repeat the compilation or establish the authenticity of the API snapshots, signatures, machine boundary or permission grants.
