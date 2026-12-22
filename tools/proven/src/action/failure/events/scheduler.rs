//! Recognize only the pinned AnTT scheduler's single resource notice,
//! between the authenticated action summary and its first error. The raw
//! measured and BEP streams must already agree, including this entire line.
use crate::action::{bad, check};
use std::io;

const START: &str = "antt: memory is short, so some of the ";
const WAIT: &str = " jobs wait at times: ";
const END: &str =
    " MiB are left to take. Under `ulimit -v` or `ulimit -d` each job's stack counts as 1 GiB";

fn decimal(value: &str) -> Option<u64> {
    let n: u64 = value.parse().ok()?;
    (n.to_string() == value).then_some(n)
}

/// The job count of this notice, if the line is exactly that. AnTT writes
/// it at most once, after its jobs have waited for some seconds in all.
pub(crate) fn memory_notice(line: &str) -> Option<&str> {
    let (jobs, left) = line
        .strip_prefix(START)?
        .strip_suffix(END)?
        .split_once(WAIT)?;
    (decimal(jobs).is_some_and(|n| n > 1) && decimal(left).is_some_and(|n| n <= (u64::MAX >> 20)))
        .then_some(jobs)
}

pub(super) fn before_error<'a>(
    block: &'a str,
    mnemonic: &str,
    args: &[String],
) -> io::Result<&'a str> {
    if block.starts_with("error: ") {
        return Ok(block);
    }
    // At 3237c149, antt-elab/src/session/options.rs::a_job_is_held_back
    // reports jobs() and a u64 byte count shifted right by 20. The Rattle
    // facade constructs Threads from this particular action's --threads.
    let (line, diagnostic) = block
        .split_once('\n')
        .ok_or_else(|| bad("missing compiler diagnostic"))?;
    let jobs = memory_notice(line).ok_or_else(|| bad("unexpected compiler diagnostic prefix"))?;
    let mut flags = args.iter().enumerate().filter(|(_, s)| *s == "--threads");
    check(
        mnemonic == "RattleTheorem"
            && flags
                .next()
                .and_then(|(i, _)| args.get(i + 1))
                .is_some_and(|n| n == jobs)
            && flags.next().is_none()
            && diagnostic.starts_with("error: "),
        "unbound resource notice or missing compiler error",
    )?;
    Ok(diagnostic)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Same externally authenticated operator data as the independent
    // iteration review. Only this test needs the read-only capture mounted.
    // This replays a reader against a historical failure. The original CLI
    // returned 6 and the old run remains failed.
    #[test]
    #[ignore = "requires the original gh-50874850794-1 endpoint inputs and logs"]
    fn hosted_paired_wait() {
        use crate::action::LinkedProfile;
        use crate::integrity::file_digest;
        use std::{fs, path::Path};
        let link =
            Path::new("/work/guest/my-api/out/p-cdcfed9dec6f6465236883d8d0ba7f1b/build/link");
        let root = Path::new(concat!(
            "/work/guest/cache/proven/09870270bff36dc970e088524660c3748c63e96b6e9bd69bc1c9819312eafc9e/",
            "p-f00b97c1faf2f04e477b47e207b628a1/module"
        ));
        for (file, pin) in [
            (
                "inputs.json",
                "3fc2c71e0dc3796a3c02bac24f8112ea873542b8eca19ee1a5597156b6fd0c3c",
            ),
            (
                "program.json",
                "12d07c926f8603070533cd3331cf0ac107fe9604a767fc20d27760b468d81661",
            ),
            (
                "program/launch.log",
                "025fe701c537e7c297703c52e7bee3321afb05f5f1aea1490111c5ed50339df9",
            ),
            (
                "program/spawns.json",
                "9ef8a3f06e8a1cbffe548563946c4344b1e0d6b559fc93bced82292b69a7d565",
            ),
            (
                "program/events.jsonl",
                "bc6e0f9bb9608949f7bd9aa2d976f992a0f8325807b19f893e25150d5a79f46d",
            ),
            (
                "engine.error.json",
                "cd897ee110b86491ad92bd6f45f8545f64d3b9e7b1bf2c91b63dc6393d22c6fd",
            ),
        ] {
            assert_eq!(file_digest(&link.join(file)).unwrap(), pin);
        }
        let profile = LinkedProfile::pinned(
            "hello",
            "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0",
            &fs::read("../../toolchain/library.lock.json").unwrap(),
            Some("73224be9ac00616921adaba4f16662fdeb6af268c43043a68acbc4e3df792ef8"),
            serde_json::from_slice(&fs::read(link.join("inputs.json")).unwrap()).unwrap(),
        )
        .unwrap();
        let failure = profile.failed_program(root, link).unwrap();
        assert_eq!(
            failure.invocation.invocation_id,
            "46647438-ac5d-4165-bf6a-e0c92786253f"
        );
        assert!(!failure.body_failed && failure.validation_failed);
        assert!(failure.validation_transcript.is_none());
        assert!(
            failure
                .transcript
                .starts_with("error: this hole needs `specs.ValidState specs.Seed")
        );
        assert!(
            failure
                .transcript
                .contains("\n --> app/proofs/Lib.antt:9:41\n")
        );
        assert!(failure.transcript.ends_with("\n\nfound 1 error\n"));
        println!(
            "paired refusal {} at app/proofs/Lib.antt:9:41",
            failure.invocation.invocation_id
        );
    }

    const NOTE: &str = "antt: memory is short, so some of the 12 jobs wait at times: 2100 MiB are left to take. Under `ulimit -v` or `ulimit -d` each job's stack counts as 1 GiB\n";
    const ERROR: &str = "error: this hole needs `P`\n --> app/proofs/Lib.antt:9:41\n";

    fn check_theorem<'a>(block: &'a str, args: &[&str]) -> io::Result<&'a str> {
        let args: Vec<_> = args.iter().map(|s| s.to_string()).collect();
        before_error(block, "RattleTheorem", &args)
    }

    #[test]
    fn only_a_bound_notice_can_precede_the_verbatim_failure() {
        let args = ["--threads", "12"];
        assert_eq!(check_theorem(ERROR, &args).unwrap(), ERROR);
        for bytes in ["0", "2100", "17592186044415"] {
            let block = NOTE.replace("2100", bytes) + ERROR;
            assert_eq!(check_theorem(&block, &args).unwrap(), ERROR);
        }
        let block = format!("{NOTE}{ERROR}");
        for invalid in [
            &[][..],
            &["--threads"],
            &["--threads", "1"],
            &["--threads", "11"],
            &["--threads", "12", "--threads"],
            &["--threads", "12", "--threads", "12"],
        ] {
            assert!(check_theorem(&block, invalid).is_err());
        }
        let owned = args.map(str::to_string);
        for action in ["RattleBodies", "RattleVerdict", "RattlePublish"] {
            assert!(before_error(&block, action, &owned).is_err());
        }
        for line in [
            format!("{NOTE}{NOTE}"),
            NOTE.replace("2100", "+2100"),
            NOTE.replace("2100", "00"),
            NOTE.replace("2100", "17592186044416"),
            NOTE.replace("2100", "-1"),
            NOTE.replace("12 jobs", "012 jobs"),
            NOTE.replace("1 GiB", "2 GiB"),
            NOTE.replace("MiB", "MB"),
            NOTE.replace('\n', "\r\n"),
            format!("{NOTE}timeout\n"),
            format!("{NOTE}warning: other error\n"),
            "infrastructure failure\n".to_owned(),
            "antt: out of memory\n".to_owned(),
        ] {
            assert!(check_theorem(&(line + ERROR), &args).is_err());
        }
        assert!(check_theorem(NOTE, &args).is_err());
    }
}
