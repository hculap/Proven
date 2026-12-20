//! Pinned Bazel 9.3.1 sends the strategy start, before scheduling, and
//! the local spawn's wall duration. TestSummary.mergeTiming adds these two
//! values. It does not report the actual instant that the process exited.
//! See docs/operator/diagnostics.md for the two real captures.

use super::{ResultEvent, Summary, bad, io, utc};
use crate::action::Metrics;

fn millis(value: &str) -> io::Result<u64> {
    let [year, month, day, hour, minute, second, nanos] = utc(value)?;
    if year < 1970 || nanos % 1_000_000 != 0 {
        return Err(bad("expected millisecond precision for Bazel test timing"));
    }
    let leap = |y: u32| y / 4 - y / 100 + y / 400;
    let jan = 365 * (year - 1970) + leap(year - 1) - leap(1969);
    // utc() has already checked leap days, calendar bounds and time of day.
    let before = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let days = jan + before[month as usize - 1] + day - 1
        + u32::from(month > 2 && leap(year) != leap(year - 1));
    Ok(u64::from(days) * 86_400_000
        + u64::from(((hour * 60 + minute) * 60 + second) * 1000 + nanos / 1_000_000))
}

fn duration(ms: u64) -> String {
    if ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{}.{:03}s", ms / 1000, ms % 1000)
    }
}

pub(super) fn agrees(
    attempt: &ResultEvent,
    summary: &Summary,
    execution: &Metrics,
) -> io::Result<bool> {
    let start = millis(&attempt.test_attempt_start)?;
    let end = millis(&summary.last_stop_time)?;
    let ms = end
        .checked_sub(start)
        .ok_or_else(|| bad("negative test duration"))?;
    let wall = duration(ms);
    Ok(ms > 0
        && attempt.test_attempt_start == summary.first_start_time
        && attempt.test_attempt_start_millis_epoch == start.to_string()
        && summary.first_start_time_millis == attempt.test_attempt_start_millis_epoch
        && summary.last_stop_time_millis == end.to_string()
        && summary.total_run_duration_millis == ms.to_string()
        && attempt.test_attempt_duration_millis == summary.total_run_duration_millis
        && attempt.test_attempt_duration == wall
        && summary.total_run_duration == wall
        && execution
            .details
            .get("executionWallTime")
            .and_then(|v| v.as_str())
            == Some(wall.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::linked::events::process_bytes;
    use serde_json::json;

    #[test]
    fn queued_spawn_uses_attempt_time_and_observed_wall_duration() {
        // From the retained gh-50602572446-1 readiness test. The launch
        // happens after the synthetic summary end. The attempt, spawn,
        // duration and summary must still agree exactly.
        let attempt = json!({
            "status":"PASSED","testAttemptStart":"2026-12-20T08:45:20.846Z",
            "testAttemptStartMillisEpoch":"1797756320846",
            "testAttemptDuration":"0.021s","testAttemptDurationMillis":"21",
            "executionInfo":{"strategy":"processwrapper-sandbox"},
            "testActionOutput":[]
        });
        let summary = json!({
            "totalRunCount":1,"overallStatus":"PASSED","runCount":1,
            "attemptCount":1,"passed":[],
            "firstStartTime":"2026-12-20T08:45:20.846Z",
            "lastStopTime":"2026-12-20T08:45:20.867Z",
            "firstStartTimeMillis":"1797756320846",
            "lastStopTimeMillis":"1797756320867",
            "totalRunDuration":"0.021s","totalRunDurationMillis":"21"
        });
        let spawn = json!({
            "startTime":"2026-12-20T08:45:20.881Z","executionWallTime":"0.021s"
        });
        let valid = |d: &[serde_json::Value; 3]| {
            agrees(
                &serde_json::from_value(d[0].clone()).unwrap(),
                &serde_json::from_value(d[1].clone()).unwrap(),
                &serde_json::from_value(d[2].clone()).unwrap(),
            )
            .unwrap()
        };
        let original = [attempt, summary, spawn];
        assert!(valid(&original));
        for (row, key) in [
            (0, "testAttemptDuration"),
            (0, "testAttemptStartMillisEpoch"),
            (0, "testAttemptDurationMillis"),
            (1, "lastStopTimeMillis"),
            (1, "firstStartTimeMillis"),
            (1, "totalRunDurationMillis"),
            (1, "totalRunDuration"),
            (2, "executionWallTime"),
        ] {
            let mut changed = original.clone();
            changed[row][key] = json!("30");
            assert!(!valid(&changed), "{key}");
        }
        let mut changed = original;
        changed[1]["lastStopTime"] = json!("2026-12-20T08:45:20.882Z");
        changed[1]["lastStopTimeMillis"] = json!("1797756320882");
        assert!(!valid(&changed));
    }

    #[test]
    fn exact_time_and_zone() {
        assert_eq!(millis("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(millis("2000-03-01T00:00:00Z").unwrap(), 951868800000);
        assert_eq!(millis("2026-12-20T08:45:20.846Z").unwrap(), 1797756320846);
        assert!(millis("1900-02-29T00:00:00Z").is_err());
        assert!(millis("2026-12-20T08:45:20.846001Z").is_err());
        assert_eq!(duration(19), "0.019s");
        assert_eq!(duration(1000), "1s");
        assert_eq!(duration(1010), "1.010s");
    }

    #[test]
    fn progress_is_exact_except_for_one_observed_footer() {
        let receipt = "INFO: Build Event Protocol files produced successfully.\n";
        let stream = "INFO: Build completed successfully\nINFO: \nPASSED\n";
        let valid = format!("{stream}{receipt}");
        let stderr = "INFO: Build completed successfully\nINFO: \n";
        // An identical combined log can have its blank line on stdout.
        let extra = format!("{stream}INFO: \n{receipt}");
        assert!(process_bytes(&extra, stream, "INFO: Build completed successfully\n").is_err());
        process_bytes(&valid, stream, stderr).unwrap();
        process_bytes(&format!("{stream}INFO: \n{receipt}"), stream, stderr).unwrap();
        for malformed in [
            format!("{stream}INFO: \nINFO: \n{receipt}"),
            format!("{stream}INFO: warning\n{receipt}"),
            format!("{stream}ERROR: \n{receipt}"),
            format!("arbitrary\n{valid}"),
            format!("{valid}INFO: \n"),
            valid.replace("PASSED", "FAILED"),
            valid.replace("INFO: \n", ""),
        ] {
            assert!(process_bytes(&malformed, stream, stderr).is_err());
        }
        let plain = "INFO: Build completed successfully\nPASSED\n";
        assert!(
            process_bytes(
                &format!("{plain}INFO: \n{receipt}"),
                plain,
                "INFO: Build completed successfully\n"
            )
            .is_err()
        );
    }
}
