//! Civil calendar and eligibility rules reused from CIVITAS dc8ab3f.

/// Convert Unix epoch days (1970-01-01 = 0) to Gregorian `(year, month 1..=12, day 1..=31)`.
/// Howard Hinnant's exact integer civil-from-days algorithm (`no_std`, zero floating point).
pub const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    (yr, m as u32, d as u32)
}

/// Convert Gregorian `(year, month 1..=12, day 1..=31)` to Unix epoch days (1970-01-01 = 0).
pub const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Result of LIBER MEMORIAE natural-year (calendar anniversary) eligibility check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnniversaryEval {
    pub unlocked: bool,
    pub rollback_detected: bool,
    pub unlock_at_utc_secs: u64,
    pub remaining_secs: u64,
    pub bound_year: i64,
    pub bound_month: u32,
    pub bound_day: u32,
    pub unlock_year: i64,
    pub unlock_month: u32,
    pub unlock_day: u32,
}

/// Compute exact 1-natural-year (calendar anniversary) LIBER MEMORIAE unlock eligibility.
/// Rules:
/// - Ordinary date `(Y, M, D, h, m, s)` in local timezone `tz_offset_secs` unlocks at `(Y+1, M, D, h, m, s)`.
/// - Leap-day binding `(Y, 2, 29, h, m, s)` unlocks at `(Y+1, 3, 1, 0, 0, 0)` (after full Feb 28 completes).
/// - Clock rollback (`now_utc < max_trusted_utc` or `now_utc < bound_utc`) fails closed (`unlocked=false`).
pub fn calendar_anniversary_eval(
    bound_utc_secs: u64,
    now_utc_secs: u64,
    max_trusted_utc_secs: u64,
    tz_offset_secs: i64,
) -> AnniversaryEval {
    let local_bound = (bound_utc_secs as i64).saturating_add(tz_offset_secs);
    let bound_days = local_bound.div_euclid(86_400);
    let bound_tod = local_bound.rem_euclid(86_400);
    let (by, bm, bd) = civil_from_days(bound_days);

    let (uy, um, ud, utod) = if bm == 2 && bd == 29 {
        (by + 1, 3u32, 1u32, 0i64)
    } else {
        (by + 1, bm, bd, bound_tod)
    };
    let unlock_local = days_from_civil(uy, um, ud) * 86_400 + utod;
    let unlock_utc = unlock_local.saturating_sub(tz_offset_secs).max(0) as u64;

    let rollback = now_utc_secs < max_trusted_utc_secs || now_utc_secs < bound_utc_secs;
    let unlocked = !rollback && now_utc_secs >= unlock_utc;
    let remaining_secs = if rollback {
        unlock_utc.saturating_sub(max_trusted_utc_secs.max(bound_utc_secs))
    } else {
        unlock_utc.saturating_sub(now_utc_secs)
    };

    AnniversaryEval {
        unlocked,
        rollback_detected: rollback,
        unlock_at_utc_secs: unlock_utc,
        remaining_secs,
        bound_year: by,
        bound_month: bm,
        bound_day: bd,
        unlock_year: uy,
        unlock_month: um,
        unlock_day: ud,
    }
}

#[cfg(test)]
mod civitas_tests {
    use super::*;

    fn ymd_utc(y: i64, m: u32, d: u32, h: u64, min: u64, s: u64) -> u64 {
        (days_from_civil(y, m, d) as u64) * 86_400 + h * 3600 + min * 60 + s
    }

    #[test]
    fn test_calendar_anniversary_ordinary_and_leap_year() {
        // Ordinary year: 2025-06-15 -> 2026-06-15 (365 days)
        let b = ymd_utc(2025, 6, 15, 12, 0, 0);
        let before = ymd_utc(2026, 6, 15, 11, 59, 59);
        let exact = ymd_utc(2026, 6, 15, 12, 0, 0);
        assert!(!calendar_anniversary_eval(b, before, b, 0).unlocked);
        let ev = calendar_anniversary_eval(b, exact, b, 0);
        assert!(ev.unlocked && !ev.rollback_detected);

        // Leap year spanning Feb 29: 2023-06-15 -> 2024-06-15 (366 days, NOT 365!)
        let b_leap = ymd_utc(2023, 6, 15, 0, 0, 0);
        let day365 = b_leap + 365 * 86_400; // 2024-06-14 (must still be LOCKED!)
        let day366 = ymd_utc(2024, 6, 15, 0, 0, 0);
        assert!(!calendar_anniversary_eval(b_leap, day365, b_leap, 0).unlocked);
        assert!(calendar_anniversary_eval(b_leap, day366, b_leap, 0).unlocked);
    }

    #[test]
    fn test_calendar_anniversary_feb29_timezone_and_rollback() {
        // Feb 29 binding (2024-02-29 15:30 UTC) unlocks at 2025-03-01 00:00:00 UTC
        let b29 = ymd_utc(2024, 2, 29, 15, 30, 0);
        let feb28_end = ymd_utc(2025, 2, 28, 23, 59, 59);
        let mar1_start = ymd_utc(2025, 3, 1, 0, 0, 0);
        assert!(!calendar_anniversary_eval(b29, feb28_end, b29, 0).unlocked);
        let ev29 = calendar_anniversary_eval(b29, mar1_start, b29, 0);
        assert!(ev29.unlocked && ev29.unlock_year == 2025 && ev29.unlock_month == 3 && ev29.unlock_day == 1);

        // Cross-timezone: 2024-02-28 20:00 UTC is 2024-02-29 04:00 in UTC+8!
        let b_tz = ymd_utc(2024, 2, 28, 20, 0, 0);
        let ev_tz = calendar_anniversary_eval(b_tz, ymd_utc(2025, 2, 28, 16, 0, 0), b_tz, 8 * 3600);
        assert!(ev_tz.unlocked && ev_tz.bound_month == 2 && ev_tz.bound_day == 29);

        // Clock rollback must fail closed even if now >= bound
        let hwm = ymd_utc(2026, 1, 1, 0, 0, 0);
        let rolled = ymd_utc(2025, 12, 31, 0, 0, 0);
        let ev_rb = calendar_anniversary_eval(b29, rolled, hwm, 0);
        assert!(!ev_rb.unlocked && ev_rb.rollback_detected);
    }

}

// PL031 exposes unsigned 32-bit epoch seconds. Missing or corrupt times must
// never authorize a book, including bindings imported from an older vault.
pub fn book_eligibility(bound: u64, now: u64, high_water: u64) -> Option<AnniversaryEval> {
    if bound == 0 || now == 0 || bound > u32::MAX as u64 || now > u32::MAX as u64 {
        return None;
    }
    Some(calendar_anniversary_eval(bound, now, high_water, 0))
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn invalid_rtc_and_missing_legacy_bind_fail_closed() {
        assert!(book_eligibility(0, 1_800_000_000, 0).is_none());
        assert!(book_eligibility(1_700_000_000, 0, 0).is_none());
        assert!(book_eligibility(u64::MAX, 1_800_000_000, 0).is_none());
    }

    #[test]
    fn rollback_after_anniversary_prevents_compilation() {
        let now = 1_800_000_000;
        assert!(book_eligibility(1_700_000_000, now, now).unwrap().unlocked);
        assert!(!book_eligibility(1_700_000_000, now - 1, now).unwrap().unlocked);
    }
}
