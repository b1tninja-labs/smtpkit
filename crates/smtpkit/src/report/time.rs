//! Seconds since 1970 in UTC, written as RFC 3339 §5.6 and RFC 5322 §3.3 write a date.

use alloc::format;
use alloc::string::String;

/// 9999-12-31T23:59:59Z, the last second with a four digit year.
const LAST: u64 = 253_402_300_799;

struct Civil {
    year: u64,
    month: u64,
    day: u64,
    weekday: usize,
    hour: u64,
    minute: u64,
    second: u64,
}

fn civil(seconds: u64) -> Option<Civil> {
    if seconds > LAST {
        return None;
    }
    let days = seconds / 86_400;
    // Days to a proleptic Gregorian date, counting years from March so that the leap day is last.
    let from_era = days + 719_468;
    let era = from_era / 146_097;
    let day_of_era = from_era % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    Some(Civil {
        year: year_of_era + era * 400 + u64::from(month <= 2),
        month,
        day: day_of_year - (153 * march_month + 2) / 5 + 1,
        // 1970-01-01 was a Thursday.
        weekday: usize::try_from((days + 4) % 7).unwrap_or_default(),
        hour: seconds % 86_400 / 3600,
        minute: seconds % 3600 / 60,
        second: seconds % 60,
    })
}

/// `2026-12-13T00:00:00Z`, or `None` past the year 9999.
#[cfg(any(test, feature = "tlsrpt"))]
#[must_use]
pub fn rfc3339(seconds: u64) -> Option<String> {
    let c = civil(seconds)?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    ))
}

/// `Sun, 13 Dec 2026 00:00:00 +0000`, or `None` past the year 9999.
#[must_use]
pub fn rfc5322_date(seconds: u64) -> Option<String> {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let c = civil(seconds)?;
    let month = MONTHS.get(usize::try_from(c.month).ok()?.checked_sub(1)?)?;
    Some(format!(
        "{}, {} {month} {} {:02}:{:02}:{:02} +0000",
        DAYS[c.weekday], c.day, c.year, c.hour, c.minute, c.second
    ))
}
