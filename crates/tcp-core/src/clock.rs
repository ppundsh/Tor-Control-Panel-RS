//! Time helpers on top of the `time` crate: Unix timestamps, local time and the few
//! strftime-style patterns the program prints.

use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// Seconds since the Unix epoch (UTC).
pub fn unix_now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// [`unix_now`] as an unsigned value (0 for clocks before 1970).
pub fn unix_now_u64() -> u64 {
    unix_now().max(0) as u64
}

/// The computer's current UTC offset (UTC when it cannot be determined).
pub fn local_offset() -> UtcOffset {
    UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC)
}

/// Current UTC time.
pub fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Current local time.
pub fn now_local() -> OffsetDateTime {
    OffsetDateTime::now_utc().to_offset(local_offset())
}

/// A Unix timestamp as local time.
pub fn local_from_unix(secs: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(secs).ok().map(|t| t.to_offset(local_offset()))
}

/// A Unix timestamp formatted in local time (see [`format`] for the pattern).
pub fn format_local_unix(secs: i64, pattern: &str) -> Option<String> {
    local_from_unix(secs).map(|t| format(t, pattern))
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Formats with a strftime subset: `%Y %m %d %H %M %S %b %.3f %%`.
pub fn format(t: OffsetDateTime, pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut it = pattern.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('Y') => out.push_str(&format!("{:04}", t.year())),
            Some('m') => out.push_str(&format!("{:02}", u8::from(t.month()))),
            Some('d') => out.push_str(&format!("{:02}", t.day())),
            Some('H') => out.push_str(&format!("{:02}", t.hour())),
            Some('M') => out.push_str(&format!("{:02}", t.minute())),
            Some('S') => out.push_str(&format!("{:02}", t.second())),
            Some('b') => out.push_str(MONTHS[usize::from(u8::from(t.month())) - 1]),
            Some('.') if it.peek() == Some(&'3') => {
                it.next();
                if it.peek() == Some(&'f') {
                    it.next();
                }
                out.push_str(&format!(".{:03}", t.millisecond()));
            }
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// Parses `YYYY-MM-DD HH:MM:SS` as UTC and returns the Unix timestamp.
pub fn parse_utc_datetime(s: &str) -> Option<i64> {
    let (d, t) = s.trim().split_once(' ')?;
    let mut dp = d.split('-').map(|x| x.parse::<i32>().ok());
    let (y, mo, da) = (dp.next()??, dp.next()??, dp.next()??);
    let mut tp = t.split(':').map(|x| x.parse::<u8>().ok());
    let (h, mi, se) = (tp.next()??, tp.next()??, tp.next()??);
    let date = Date::from_calendar_date(y, Month::try_from(u8::try_from(mo).ok()?).ok()?, u8::try_from(da).ok()?).ok()?;
    let time = Time::from_hms(h, mi, se).ok()?;
    Some(PrimitiveDateTime::new(date, time).assume_utc().unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses() {
        let t = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap() + time::Duration::milliseconds(45);
        assert_eq!(format(t, "%Y-%m-%d %H:%M:%S"), "2023-11-14 22:13:20");
        assert_eq!(format(t, "%b %d %H:%M:%S%.3f"), "Nov 14 22:13:20.045");
        assert_eq!(format(t, "%Y/%m/%d 100%%"), "2023/11/14 100%");
        assert_eq!(parse_utc_datetime("2023-11-14 22:13:20"), Some(1_700_000_000));
        assert_eq!(parse_utc_datetime("2023-13-14 22:13:20"), None);
        assert_eq!(parse_utc_datetime("garbage"), None);
    }
}
