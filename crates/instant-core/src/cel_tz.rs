//! CEL timestamp accessors with a time-zone argument
//! (`request.time.getHours('America/New_York')`), with the legacy server's
//! semantics: cel-java 0.11.1's `timestamp_to_*_with_tz` overloads
//! (`runtime/standard/Get*Function.java`), which convert the instant to a
//! `LocalDateTime` in `DateTimeHelpers.timeZone(tz)`
//! (`common/internal/DateTimeHelpers.java`). That method is
//! `java.time.ZoneId.of(tz)` with a fallback for a short `[+-]H:M` offset:
//!
//! ```java
//! try { return ZoneId.of(tz); }
//! catch (DateTimeException e) {
//!   int ind = tz.indexOf(":");
//!   if (ind == -1) throw new CelRuntimeException(e, BAD_FORMAT);
//!   int hourOffset = Integer.parseInt(tz.substring(0, ind));  // NumberFormatException escapes
//!   int minOffset = Integer.parseInt(tz.substring(ind + 1));
//!   String formatted = ((hourOffset < 0) ? "-" : "+")
//!       + String.format("%02d:%02d", Math.abs(hourOffset), minOffset);
//!   try { return ZoneId.of(formatted); }
//!   catch (DateTimeException e2) { throw new CelRuntimeException(e2, BAD_FORMAT); }
//! }
//! ```
//!
//! so a zone legacy can't read is a `BAD_FORMAT` whose message is the
//! `DateTimeException`'s (`Unknown time-zone ID: Mars/Base`), and a
//! `NumberFormatException` from the fallback escapes as cel-java's generic
//! `INTERNAL_ERROR` "Function '<overload>' failed with arg(s) '...'". The
//! `ZoneId.of` / `ZoneOffset.of` / `ZoneRegion.ofId` parsing (JDK 26) is
//! ported below with its exception messages, over Java strings' UTF-16 code
//! units so lengths and `charAt` agree with the JDK.
//!
//! Region IDs resolve against the IANA database jiff bundles (tzdata 2026f,
//! the release the JDK carries), case-sensitively like the JDK's
//! `ZoneRulesProvider`. The JDK's own tzdb build drops `EST`, `HST`, `MST`,
//! `ROC`, `GMT+0` and `GMT-0` (`TzdbZoneRulesProvider.excludedZones`) and
//! never compiles the `factory` file, so those are unknown here too. The
//! JDK alone also compiles its `jdk11_backward` file: the thirteen
//! `SystemV/*` IDs (not IANA names) are known there and unknown here
//! (docs/PARITY.md).
//!
//! One cel-java bug is deliberately not reproduced: the fallback reads the
//! hours of `-0:30` with `Integer.parseInt`, gets `0`, and so builds
//! `+00:30`; here a negative sign on a zero hour keeps the offset negative
//! (`-00:30`), what the spec's `[+-]HH:MM` means (docs/PARITY.md).
//!
//! One JDK leniency is not ported either: `Integer.parseInt` in the
//! fallback reads any Unicode decimal digit (`Character.digit`), so `٥:٣٠`
//! (Arabic-Indic) or `５:３０` (fullwidth) is `+05:30` on legacy; only ASCII
//! digits are read here, so such a zone fails the rule with the fallback's
//! `INTERNAL_ERROR` (docs/PARITY.md, differential `celerrors` exception
//! `time-zone-non-ascii-digits`).

use chrono::{DateTime, Datelike, FixedOffset, Timelike};

/// The timestamp accessors with their cel-java overload ids, in cel-java's
/// declaration order (`CelStandardDeclarations`).
pub const ACCESSORS: [(&str, &str); 10] = [
    ("getFullYear", "timestamp_to_year"),
    ("getMonth", "timestamp_to_month"),
    ("getDayOfYear", "timestamp_to_day_of_year"),
    ("getDayOfMonth", "timestamp_to_day_of_month"),
    ("getDate", "timestamp_to_day_of_month_1_based"),
    ("getDayOfWeek", "timestamp_to_day_of_week"),
    ("getHours", "timestamp_to_hours"),
    ("getMinutes", "timestamp_to_minutes"),
    ("getSeconds", "timestamp_to_seconds"),
    ("getMilliseconds", "timestamp_to_milliseconds"),
];

/// The cel-java overload id of an accessor's time-zone form
/// (`timestamp_to_hours_with_tz`), None for any other function.
pub fn with_tz_overload(function: &str) -> Option<String> {
    ACCESSORS
        .iter()
        .find(|(f, _)| *f == function)
        .map(|(_, id)| format!("{id}_with_tz"))
}

/// A resolved `java.time.ZoneId`.
#[derive(Debug, Clone)]
pub enum Zone {
    /// a `ZoneOffset` or a fixed-offset `ZoneRegion` (`UTC`, `GMT+05:30`),
    /// in total seconds east of UTC
    Fixed(i32),
    /// a tzdb region (`America/New_York`)
    Region(jiff::tz::TimeZone),
}

/// Why the time-zone argument failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneError {
    /// cel-java's `CelRuntimeException(BAD_FORMAT)`, with the
    /// `DateTimeException` message
    BadFormat(String),
    /// the `NumberFormatException` the `H:M` fallback lets escape (cel-java
    /// reports it as `INTERNAL_ERROR` "Function ... failed with arg(s)")
    Internal,
}

impl Zone {
    /// The zone's offset from UTC, in seconds, at `t`.
    fn offset_at(&self, t: &DateTime<FixedOffset>) -> i32 {
        match self {
            Zone::Fixed(secs) => *secs,
            Zone::Region(tz) => {
                // transitions fall on whole seconds, so the floor second
                // has the instant's offset. jiff's range stops a day short
                // of CEL's (9999-12-31T23:59:59Z): the last hours of year
                // 9999 take the offset of jiff's last instant, under the
                // same rules (no zone has a transition there).
                let ts =
                    jiff::Timestamp::from_second(t.timestamp()).unwrap_or(if t.timestamp() > 0 {
                        jiff::Timestamp::MAX
                    } else {
                        jiff::Timestamp::MIN
                    });
                tz.to_offset(ts).seconds()
            }
        }
    }
}

/// `timestamp.<function>(tz)`: the accessor evaluated on the instant's local
/// date-time in `zone` (cel-java's `newLocalDateTime(ts, tz)`), None when
/// `function` is not an accessor.
pub fn accessor_in_zone(function: &str, t: &DateTime<FixedOffset>, zone: &Zone) -> Option<i64> {
    let offset = FixedOffset::east_opt(zone.offset_at(t))?;
    let local = t.with_timezone(&offset);
    Some(match function {
        "getFullYear" => local.year() as i64,
        "getMonth" => local.month0() as i64,
        "getDayOfYear" => local.ordinal0() as i64,
        "getDayOfMonth" => local.day0() as i64,
        "getDate" => local.day() as i64,
        // DayOfWeek.getValue() % 7: Sunday is 0
        "getDayOfWeek" => local.weekday().num_days_from_sunday() as i64,
        "getHours" => local.hour() as i64,
        "getMinutes" => local.minute() as i64,
        "getSeconds" => local.second() as i64,
        // (long) (getNano() / 1e+6)
        "getMilliseconds" => (local.nanosecond() / 1_000_000) as i64,
        _ => return None,
    })
}

/// cel-java `DateTimeHelpers.timeZone(tz)`.
pub fn cel_time_zone(tz: &str) -> Result<Zone, ZoneError> {
    let units: Vec<u16> = tz.encode_utf16().collect();
    let err = match zone_id_of(&units) {
        Ok(zone) => return Ok(zone),
        Err(err) => err,
    };
    let Some(ind) = units.iter().position(|&c| c == u16::from(b':')) else {
        return Err(ZoneError::BadFormat(err));
    };
    let hours = java_parse_int(&units[..ind]).ok_or(ZoneError::Internal)?;
    let minutes = java_parse_int(&units[ind + 1..]).ok_or(ZoneError::Internal)?;
    // cel-java signs the offset from the parsed hours, which turns `-0:30`
    // into `+00:30`; here the written sign is kept for a valid minute
    // (1-59), the one case where that changes the zone rather than the
    // text of an error (see the module docs)
    let negative = hours < 0
        || (hours == 0 && (1..=59).contains(&minutes) && units.first() == Some(&u16::from(b'-')));
    // String.format("%02d", n) pads like Rust's `{:02}`, sign included
    // (Math.abs(Integer.MIN_VALUE) stays negative, like wrapping_abs)
    let formatted = format!(
        "{}{:02}:{:02}",
        if negative { "-" } else { "+" },
        hours.wrapping_abs(),
        minutes
    );
    let units: Vec<u16> = formatted.encode_utf16().collect();
    zone_id_of(&units).map_err(ZoneError::BadFormat)
}

/// `Integer.parseInt(s)`: an optional sign, then one or more digits, within
/// the `int` range. The JDK also takes non-ASCII Unicode decimal digits;
/// only ASCII ones are read here (a documented divergence, see the module
/// docs).
fn java_parse_int(s: &[u16]) -> Option<i32> {
    let s = String::from_utf16(s).ok()?;
    let digits = s.strip_prefix(['+', '-']).unwrap_or(&s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.strip_prefix('+').unwrap_or(&s).parse::<i32>().ok()
}

fn text(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

fn starts_with(units: &[u16], prefix: &str) -> bool {
    let p: Vec<u16> = prefix.encode_utf16().collect();
    units.starts_with(&p)
}

/// `ZoneId.of(zoneId)`; the error is the `DateTimeException` message.
fn zone_id_of(id: &[u16]) -> Result<Zone, String> {
    if id.len() <= 1 || starts_with(id, "+") || starts_with(id, "-") {
        return zone_offset_of(id).map(Zone::Fixed);
    }
    if starts_with(id, "UTC") || starts_with(id, "GMT") {
        return zone_with_prefix(id, 3);
    }
    if starts_with(id, "UT") {
        return zone_with_prefix(id, 2);
    }
    zone_region_of(id)
}

/// `ZoneId.ofWithPrefix`: `UTC`, `GMT` or `UT`, alone or with an offset.
fn zone_with_prefix(id: &[u16], prefix_len: usize) -> Result<Zone, String> {
    if id.len() == prefix_len {
        return Ok(Zone::Fixed(0));
    }
    let c = id[prefix_len];
    if c != u16::from(b'+') && c != u16::from(b'-') {
        return zone_region_of(id);
    }
    zone_offset_of(&id[prefix_len..])
        .map(Zone::Fixed)
        .map_err(|_| format!("Invalid ID for offset-based ZoneId: {}", text(id)))
}

/// IDs the JDK's tzdb build leaves out though the IANA files define them.
const JDK_EXCLUDED_ZONES: [&str; 7] = ["EST", "HST", "MST", "ROC", "GMT+0", "GMT-0", "Factory"];

/// `ZoneRegion.ofId(zoneId, true)`.
fn zone_region_of(id: &[u16]) -> Result<Zone, String> {
    let bad = || {
        format!(
            "Invalid ID for region-based ZoneId, invalid format: {}",
            text(id)
        )
    };
    if id.len() < 2 {
        return Err(bad());
    }
    for (i, &c) in id.iter().enumerate() {
        let Ok(b) = u8::try_from(c) else {
            return Err(bad());
        };
        let ok =
            b.is_ascii_alphabetic() || (i != 0 && (b.is_ascii_digit() || b"/~._+-".contains(&b)));
        if !ok {
            return Err(bad());
        }
    }
    let name = text(id);
    if !JDK_EXCLUDED_ZONES.contains(&name.as_str()) {
        if let Ok(tz) = jiff::tz::db().get(&name) {
            // jiff matches names case-insensitively, the JDK exactly
            if tz.iana_name() == Some(name.as_str()) {
                return Ok(Zone::Region(tz));
            }
        }
    }
    Err(format!("Unknown time-zone ID: {name}"))
}

/// `ZoneOffset.of(offsetId)`, in total seconds.
fn zone_offset_of(id: &[u16]) -> Result<i32, String> {
    if id == [u16::from(b'Z')] {
        return Ok(0);
    }
    let mut id = id.to_vec();
    let (hours, minutes, seconds);
    match id.len() {
        2 | 3 => {
            if id.len() == 2 {
                id = vec![id[0], u16::from(b'0'), id[1]];
            }
            hours = parse_number(&id, 1, false)?;
            minutes = 0;
            seconds = 0;
        }
        5 => {
            hours = parse_number(&id, 1, false)?;
            minutes = parse_number(&id, 3, false)?;
            seconds = 0;
        }
        6 => {
            hours = parse_number(&id, 1, false)?;
            minutes = parse_number(&id, 4, true)?;
            seconds = 0;
        }
        7 => {
            hours = parse_number(&id, 1, false)?;
            minutes = parse_number(&id, 3, false)?;
            seconds = parse_number(&id, 5, false)?;
        }
        9 => {
            hours = parse_number(&id, 1, false)?;
            minutes = parse_number(&id, 4, true)?;
            seconds = parse_number(&id, 7, true)?;
        }
        _ => {
            return Err(format!(
                "Invalid ID for ZoneOffset, invalid format: {}",
                text(&id)
            ))
        }
    }
    let first = id[0];
    if first == u16::from(b'-') {
        offset_seconds(-hours, -minutes, -seconds)
    } else if first == u16::from(b'+') {
        offset_seconds(hours, minutes, seconds)
    } else {
        Err(format!(
            "Invalid ID for ZoneOffset, plus/minus not found when expected: {}",
            text(&id)
        ))
    }
}

/// `ZoneOffset.parseNumber`: two ASCII digits at `pos`.
fn parse_number(id: &[u16], pos: usize, preceded_by_colon: bool) -> Result<i32, String> {
    if preceded_by_colon && id[pos - 1] != u16::from(b':') {
        return Err(format!(
            "Invalid ID for ZoneOffset, colon not found when expected: {}",
            text(id)
        ));
    }
    let digit = |c: u16| {
        (u16::from(b'0')..=u16::from(b'9'))
            .contains(&c)
            .then(|| i32::from(c - u16::from(b'0')))
    };
    match (digit(id[pos]), digit(id[pos + 1])) {
        (Some(a), Some(b)) => Ok(a * 10 + b),
        _ => Err(format!(
            "Invalid ID for ZoneOffset, non numeric characters found: {}",
            text(id)
        )),
    }
}

/// `ZoneOffset.ofHoursMinutesSeconds` (its `validate`), in total seconds.
fn offset_seconds(hours: i32, minutes: i32, seconds: i32) -> Result<i32, String> {
    if !(-18..=18).contains(&hours) {
        return Err(format!(
            "Zone offset hours not in valid range: value {hours} is not in the range -18 to 18"
        ));
    }
    if hours > 0 {
        if minutes < 0 || seconds < 0 {
            return Err(
                "Zone offset minutes and seconds must be positive because hours is positive"
                    .to_string(),
            );
        }
    } else if hours < 0 {
        if minutes > 0 || seconds > 0 {
            return Err(
                "Zone offset minutes and seconds must be negative because hours is negative"
                    .to_string(),
            );
        }
    } else if (minutes > 0 && seconds < 0) || (minutes < 0 && seconds > 0) {
        return Err("Zone offset minutes and seconds must have the same sign".to_string());
    }
    if !(-59..=59).contains(&minutes) {
        return Err(format!(
            "Zone offset minutes not in valid range: value {minutes} is not in the range -59 to 59"
        ));
    }
    if !(-59..=59).contains(&seconds) {
        return Err(format!(
            "Zone offset seconds not in valid range: value {seconds} is not in the range -59 to 59"
        ));
    }
    if hours.abs() == 18 && (minutes | seconds) != 0 {
        return Err("Zone offset not in valid range: -18:00 to +18:00".to_string());
    }
    Ok(hours * 3600 + minutes * 60 + seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(rfc3339: &str) -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap()
    }

    fn get(function: &str, t: &str, tz: &str) -> i64 {
        let zone = cel_time_zone(tz).unwrap_or_else(|e| panic!("{tz}: {e:?}"));
        accessor_in_zone(function, &at(t), &zone).unwrap()
    }

    fn offset(tz: &str) -> i32 {
        match cel_time_zone(tz).unwrap_or_else(|e| panic!("{tz}: {e:?}")) {
            Zone::Fixed(s) => s,
            Zone::Region(z) => panic!("{tz} is a region: {z:?}"),
        }
    }

    fn bad(tz: &str) -> String {
        match cel_time_zone(tz) {
            Err(ZoneError::BadFormat(m)) => m,
            other => panic!("{tz}: {other:?}"),
        }
    }

    #[test]
    fn every_accessor_reads_the_local_date_time() {
        // 2024-02-29T23:30:45.678Z is Friday 2024-03-01 08:30:45.678 in Tokyo
        let t = "2024-02-29T23:30:45.678Z";
        let cases = [
            ("getFullYear", 2024),
            ("getMonth", 2),
            ("getDayOfYear", 60),
            ("getDayOfMonth", 0),
            ("getDate", 1),
            ("getDayOfWeek", 5),
            ("getHours", 8),
            ("getMinutes", 30),
            ("getSeconds", 45),
            ("getMilliseconds", 678),
        ];
        for (f, want) in cases {
            assert_eq!(get(f, t, "Asia/Tokyo"), want, "{f}");
        }
        // and the UTC fields for UTC (Thursday, day 59)
        assert_eq!(get("getDayOfWeek", t, "UTC"), 4);
        assert_eq!(get("getDayOfYear", t, "UTC"), 59);
        assert_eq!(get("getHours", t, "UTC"), 23);
        assert!(accessor_in_zone("getTime", &at(t), &Zone::Fixed(0)).is_none());
    }

    #[test]
    fn dst_transitions() {
        let ny = "America/New_York";
        // spring forward 2024-03-10 02:00 EST -> 03:00 EDT
        assert_eq!(get("getHours", "2024-03-10T06:59:59Z", ny), 1);
        assert_eq!(get("getHours", "2024-03-10T07:00:00Z", ny), 3);
        // fall back 2024-11-03 02:00 EDT -> 01:00 EST: 01:xx twice
        assert_eq!(get("getHours", "2024-11-03T05:59:59Z", ny), 1);
        assert_eq!(get("getMinutes", "2024-11-03T05:59:59Z", ny), 59);
        assert_eq!(get("getHours", "2024-11-03T06:00:00Z", ny), 1);
        assert_eq!(get("getMinutes", "2024-11-03T06:00:00Z", ny), 0);
        // southern hemisphere, half-hour DST (Lord Howe +10:30 / +11)
        assert_eq!(
            get("getMinutes", "2024-01-15T00:00:00Z", "Australia/Lord_Howe"),
            0
        );
        assert_eq!(
            get("getMinutes", "2024-07-15T00:00:00Z", "Australia/Lord_Howe"),
            30
        );
        // rules continue past any table cut-off, like java.time's
        assert_eq!(get("getHours", "2150-07-01T12:00:00Z", ny), 8);
        assert_eq!(get("getHours", "2150-01-01T12:00:00Z", ny), 7);
        assert_eq!(get("getHours", "9999-07-01T12:00:00Z", "Europe/Paris"), 14);
        // before the first transition: local mean time, to the second
        assert_eq!(get("getSeconds", "1800-01-01T00:00:00Z", ny), 58);
        assert_eq!(get("getFullYear", "1800-01-01T00:00:00Z", ny), 1799);
    }

    #[test]
    fn local_years_outside_cel_range() {
        assert_eq!(
            get("getFullYear", "9999-12-31T23:00:00Z", "Pacific/Kiritimati"),
            10000
        );
        assert_eq!(get("getFullYear", "9999-12-31T23:00:00Z", "+14:00"), 10000);
        let first = utc_ts(-62_135_596_800);
        let zone = cel_time_zone("-08:00").unwrap();
        assert_eq!(accessor_in_zone("getFullYear", &first, &zone), Some(0));
        assert_eq!(accessor_in_zone("getDate", &first, &zone), Some(31));
    }

    fn utc_ts(secs: i64) -> DateTime<FixedOffset> {
        chrono::Utc.timestamp_opt(secs, 0).unwrap().fixed_offset()
    }

    #[test]
    fn zone_spellings_java_accepts() {
        for (tz, secs) in [
            ("Z", 0),
            ("UTC", 0),
            ("GMT", 0),
            ("UT", 0),
            ("+05:30", 19_800),
            ("-08:00", -28_800),
            ("+0530", 19_800),
            ("+05", 18_000),
            ("+5", 18_000),
            ("-5", -18_000),
            ("+05:30:15", 19_815),
            ("+053015", 19_815),
            ("+18:00", 64_800),
            ("UTC+3", 10_800),
            ("GMT-05:00", -18_000),
            ("UT+01:30", 5_400),
            // the H:M fallback
            ("5:30", 19_800),
            ("+5:30", 19_800),
            ("-9:30", -34_200),
            ("05:30", 19_800),
            ("10:5", 36_300),
            ("-0:00", 0),
            // cel-java builds `+00:30` for this one: not reproduced
            ("-0:30", -1_800),
            ("0:30", 1_800),
        ] {
            assert_eq!(offset(tz), secs, "{tz}");
        }
        for tz in [
            "America/New_York",
            "Etc/GMT+5",
            "Etc/UTC",
            "GMT0",
            "Zulu",
            "US/Pacific",
            "EST5EDT",
            "Asia/Kolkata",
        ] {
            assert!(matches!(cel_time_zone(tz), Ok(Zone::Region(_))), "{tz}");
        }
        assert_eq!(get("getHours", "2024-01-01T12:00:00Z", "Etc/GMT+5"), 7);
    }

    #[test]
    fn zone_errors_carry_the_jdk_message() {
        for (tz, msg) in [
            ("Mars/Base", "Unknown time-zone ID: Mars/Base"),
            ("america/new_york", "Unknown time-zone ID: america/new_york"),
            ("EST", "Unknown time-zone ID: EST"),
            ("MST", "Unknown time-zone ID: MST"),
            ("HST", "Unknown time-zone ID: HST"),
            ("ROC", "Unknown time-zone ID: ROC"),
            ("Factory", "Unknown time-zone ID: Factory"),
            ("SystemV/EST5", "Unknown time-zone ID: SystemV/EST5"),
            ("UTCx", "Unknown time-zone ID: UTCx"),
            ("", "Invalid ID for ZoneOffset, invalid format: "),
            ("z", "Invalid ID for ZoneOffset, invalid format: z"),
            ("+", "Invalid ID for ZoneOffset, invalid format: +"),
            (
                "+a",
                "Invalid ID for ZoneOffset, non numeric characters found: +0a",
            ),
            (
                "+05-30",
                "Invalid ID for ZoneOffset, colon not found when expected: +05-30",
            ),
            (
                "+1234567890",
                "Invalid ID for ZoneOffset, invalid format: +1234567890",
            ),
            (
                "New York",
                "Invalid ID for region-based ZoneId, invalid format: New York",
            ),
            (
                "1abc",
                "Invalid ID for region-based ZoneId, invalid format: 1abc",
            ),
            ("UTC+25", "Invalid ID for offset-based ZoneId: UTC+25"),
            ("GMT+", "Invalid ID for offset-based ZoneId: GMT+"),
            ("+18:01", "Zone offset not in valid range: -18:00 to +18:00"),
            (
                "+25:00",
                "Zone offset hours not in valid range: value 25 is not in the range -18 to 18",
            ),
            (
                "5:75",
                "Zone offset minutes not in valid range: value 75 is not in the range -59 to 59",
            ),
            (
                "+05:-30",
                "Invalid ID for ZoneOffset, non numeric characters found: +05:-30",
            ),
            // `-0:` with an invalid minute keeps cel-java's `+00` text
            (
                "-0:75",
                "Zone offset minutes not in valid range: value 75 is not in the range -59 to 59",
            ),
            (
                "-0:-30",
                "Invalid ID for ZoneOffset, non numeric characters found: +00:-30",
            ),
        ] {
            assert_eq!(bad(tz), msg, "{tz:?}");
        }
        // Integer.parseInt failures in the H:M fallback escape cel-java's
        // BAD_FORMAT handling (non-ASCII digits included here: legacy reads
        // `٥:٣٠` as +05:30, a documented divergence, docs/PARITY.md)
        for tz in [
            "a:b",
            "Bad:Zone",
            "5:",
            ":30",
            "5:30:00",
            "UTC+5:30",
            "+5: 30",
            "\u{665}:\u{663}\u{660}",
            "\u{ff15}:\u{ff13}\u{ff10}",
        ] {
            assert_eq!(
                cel_time_zone(tz).unwrap_err(),
                ZoneError::Internal,
                "{tz:?}"
            );
        }
    }

    #[test]
    fn overload_ids() {
        assert_eq!(
            with_tz_overload("getHours").as_deref(),
            Some("timestamp_to_hours_with_tz")
        );
        assert_eq!(
            with_tz_overload("getDate").as_deref(),
            Some("timestamp_to_day_of_month_1_based_with_tz")
        );
        assert_eq!(with_tz_overload("getTime"), None);
    }
}
