//! Port of legacy's date-string reading, `triple-model/date-str->instant`
//! and `json-str->instant` (db/model/triple.clj:1467-1628), the parser
//! behind `parse-date-value` (date where values, cursors, order) and the
//! rules' `timestamp(string)` (db/cel.clj:397-414).
//!
//! Legacy tries java.time parsers in order and keeps the first that reads
//! the whole string:
//!
//! 1. `ZonedDateTime/parse`, `LocalDateTime/parse` (as UTC), `LocalDate/parse`
//!    (UTC midnight): the ISO formats, resolved STRICT (a real calendar
//!    date, hours 0-23, seconds 0-59), years of 4 digits or signed longer
//!    (`+275760-09-13T00:00:00Z`), up to 9 fraction digits, offsets
//!    `Z` / `+HH:MM[:ss]` within +-18:00, `T` and `Z` in any case;
//! 2. its custom formatters, resolved SMART: an invalid day of the month is
//!    clamped to the month's last (`2023-02-29` is February 28th) and
//!    `24:00:00` is the next midnight; years of 1 to 19 digits, unsigned or
//!    negative.
//!
//! The instant is epoch seconds + nanos, so years past chrono's range still
//! reach Postgres (which refuses them like it refuses legacy's).

use chrono::{DateTime, FixedOffset, TimeZone, Utc};

/// An instant legacy parsed: seconds since the epoch and the nanosecond.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LegacyInstant {
    pub secs: i64,
    pub nanos: u32,
}

impl LegacyInstant {
    /// Milliseconds since the epoch, floored (`Instant.toEpochMilli`).
    pub fn millis(&self) -> i128 {
        i128::from(self.secs) * 1000 + i128::from(self.nanos / 1_000_000)
    }

    /// As a chrono UTC date-time, when chrono can hold it.
    pub fn to_datetime(&self) -> Option<DateTime<FixedOffset>> {
        Utc.timestamp_opt(self.secs, self.nanos)
            .single()
            .map(|t| t.fixed_offset())
    }

    /// timestamptz input text for the instant (proleptic Gregorian, UTC,
    /// `BC` years for year 0 and before), exact to the nanosecond: Postgres
    /// rounds it to microseconds, as it does legacy's bound `Timestamp`.
    pub fn sql_text(&self) -> String {
        let days = self.secs.div_euclid(86_400);
        let rem = self.secs.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(i128::from(days));
        let (year, era) = if y <= 0 { (1 - y, " BC") } else { (y, "") };
        format!(
            "{year:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{:09}+00{era}",
            rem / 3600,
            rem / 60 % 60,
            rem % 60,
            self.nanos
        )
    }
}

/// (year, month, day) of a day count since 1970-01-01 (H. Hinnant).
pub fn civil_from_days(days: i128) -> (i128, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i128::from(m <= 2), m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap(y: i64) -> bool {
    y.rem_euclid(4) == 0 && (y.rem_euclid(100) != 0 || y.rem_euclid(400) == 0)
}

fn month_len(y: i64, m: u32) -> u32 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// java.time `Year.MAX_VALUE`
const MAX_YEAR: i64 = 999_999_999;

#[derive(Clone, Copy, PartialEq)]
enum Resolver {
    Strict,
    Smart,
}

/// The fields one parser read.
#[derive(Default, Clone, Copy)]
struct Fields {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    nanos: i64,
    /// clock hour (1-12) + PM flag of `h:mm:ss a`
    ampm: Option<bool>,
    dow: Option<u32>,
    offset: Option<i64>,
}

impl Fields {
    /// java.time's resolution (IsoChronology.resolveYMD, Parsed.resolveTime)
    /// to an instant at the parsed offset, or UTC when there is none.
    fn resolve(mut self, style: Resolver) -> Option<LegacyInstant> {
        if !(-MAX_YEAR..=MAX_YEAR).contains(&self.year) || !(1..=12).contains(&self.month) {
            return None;
        }
        let month = self.month as u32;
        if !(1..=31).contains(&self.day) {
            return None;
        }
        let mut day = self.day as u32;
        let len = month_len(self.year, month);
        if day > len {
            if style == Resolver::Strict {
                return None;
            }
            day = len;
        }
        if let Some(pm) = self.ampm {
            // CLOCK_HOUR_OF_AMPM 1-12 (SMART also takes 0); 12 is hour 0
            if !(0..=12).contains(&self.hour) {
                return None;
            }
            self.hour = self.hour % 12 + if pm { 12 } else { 0 };
        }
        if !(0..=59).contains(&self.minute)
            || !(0..=59).contains(&self.second)
            || !(0..=999_999_999).contains(&self.nanos)
        {
            return None;
        }
        let mut extra_day = 0;
        if self.hour == 24
            && style == Resolver::Smart
            && self.minute == 0
            && self.second == 0
            && self.nanos == 0
        {
            self.hour = 0;
            extra_day = 1;
        } else if !(0..=23).contains(&self.hour) {
            return None;
        }
        let days = days_from_civil(self.year, month, day);
        if let Some(dow) = self.dow {
            // a day-of-week that contradicts the date is a conflict
            // (1 = Monday, like java.time)
            if (days + 3).rem_euclid(7) as u32 + 1 != dow {
                return None;
            }
        }
        let offset = self.offset.unwrap_or(0);
        if offset.abs() > 18 * 3600 {
            return None;
        }
        let secs = (days + extra_day) * 86_400 + self.hour * 3600 + self.minute * 60 + self.second
            - offset;
        Some(LegacyInstant {
            secs,
            nanos: self.nanos as u32,
        })
    }
}

/// A cursor over the input; every reader returns None on a mismatch.
struct Cur<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn new(s: &'a str) -> Self {
        Cur {
            s: s.as_bytes(),
            i: 0,
        }
    }
    fn done(&self) -> bool {
        self.i == self.s.len()
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn lit(&mut self, l: &str) -> Option<()> {
        let b = l.as_bytes();
        (self.s.get(self.i..self.i + b.len())? == b).then(|| self.i += b.len())
    }
    fn lit_ci(&mut self, l: &str) -> Option<()> {
        let b = l.as_bytes();
        self.s
            .get(self.i..self.i + b.len())?
            .eq_ignore_ascii_case(b)
            .then(|| self.i += b.len())
    }
    /// `min..=max` ASCII digits, greedily.
    fn digits(&mut self, min: usize, max: usize) -> Option<(i64, usize)> {
        let start = self.i;
        while self.i - start < max && self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        let n = self.i - start;
        if n < min {
            self.i = start;
            return None;
        }
        // 19 digits can pass i64: java.time refuses those as out of range
        let v = std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse::<i64>()
            .ok()?;
        Some((v, n))
    }
    fn fixed(&mut self, n: usize) -> Option<i64> {
        self.digits(n, n).map(|(v, _)| v)
    }
    /// `appendValue(field)`: 1 to 19 digits
    fn var(&mut self) -> Option<i64> {
        self.digits(1, 19).map(|(v, _)| v)
    }
    /// `appendValue(YEAR, 1, 19, SignStyle.NORMAL)` parsed strictly: a `-`
    /// for a negative year, never a `+`
    fn year_normal(&mut self) -> Option<i64> {
        let neg = self.lit("-").is_some();
        let v = self.var()?;
        Some(if neg { -v } else { v })
    }
    /// `appendValue(YEAR, min, max, SignStyle.EXCEEDS_PAD)` parsed strictly:
    /// more than `min` digits need a sign, a `+` needs more than `min`
    fn year_exceeds_pad(&mut self, min: usize, max: usize) -> Option<i64> {
        let start = self.i;
        let sign = match self.peek() {
            Some(b'+') => Some(false),
            Some(b'-') => Some(true),
            _ => None,
        };
        if sign.is_some() {
            self.i += 1;
        }
        let Some((v, n)) = self.digits(min, max) else {
            self.i = start;
            return None;
        };
        match sign {
            Some(false) if n <= min => None,
            None if n > min => None,
            Some(true) => Some(-v),
            _ => Some(v),
        }
    }
    /// `appendFraction(NANO_OF_SECOND, 0, max, true)`: `.` and up to `max`
    /// digits, or nothing
    fn fraction(&mut self, max: usize) -> Option<i64> {
        if self.lit(".").is_none() {
            return Some(0);
        }
        let start = self.i;
        while self.i - start < max && self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        let digits = std::str::from_utf8(&self.s[start..self.i]).ok()?;
        Some(format!("{digits:0<9}").parse().unwrap_or(0))
    }
    /// legacy `optional-nano-or-milli`: a 0-9 digit fraction or nothing
    fn optional_fraction(&mut self) -> Option<i64> {
        self.fraction(9)
    }
    fn text(&mut self, names: &[&str]) -> Option<u32> {
        for (i, n) in names.iter().enumerate() {
            if self.lit(n).is_some() {
                return Some(i as u32 + 1);
            }
        }
        None
    }
    fn text_ci(&mut self, names: &[&str]) -> Option<u32> {
        for (i, n) in names.iter().enumerate() {
            if self.lit_ci(n).is_some() {
                return Some(i as u32 + 1);
            }
        }
        None
    }
    fn sign(&mut self) -> Option<i64> {
        match self.peek()? {
            b'+' => {
                self.i += 1;
                Some(1)
            }
            b'-' => {
                self.i += 1;
                Some(-1)
            }
            _ => None,
        }
    }
    /// ISO `appendOffsetId` (`+HH:MM:ss`, `Z`), case-insensitive
    fn offset_id(&mut self) -> Option<i64> {
        if self.lit_ci("Z").is_some() {
            return Some(0);
        }
        let sign = self.sign()?;
        let h = self.fixed(2)?;
        self.lit(":")?;
        let m = self.fixed(2)?;
        let start = self.i;
        let s = if self.lit(":").is_some() {
            match self.fixed(2) {
                Some(s) => s,
                None => {
                    self.i = start;
                    0
                }
            }
        } else {
            0
        };
        (h <= 18 && m <= 59 && s <= 59).then_some(sign * (h * 3600 + m * 60 + s))
    }
    /// `appendOffset("+HHMM", noOffsetText)`
    fn offset_hhmm(&mut self, zero_text: &str) -> Option<i64> {
        if self.lit(zero_text).is_some() {
            return Some(0);
        }
        let start = self.i;
        let r = (|| {
            let sign = self.sign()?;
            let h = self.fixed(2)?;
            let m = self.fixed(2)?;
            (h <= 18 && m <= 59).then_some(sign * (h * 3600 + m * 60))
        })();
        if r.is_none() {
            self.i = start;
        }
        r
    }
    /// `appendOffset("+HHmm", noOffsetText)`: minutes optional
    fn offset_hh_mm(&mut self, zero_text: &str) -> Option<i64> {
        if self.lit(zero_text).is_some() {
            return Some(0);
        }
        let start = self.i;
        let r = (|| {
            let sign = self.sign()?;
            let h = self.fixed(2)?;
            let m = self.fixed(2).unwrap_or(0);
            (h <= 18 && m <= 59).then_some(sign * (h * 3600 + m * 60))
        })();
        if r.is_none() {
            self.i = start;
        }
        r
    }
}

const DOW: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MON: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Run one parser over the whole string.
fn whole(
    s: &str,
    style: Resolver,
    p: impl FnOnce(&mut Cur, &mut Fields) -> Option<()>,
) -> Option<LegacyInstant> {
    let mut c = Cur::new(s);
    let mut f = Fields::default();
    p(&mut c, &mut f)?;
    if !c.done() {
        return None;
    }
    f.resolve(style)
}

/// ISO_LOCAL_DATE: `[+-]YYYY[YY..]-MM-DD`
fn iso_date(c: &mut Cur, f: &mut Fields) -> Option<()> {
    f.year = c.year_exceeds_pad(4, 10)?;
    c.lit("-")?;
    f.month = c.fixed(2)?;
    c.lit("-")?;
    f.day = c.fixed(2)?;
    Some(())
}

/// ISO_LOCAL_DATE_TIME: date `T` HH:mm[:ss[.f{0,9}]]
fn iso_date_time(c: &mut Cur, f: &mut Fields) -> Option<()> {
    iso_date(c, f)?;
    c.lit_ci("T")?;
    f.hour = c.fixed(2)?;
    c.lit(":")?;
    f.minute = c.fixed(2)?;
    if c.lit(":").is_some() {
        f.second = c.fixed(2)?;
        f.nanos = c.fraction(9)?;
    }
    Some(())
}

/// `pgtime/tz-abbrev-formatter`: Postgres' zone abbreviations, tried in
/// reverse alphabetical order, each optional
fn tz_abbrevs(c: &mut Cur, f: &mut Fields) {
    for (abbrev, offset) in TZ_ABBREVS {
        if c.lit(abbrev).is_some() && f.offset.is_none() {
            f.offset = Some(*offset);
        }
    }
}

/// `date-parsers` in legacy's order.
fn date_str_to_instant(s: &str) -> Option<LegacyInstant> {
    use Resolver::{Smart, Strict};
    type P = fn(&mut Cur, &mut Fields) -> Option<()>;
    let parsers: [(Resolver, P); 16] = [
        // ZonedDateTime/parse: ISO_ZONED_DATE_TIME (the offset; a `[zone]`
        // naming UTC)
        (Strict, |c, f| {
            iso_date_time(c, f)?;
            f.offset = Some(c.offset_id()?);
            if c.lit("[").is_some() {
                c.text(&["UTC", "GMT", "Z"])?;
                c.lit("]")?;
            }
            Some(())
        }),
        // LocalDateTime/parse
        (Strict, iso_date_time),
        // LocalDate/parse
        (Strict, iso_date),
        // YEAR "-MM-dd H:m:s" optional-nano-or-milli
        (Smart, |c, f| {
            f.year = c.year_normal()?;
            c.lit("-")?;
            f.month = c.fixed(2)?;
            c.lit("-")?;
            f.day = c.fixed(2)?;
            c.lit(" ")?;
            f.hour = c.var()?;
            c.lit(":")?;
            f.minute = c.var()?;
            c.lit(":")?;
            f.second = c.var()?;
            f.nanos = c.optional_fraction()?;
            Some(())
        }),
        // RFC_1123_DATE_TIME, read as a local date-time: its offset is
        // dropped (LocalDateTime/parse)
        (Smart, |c, f| {
            let start = c.i;
            match c.text_ci(&DOW) {
                Some(d) if c.lit(", ").is_some() => f.dow = Some(d),
                _ => c.i = start,
            }
            f.day = c.digits(1, 2)?.0;
            c.lit(" ")?;
            f.month = i64::from(c.text_ci(&MON)?);
            c.lit(" ")?;
            f.year = c.fixed(4)?;
            c.lit(" ")?;
            f.hour = c.fixed(2)?;
            c.lit(":")?;
            f.minute = c.fixed(2)?;
            if c.lit(":").is_some() {
                f.second = c.fixed(2)?;
            }
            c.lit(" ")?;
            if c.lit_ci("GMT").is_none() {
                // parseLenient: +HH, +HHMM, +HH:MM
                c.sign()?;
                c.fixed(2)?;
                let _ = c.lit(":");
                let _ = c.fixed(2);
            }
            Some(())
        }),
        // "M/d/yyyy, h:mm:ss a"
        (Smart, |c, f| {
            f.month = c.var()?;
            c.lit("/")?;
            f.day = c.var()?;
            c.lit("/")?;
            f.year = c.year_exceeds_pad(4, 19).filter(|y| *y > 0)?;
            c.lit(", ")?;
            f.hour = c.var()?;
            c.lit(":")?;
            f.minute = c.fixed(2)?;
            c.lit(":")?;
            f.second = c.fixed(2)?;
            c.lit(" ")?;
            f.ampm = Some(c.text(&["AM", "PM"])? == 2);
            Some(())
        }),
        // "yyyy-MM-dd HH:mm"
        (Smart, |c, f| {
            f.year = c.year_exceeds_pad(4, 19).filter(|y| *y > 0)?;
            c.lit("-")?;
            f.month = c.fixed(2)?;
            c.lit("-")?;
            f.day = c.fixed(2)?;
            c.lit(" ")?;
            f.hour = c.fixed(2)?;
            c.lit(":")?;
            f.minute = c.fixed(2)?;
            Some(())
        }),
        // "EEE MMM dd " YEAR " HH:mm:ss zZ" (JS Date.toString without its
        // trailing zone name)
        (Smart, |c, f| {
            f.dow = Some(c.text(&DOW)?);
            c.lit(" ")?;
            f.month = i64::from(c.text(&MON)?);
            c.lit(" ")?;
            f.day = c.fixed(2)?;
            c.lit(" ")?;
            f.year = c.year_normal()?;
            c.lit(" ")?;
            f.hour = c.fixed(2)?;
            c.lit(":")?;
            f.minute = c.fixed(2)?;
            c.lit(":")?;
            f.second = c.fixed(2)?;
            c.lit(" ")?;
            c.text(&["GMT", "UTC", "UT"])?;
            f.offset = Some(c.offset_hhmm("+0000")?);
            Some(())
        }),
        // YEAR "-M-dd'T'H:m:s" optional-nano-or-milli "[Z][X]"
        (Smart, |c, f| {
            f.year = c.year_normal()?;
            c.lit("-")?;
            f.month = c.var()?;
            c.lit("-")?;
            f.day = c.fixed(2)?;
            c.lit("T")?;
            f.hour = c.var()?;
            c.lit(":")?;
            f.minute = c.var()?;
            c.lit(":")?;
            f.second = c.var()?;
            f.nanos = c.optional_fraction()?;
            let z = c.offset_hhmm("+0000");
            let x = c.offset_hh_mm("Z");
            f.offset = Some(x.or(z)?);
            Some(())
        }),
        // YEAR "-M-d'T'H:m:s.SSSX"
        (Smart, |c, f| {
            f.year = c.year_normal()?;
            c.lit("-")?;
            f.month = c.var()?;
            c.lit("-")?;
            f.day = c.var()?;
            c.lit("T")?;
            f.hour = c.var()?;
            c.lit(":")?;
            f.minute = c.var()?;
            c.lit(":")?;
            f.second = c.var()?;
            c.lit(".")?;
            f.nanos = c.fixed(3)? * 1_000_000;
            f.offset = Some(c.offset_hh_mm("Z")?);
            Some(())
        }),
        // YEAR "-M-dd H:m:s" optional-nano-or-milli, offset "+HHmm" / "Z"
        (Smart, |c, f| {
            f.year = c.year_normal()?;
            c.lit("-")?;
            f.month = c.var()?;
            c.lit("-")?;
            f.day = c.fixed(2)?;
            c.lit(" ")?;
            f.hour = c.var()?;
            c.lit(":")?;
            f.minute = c.var()?;
            c.lit(":")?;
            f.second = c.var()?;
            f.nanos = c.optional_fraction()?;
            f.offset = Some(c.offset_hh_mm("Z")?);
            Some(())
        }),
        // YEAR "-M-dd'T'H:m:s" + a Postgres zone abbreviation
        (Smart, |c, f| {
            f.year = c.year_normal()?;
            c.lit("-")?;
            f.month = c.var()?;
            c.lit("-")?;
            f.day = c.fixed(2)?;
            c.lit("T")?;
            f.hour = c.var()?;
            c.lit(":")?;
            f.minute = c.var()?;
            c.lit(":")?;
            f.second = c.var()?;
            tz_abbrevs(c, f);
            f.offset.map(|_| ())
        }),
        // date only, at UTC midnight: "EEE MMM dd " YEAR
        (Smart, |c, f| {
            f.dow = Some(c.text(&DOW)?);
            c.lit(" ")?;
            f.month = i64::from(c.text(&MON)?);
            c.lit(" ")?;
            f.day = c.fixed(2)?;
            c.lit(" ")?;
            f.year = c.year_normal()?;
            Some(())
        }),
        // "MM-dd-" YEAR
        (Smart, |c, f| {
            f.month = c.fixed(2)?;
            c.lit("-")?;
            f.day = c.fixed(2)?;
            c.lit("-")?;
            f.year = c.year_normal()?;
            Some(())
        }),
        // YEAR "-MM-dd"
        (Smart, |c, f| {
            f.year = c.year_normal()?;
            c.lit("-")?;
            f.month = c.fixed(2)?;
            c.lit("-")?;
            f.day = c.fixed(2)?;
            Some(())
        }),
        // "M/d/" YEAR
        (Smart, |c, f| {
            f.month = c.var()?;
            c.lit("/")?;
            f.day = c.var()?;
            c.lit("/")?;
            f.year = c.year_normal()?;
            Some(())
        }),
    ];
    parsers.iter().find_map(|(style, p)| whole(s, *style, p))
}

/// Legacy `parse-date-value` for a string, without its special words
/// (`epoch`, `now`, ...; callers handle those): the string, then the string
/// as JSON text holding a string, then the string trimmed.
pub fn parse_legacy_date(s: &str) -> Option<LegacyInstant> {
    if let Some(t) = date_str_to_instant(s) {
        return Some(t);
    }
    if let Ok(serde_json::Value::String(inner)) = serde_json::from_str::<serde_json::Value>(s) {
        if let Some(t) = date_str_to_instant(&inner) {
            return Some(t);
        }
    }
    let trimmed = s.trim_matches(java_is_whitespace);
    if trimmed != s {
        return date_str_to_instant(trimmed);
    }
    None
}

/// `Character/isWhitespace`, what clojure.string/trim strips: Unicode space
/// separators except the no-break ones, line / paragraph separators, and
/// the ASCII controls \t \n \u000B \f \r \u001C-\u001F.
fn java_is_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | '\u{1c}'..='\u{1f}' | ' '
    ) || matches!(
        c,
        '\u{1680}' | '\u{2000}'..='\u{2006}' | '\u{2008}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{205f}' | '\u{3000}'
    )
}

/// `pgtime/pg-timezone-abbrevs` (abbreviation, offset seconds), in legacy's
/// reverse alphabetical order.
const TZ_ABBREVS: &[(&str, i64)] = &[
    ("ZULU", 0),
    ("Z", 0),
    ("YEKT", 18000),
    ("YEKST", 21600),
    ("YAPT", 36000),
    ("YAKT", 32400),
    ("YAKST", 32400),
    ("XJT", 21600),
    ("WGT", -10800),
    ("WGST", -7200),
    ("WFT", 43200),
    ("WETDST", 3600),
    ("WET", 0),
    ("WDT", 32400),
    ("WAT", 3600),
    ("WAST", 25200),
    ("WAKT", 43200),
    ("WADT", 28800),
    ("VUT", 39600),
    ("VOLT", 10800),
    ("VLAT", 36000),
    ("VLAST", 36000),
    ("VET", -14400),
    ("UZT", 18000),
    ("UZST", 21600),
    ("UYT", -10800),
    ("UYST", -7200),
    ("UTC", 0),
    ("UT", 0),
    ("ULAT", 28800),
    ("ULAST", 32400),
    ("UCT", 0),
    ("TVT", 43200),
    ("TRUT", 36000),
    ("TOT", 46800),
    ("TMT", 18000),
    ("TKT", 46800),
    ("TJT", 18000),
    ("TFT", 18000),
    ("TAHT", -36000),
    ("SGT", 28800),
    ("SCT", 14400),
    ("SAST", 7200),
    ("SADT", 37800),
    ("RET", 14400),
    ("PYT", -14400),
    ("PYST", -10800),
    ("PWT", 32400),
    ("PST", -28800),
    ("PONT", 39600),
    ("PMST", -10800),
    ("PMDT", -7200),
    ("PKT", 18000),
    ("PKST", 21600),
    ("PHT", 28800),
    ("PGT", 36000),
    ("PETT", 43200),
    ("PETST", 43200),
    ("PET", -18000),
    ("PDT", -25200),
    ("OMST", 21600),
    ("OMSST", 21600),
    ("NZT", 43200),
    ("NZST", 43200),
    ("NZDT", 46800),
    ("NUT", -39600),
    ("NST", -12600),
    ("NPT", 20700),
    ("NOVT", 25200),
    ("NOVST", 25200),
    ("NFT", -12600),
    ("NDT", -9000),
    ("MYT", 28800),
    ("MVT", 18000),
    ("MUT", 14400),
    ("MUST", 18000),
    ("MST", -25200),
    ("MSK", 10800),
    ("MSD", 14400),
    ("MPT", 36000),
    ("MMT", 23400),
    ("MHT", 43200),
    ("MEZ", 3600),
    ("METDST", 7200),
    ("MET", 3600),
    ("MESZ", 7200),
    ("MEST", 7200),
    ("MDT", -21600),
    ("MAWT", 18000),
    ("MART", -34200),
    ("MAGT", 39600),
    ("MAGST", 39600),
    ("LKT", 19800),
    ("LINT", 50400),
    ("LIGT", 36000),
    ("LHST", 37800),
    ("LHDT", 37800),
    ("KST", 32400),
    ("KRAT", 25200),
    ("KRAST", 25200),
    ("KOST", 39600),
    ("KGT", 21600),
    ("KGST", 21600),
    ("KDT", 36000),
    ("JST", 32400),
    ("JAYT", 32400),
    ("IST", 7200),
    ("IRT", 12600),
    ("IRKT", 28800),
    ("IRKST", 28800),
    ("IOT", 21600),
    ("IDT", 10800),
    ("ICT", 25200),
    ("HST", -36000),
    ("HKT", 28800),
    ("GYT", -14400),
    ("GMT", 0),
    ("GILT", 43200),
    ("GFT", -10800),
    ("GET", 14400),
    ("GEST", 14400),
    ("GAMT", -32400),
    ("GALT", -21600),
    ("FNT", -7200),
    ("FNST", -3600),
    ("FKT", -10800),
    ("FKST", -10800),
    ("FJT", 43200),
    ("FJST", 46800),
    ("FET", 10800),
    ("EST", -18000),
    ("EGT", -3600),
    ("EGST", 0),
    ("EETDST", 10800),
    ("EET", 7200),
    ("EEST", 10800),
    ("EDT", -14400),
    ("EAT", 10800),
    ("EAST", -21600),
    ("EASST", -21600),
    ("DDUT", 36000),
    ("DAVT", 25200),
    ("CXT", 25200),
    ("CST", -21600),
    ("COT", -18000),
    ("CLT", -14400),
    ("CLST", -10800),
    ("CKT", -36000),
    ("CHUT", 36000),
    ("CHAST", 45900),
    ("CHADT", 49500),
    ("CETDST", 7200),
    ("CET", 3600),
    ("CEST", 7200),
    ("CDT", -18000),
    ("CCT", 28800),
    ("CAST", 34200),
    ("CADT", 37800),
    ("BTT", 21600),
    ("BST", 3600),
    ("BRT", -10800),
    ("BRST", -7200),
    ("BRA", -10800),
    ("BOT", -14400),
    ("BORT", 28800),
    ("BNT", 28800),
    ("BDT", 21600),
    ("BDST", 7200),
    ("AZT", 14400),
    ("AZST", 14400),
    ("AZOT", -3600),
    ("AZOST", 0),
    ("AWST", 28800),
    ("AWSST", 32400),
    ("AST", -14400),
    ("ART", -10800),
    ("ARST", -10800),
    ("ANAT", 43200),
    ("ANAST", 43200),
    ("AMT", -14400),
    ("AMST", 14400),
    ("ALMT", 21600),
    ("ALMST", 25200),
    ("AKST", -32400),
    ("AKDT", -28800),
    ("AFT", 16200),
    ("AEST", 36000),
    ("AESST", 39600),
    ("AEDT", 39600),
    ("ADT", -10800),
    ("ACWST", 31500),
    ("ACT", -18000),
    ("ACST", 34200),
    ("ACSST", 37800),
    ("ACDT", 37800),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(s: &str) -> Option<i128> {
        parse_legacy_date(s).map(|t| t.millis())
    }

    const JUNE_15_10H: i128 = 1_718_445_600_000;

    #[test]
    fn iso_strings_read_like_java_time() {
        assert_eq!(ms("2024-06-15T10:00:00Z"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15t10:00:00z"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15T10:00Z"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15T10:00:00.000+00:00"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15T15:30:00+05:30"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15T10:00:00-00:00"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15T10:00:00"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15"), Some(1_718_409_600_000));
        assert_eq!(
            ms("2024-06-15T10:00:00.123456789Z"),
            Some(JUNE_15_10H + 123)
        );
        // signed years past 4 digits
        assert_eq!(
            ms("+275760-09-13T00:00:00.000Z"),
            Some(8_640_000_000_000_000)
        );
        assert_eq!(ms("+010000-01-01T00:00:00.000Z"), Some(253_402_300_800_000));
        assert_eq!(ms("-000001-01-01T00:00:00.000Z"), Some(-62_198_755_200_000));
        assert_eq!(ms("0000-01-01T00:00:00Z"), Some(-62_167_219_200_000));
        assert!(ms("-271821-04-20T00:00:00.000Z").is_some());
        // what java.time refuses
        assert_eq!(
            ms("2024-06-15T10:00:00.1234567891Z"),
            None,
            "10 fraction digits"
        );
        assert_eq!(ms("2016-12-31T23:59:60Z"), None, "leap second");
        assert_eq!(ms("2024-06-15T10:00:00+19:00"), None, "offset past 18h");
        assert_eq!(ms("2024-06-15T10Z"), None);
        assert_eq!(ms("2024-W24-6"), None);
        assert_eq!(ms("2024-167"), None);
        assert_eq!(ms("20240615T100000Z"), None);
        assert_eq!(ms("1718445600000"), None);
    }

    #[test]
    fn custom_formatters_resolve_smart() {
        // an invalid day of the month is clamped, 24:00 is the next midnight
        assert_eq!(ms("2023-02-29"), ms("2023-02-28"));
        assert_eq!(ms("2023-02-29T00:00:00Z"), ms("2023-02-28T00:00:00Z"));
        assert_eq!(ms("2024-06-15T24:00:00Z"), ms("2024-06-16T00:00:00Z"));
        assert!(ms("2024-06-15T24:00:01Z").is_none());
        // unsigned 5-digit years
        assert_eq!(ms("10000-01-01T00:00:00Z"), Some(253_402_300_800_000));
        assert_eq!(ms("10000-01-01"), Some(253_402_300_800_000));
        // offsets the ISO parser refuses
        assert_eq!(ms("2024-06-15T15:30:00+0530"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15T15:00:00+05"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15 10:00:00"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15 10:00"), Some(JUNE_15_10H));
        assert_eq!(ms("2024-06-15T02:00:00PST"), Some(JUNE_15_10H));
        assert_eq!(ms("6/15/2024, 10:00:00 AM"), Some(JUNE_15_10H));
        assert_eq!(ms("6/15/2024, 12:00:00 AM"), Some(1_718_409_600_000));
        assert_eq!(ms("Sat, 15 Jun 2024 10:00:00 GMT"), Some(JUNE_15_10H));
        assert_eq!(ms("Sat Jun 15 2024 10:00:00 GMT+0000"), Some(JUNE_15_10H));
        assert_eq!(ms("Sat Jun 15 2024"), Some(1_718_409_600_000));
        assert_eq!(ms("06-15-2024"), Some(1_718_409_600_000));
        assert_eq!(ms("6/15/2024"), Some(1_718_409_600_000));
        // what none of legacy's formatters read
        assert_eq!(ms("Fri Jun 15 2024"), None, "weekday conflict");
        assert_eq!(ms("Jun 15 2024"), None);
        assert_eq!(ms("2024-6-5T1:2:3Z"), None, "dd needs two digits");
        assert_eq!(ms("2024-06-15T10:00:00 PST"), None);
        assert_eq!(
            ms("Sat Jun 15 2024 10:00:00 GMT+0000 (Coordinated Universal Time)"),
            None
        );
    }

    #[test]
    fn json_and_trimmed_strings_retry() {
        assert_eq!(ms("\"2024-06-15T10:00:00Z\""), Some(JUNE_15_10H));
        assert_eq!(ms("  2024-06-15  "), Some(1_718_409_600_000));
        assert_eq!(
            ms("\u{a0}2024-06-15"),
            None,
            "no-break space is not trimmed"
        );
    }

    #[test]
    fn sql_text_is_exact_and_proleptic() {
        let t = |secs, nanos| LegacyInstant { secs, nanos }.sql_text();
        assert_eq!(t(0, 0), "1970-01-01 00:00:00.000000000+00");
        assert_eq!(t(-1, 999_999_999), "1969-12-31 23:59:59.999999999+00");
        assert_eq!(t(-62_135_596_800, 0), "0001-01-01 00:00:00.000000000+00");
        assert_eq!(t(-62_135_596_801, 0), "0001-12-31 23:59:59.000000000+00 BC");
    }
}
