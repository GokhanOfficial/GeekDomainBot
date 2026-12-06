use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, Utc};

pub fn now() -> i64 {
    Utc::now().timestamp()
}

pub fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn remaining_days(expires_at: i64, now: i64) -> i64 {
    let secs = expires_at.saturating_sub(now);
    if secs <= 0 {
        0
    } else {
        secs.saturating_add(86_399) / 86_400
    }
}

pub fn remaining_label(expires_at: i64, now: i64) -> String {
    if expires_at <= now {
        "süresi doldu".to_string()
    } else {
        format!("{} gün", remaining_days(expires_at, now))
    }
}

fn shifted(ts: i64, offset_hours: i32) -> Option<DateTime<Utc>> {
    let dt = DateTime::<Utc>::from_timestamp(ts, 0)?;
    dt.checked_add_signed(Duration::hours(offset_hours as i64))
}

pub fn format_date(ts: i64, offset_hours: i32) -> String {
    match shifted(ts, offset_hours) {
        Some(dt) => dt.format("%d.%m.%Y").to_string(),
        None => "-".to_string(),
    }
}

#[allow(dead_code)]
pub fn format_datetime(ts: i64, offset_hours: i32) -> String {
    match shifted(ts, offset_hours) {
        Some(dt) => dt.format("%d.%m.%Y %H:%M").to_string(),
        None => "-".to_string(),
    }
}

pub fn humanize_ago(ts: i64, now: i64) -> String {
    let secs = now.saturating_sub(ts).max(0);
    if secs < 60 {
        "az önce".to_string()
    } else if secs < 3_600 {
        format!("{} dk önce", secs / 60)
    } else if secs < 86_400 {
        format!("{} saat önce", secs / 3_600)
    } else {
        format!("{} gün önce", secs / 86_400)
    }
}

pub fn parse_flexible_date(value: &str) -> Option<i64> {
    let mut s = value.trim().trim_matches('"').trim().to_string();
    while s.ends_with('.') {
        s.pop();
    }
    if s.is_empty() {
        return None;
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(&s) {
        return Some(dt.timestamp());
    }

    for suffix in [" UTC", " GMT", " utc", " gmt"] {
        if let Some(stripped) = s.strip_suffix(suffix)
            && let Some(ts) = parse_naive(stripped.trim())
        {
            return Some(ts);
        }
    }

    if let Ok(dt) = DateTime::parse_from_str(&s, "%Y-%m-%dT%H:%M:%S%:z") {
        return Some(dt.timestamp());
    }
    if let Ok(dt) = DateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S %z") {
        return Some(dt.timestamp());
    }

    parse_naive(&s)
}

fn parse_naive(value: &str) -> Option<i64> {
    let datetime_formats = [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%d-%b-%Y %H:%M:%S",
        "%d-%B-%Y %H:%M:%S",
        "%Y-%b-%d %H:%M:%S",
        "%Y-%B-%d %H:%M:%S",
    ];
    for format in datetime_formats {
        if let Ok(dt) = NaiveDateTime::parse_from_str(value, format) {
            return Some(dt.and_utc().timestamp());
        }
    }

    let date_formats = [
        "%Y-%m-%d", "%Y.%m.%d", "%d.%m.%Y", "%d-%b-%Y", "%d-%B-%Y", "%Y-%b-%d", "%Y-%B-%d",
        "%Y/%m/%d", "%d/%m/%Y", "%m/%d/%Y", "%Y%m%d",
    ];
    for format in date_formats {
        if let Ok(date) = NaiveDate::parse_from_str(value, format)
            && let Some(dt) = date.and_hms_opt(0, 0, 0)
        {
            return Some(dt.and_utc().timestamp());
        }
    }

    None
}

pub fn sanitize_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    text.replace(secret, "***")
        .replace(&format!("bot{secret}"), "bot***")
}

pub fn page_from(value: Option<&str>) -> usize {
    value
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
        .min(10_000)
}

pub fn callback_data_valid(data: &str) -> bool {
    !data.is_empty() && data.len() <= 64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html() {
        assert_eq!(html_escape("<a&b>"), "&lt;a&amp;b&gt;");
    }

    #[test]
    fn truncates_unicode_safely() {
        assert_eq!(truncate_chars("abcde", 3), "ab…");
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("abc", 0), "");
    }

    #[test]
    fn remaining_days_rounds_up() {
        let now = 1_000_000;
        assert_eq!(remaining_days(now + 1, now), 1);
        assert_eq!(remaining_days(now + 86_400, now), 1);
        assert_eq!(remaining_days(now + 86_401, now), 2);
        assert_eq!(remaining_days(now, now), 0);
        assert_eq!(remaining_days(now - 10, now), 0);
    }

    #[test]
    fn formats_dates_in_utc_plus_three() {
        assert_eq!(format_date(0, 3), "01.01.1970");
        assert_eq!(format_datetime(0, 3), "01.01.1970 03:00");
    }

    #[test]
    fn parses_common_whois_dates() {
        assert_eq!(
            parse_flexible_date("2027-08-13T04:00:00Z"),
            Some(1_818_129_600)
        );
        assert!(parse_flexible_date("2027-08-13").is_some());
        assert!(parse_flexible_date("2028-Sep-13.").is_some());
        assert!(parse_flexible_date("13.08.2027").is_some());
        assert!(parse_flexible_date("13-Aug-2027 00:00:00").is_some());
        assert!(parse_flexible_date("2027.08.13").is_some());
        assert_eq!(parse_flexible_date("not a date"), None);
    }

    #[test]
    fn humanizes_relative_time() {
        let now = 1_000_000;
        assert_eq!(humanize_ago(now - 10, now), "az önce");
        assert_eq!(humanize_ago(now - 120, now), "2 dk önce");
        assert_eq!(humanize_ago(now - 7_200, now), "2 saat önce");
        assert_eq!(humanize_ago(now - 172_800, now), "2 gün önce");
    }

    #[test]
    fn sanitizes_token() {
        let token = "123:secret";
        assert_eq!(
            sanitize_secret("https://api.telegram.org/bot123:secret/getMe", token),
            "https://api.telegram.org/bot***/getMe"
        );
    }
}
