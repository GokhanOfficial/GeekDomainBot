use std::net::IpAddr;

use thiserror::Error;

use crate::model::ALLOWED_NOTIFICATION_DAYS;

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum DomainInputError {
    #[error("alan adı boş olamaz")]
    Empty,
    #[error("alan adı çok uzun")]
    TooLong,
    #[error("IP adresi takip edilemez")]
    IpAddress,
    #[error("geçersiz alan adı")]
    Invalid,
    #[error("geçersiz alan adı etiketi: {0}")]
    InvalidLabel(String),
    #[error("geçersiz üst düzey alan adı")]
    InvalidTld,
    #[error("bu alan adı {0} altında değil")]
    NotSubdomain(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDomain {
    pub host: String,
    pub registrable: String,
    pub is_apex: bool,
}

pub fn parse_input(raw: &str) -> Result<ParsedDomain, DomainInputError> {
    let host = normalize_host(raw)?;
    let registrable = registrable_domain(&host).ok_or(DomainInputError::InvalidTld)?;
    let is_apex = host == registrable;
    Ok(ParsedDomain {
        host,
        registrable,
        is_apex,
    })
}

pub fn normalize_host(raw: &str) -> Result<String, DomainInputError> {
    let mut value = raw.trim();
    if value.is_empty() {
        return Err(DomainInputError::Empty);
    }

    if let Some((_, rest)) = value.split_once("://") {
        value = rest;
    } else if let Some(rest) = value.strip_prefix("//") {
        value = rest;
    }

    value = value
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim();

    if let Some((_, host)) = value.rsplit_once('@') {
        value = host;
    }

    if value.starts_with('[') {
        return Err(DomainInputError::IpAddress);
    }

    let colon_count = value.matches(':').count();
    if colon_count > 1 {
        return Err(DomainInputError::IpAddress);
    }
    if colon_count == 1 {
        let (host, port) = value.split_once(':').unwrap_or((value, ""));
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return Err(DomainInputError::Invalid);
        }
        value = host;
    }

    let value = value.trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        return Err(DomainInputError::Empty);
    }
    if value.len() > 253 {
        return Err(DomainInputError::TooLong);
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DomainInputError::Invalid);
    }

    if value.parse::<IpAddr>().is_ok() {
        return Err(DomainInputError::IpAddress);
    }

    let ascii = idna::domain_to_ascii(&value).map_err(|_| DomainInputError::Invalid)?;
    if ascii.is_empty() || ascii.len() > 253 {
        return Err(DomainInputError::TooLong);
    }
    if ascii.parse::<IpAddr>().is_ok() {
        return Err(DomainInputError::IpAddress);
    }

    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainInputError::InvalidTld);
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(DomainInputError::InvalidLabel(label.to_string()));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(DomainInputError::InvalidLabel(label.to_string()));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(DomainInputError::InvalidLabel(label.to_string()));
        }
    }

    Ok(ascii)
}

pub fn registrable_domain(host: &str) -> Option<String> {
    let suffix = psl::suffix_str(host)?;
    psl::Psl::find(&psl::List, host.rsplit('.').map(str::as_bytes)).typ?;
    let domain = psl::domain_str(host)?;
    let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
    if normalized == suffix.trim_end_matches('.').to_ascii_lowercase() || !normalized.contains('.')
    {
        return None;
    }
    Some(normalized)
}

pub fn is_subdomain_of(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

pub fn ensure_subdomain(host: &str, domain: &str) -> Result<(), DomainInputError> {
    if is_subdomain_of(host, domain) {
        Ok(())
    } else {
        Err(DomainInputError::NotSubdomain(domain.to_string()))
    }
}

pub fn normalize_notification_days(days: &[i64]) -> Vec<i64> {
    let mut out: Vec<i64> = days
        .iter()
        .copied()
        .filter(|day| ALLOWED_NOTIFICATION_DAYS.contains(day))
        .collect();
    out.sort_unstable_by(|a, b| b.cmp(a));
    out.dedup();
    if out.is_empty() {
        return crate::model::DEFAULT_NOTIFICATION_DAYS.to_vec();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_hosts() {
        assert_eq!(
            normalize_host("https://Example.COM/path").unwrap(),
            "example.com"
        );
        assert_eq!(normalize_host("example.com.").unwrap(), "example.com");
        assert_eq!(normalize_host("example.com:443").unwrap(), "example.com");
        assert_eq!(
            normalize_host("https://user:pass@example.com/x?y=1").unwrap(),
            "example.com"
        );
    }

    #[test]
    fn extracts_registrable_domain() {
        let parsed = parse_input("www.example.com").unwrap();
        assert_eq!(parsed.host, "www.example.com");
        assert_eq!(parsed.registrable, "example.com");
        assert!(!parsed.is_apex);

        let parsed = parse_input("example.com.tr").unwrap();
        assert_eq!(parsed.registrable, "example.com.tr");
        assert!(parsed.is_apex);

        let parsed = parse_input("a.b.example.co.uk").unwrap();
        assert_eq!(parsed.registrable, "example.co.uk");
    }

    #[test]
    fn supports_idn() {
        let parsed = parse_input("örnek.com").unwrap();
        assert!(parsed.host.starts_with("xn--"));
        assert_eq!(parsed.host, parsed.registrable);
    }

    #[test]
    fn rejects_invalid_inputs() {
        for value in [
            "",
            "localhost",
            "com",
            "127.0.0.1",
            "::1",
            "-bad.com",
            "bad-.com",
            "bad host.com",
            "example.com:abc",
        ] {
            assert!(
                normalize_host(value).is_err(),
                "{value} kabul edilmemeliydi"
            );
        }
        assert!(parse_input("example.zzzz").is_err());
        assert!(parse_input("example.123").is_err());
        assert!(parse_input("localhost").is_err());
    }

    #[test]
    fn checks_subdomain_relationship() {
        assert!(is_subdomain_of("api.example.com", "example.com"));
        assert!(is_subdomain_of("example.com", "example.com"));
        assert!(!is_subdomain_of("example.org", "example.com"));
        assert!(!is_subdomain_of("badexample.com", "example.com"));
    }

    #[test]
    fn normalizes_notification_days() {
        assert_eq!(normalize_notification_days(&[7, 1, 7, 90]), vec![90, 7, 1]);
        assert_eq!(normalize_notification_days(&[2, 4]), vec![7, 1]);
        assert_eq!(normalize_notification_days(&[]), vec![7, 1]);
    }
}
