use std::time::Duration;

use serde::Deserialize;

use crate::model::CheckError;
use crate::util;

pub struct RdapChecker {
    agent: ureq::Agent,
}

impl RdapChecker {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(10)))
            .user_agent("GeekDomainBot/0.1 (+domain-expiry-check)")
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }

    pub fn fetch_expiry(&self, domain: &str) -> Result<Option<i64>, CheckError> {
        let url = format!("https://rdap.org/domain/{domain}");
        let mut response = self
            .agent
            .get(&url)
            .header("Accept", "application/rdap+json")
            .call()
            .map_err(map_ureq_error)?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(1_000_000)
            .read_to_string()
            .map_err(|error| CheckError::Network(error.to_string()))?;

        match status {
            200 => parse_expiry(&body),
            404 => Err(CheckError::NotFound),
            429 => Err(CheckError::RateLimited),
            500..=599 => Err(CheckError::Network(format!("RDAP HTTP {status}"))),
            _ => Err(CheckError::Other(format!("RDAP HTTP {status}"))),
        }
    }
}

fn map_ureq_error(error: ureq::Error) -> CheckError {
    match error {
        ureq::Error::Timeout(_) => CheckError::Timeout("RDAP".to_string()),
        ureq::Error::HostNotFound => CheckError::Network("RDAP host bulunamadı".to_string()),
        other => CheckError::Network(other.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct RdapResponse {
    #[serde(default)]
    events: Vec<RdapEvent>,
}

#[derive(Debug, Deserialize)]
struct RdapEvent {
    #[serde(rename = "eventAction")]
    action: String,
    #[serde(rename = "eventDate")]
    date: String,
}

pub fn parse_expiry(body: &str) -> Result<Option<i64>, CheckError> {
    let response: RdapResponse =
        serde_json::from_str(body).map_err(|error| CheckError::Parse(error.to_string()))?;
    for event in response.events {
        if (event.action.eq_ignore_ascii_case("expiration")
            || event.action.eq_ignore_ascii_case("expiry"))
            && let Some(timestamp) = util::parse_flexible_date(&event.date)
        {
            return Ok(Some(timestamp));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_expiration_event() {
        let body = r#"{
            "objectClassName": "domain",
            "events": [
                {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}
            ]
        }"#;
        assert_eq!(parse_expiry(body).unwrap(), Some(1_818_129_600));
    }

    #[test]
    fn handles_missing_expiration() {
        let body =
            r#"{"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"}]}"#;
        assert_eq!(parse_expiry(body).unwrap(), None);
    }

    #[test]
    fn handles_invalid_json() {
        assert!(matches!(parse_expiry("{"), Err(CheckError::Parse(_))));
    }

    #[test]
    fn handles_expiry_alias() {
        let body = r#"{"events":[{"eventAction":"expiry","eventDate":"2027-08-13"}]}"#;
        assert!(parse_expiry(body).unwrap().is_some());
    }

    #[test]
    #[ignore = "canlı ağ"]
    fn live_example_com_has_expiry() {
        let expiry = RdapChecker::new().fetch_expiry("example.com").unwrap();
        assert!(expiry.is_some());
    }
}
