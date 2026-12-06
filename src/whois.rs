use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use crate::model::CheckError;
use crate::util;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;

const EXPIRY_KEYS: &[&str] = &[
    "registry expiry date",
    "registrar registration expiration date",
    "expiration date",
    "expiry date",
    "expiration time",
    "expires on",
    "expires",
    "paid-till",
    "renewal date",
    "record expires on",
    "domain expiration date",
];

pub struct WhoisChecker {
    servers: Mutex<HashMap<String, String>>,
    connect_timeout: Duration,
    read_timeout: Duration,
}

impl WhoisChecker {
    pub fn new() -> Self {
        Self {
            servers: Mutex::new(HashMap::new()),
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(8),
        }
    }

    pub fn fetch_expiry(&self, domain: &str) -> Result<Option<i64>, CheckError> {
        let tld = domain
            .rsplit('.')
            .next()
            .filter(|value| !value.is_empty())
            .ok_or(CheckError::NoExpiry)?
            .to_string();
        let server = match self.servers.lock() {
            Ok(cache) => cache.get(&tld).cloned(),
            Err(poisoned) => poisoned.into_inner().get(&tld).cloned(),
        };
        let server = match server {
            Some(server) => server,
            None => {
                let server = self.iana_server(&tld)?;
                match self.servers.lock() {
                    Ok(mut cache) => {
                        cache.insert(tld, server.clone());
                    }
                    Err(poisoned) => {
                        poisoned.into_inner().insert(tld, server.clone());
                    }
                }
                server
            }
        };

        let response = self.query_raw(&server, domain)?;
        let lower = response.to_ascii_lowercase();
        if lower.contains("limit exceeded")
            || lower.contains("query rate")
            || lower.contains("too many requests")
            || lower.contains("try again later")
        {
            return Err(CheckError::RateLimited);
        }
        if lower.contains("no match for")
            || lower.contains("not found")
            || lower.contains("no entries found")
            || lower.contains("no data found")
            || lower.contains("domain not found")
            || lower.contains("no object found")
        {
            return Err(CheckError::NotFound);
        }

        Ok(parse_expiry(&response))
    }

    fn iana_server(&self, tld: &str) -> Result<String, CheckError> {
        let response = self.query_raw("whois.iana.org", tld)?;
        for line in response.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("whois") {
                let server = value
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if is_valid_server(&server) {
                    return Ok(server);
                }
            }
        }
        Err(CheckError::NoExpiry)
    }

    fn query_raw(&self, server: &str, query: &str) -> Result<String, CheckError> {
        let addresses = (server, 43)
            .to_socket_addrs()
            .map_err(|error| CheckError::Network(error.to_string()))?;
        let mut last_error = String::new();
        for address in addresses {
            let mut stream = match TcpStream::connect_timeout(&address, self.connect_timeout) {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = error.to_string();
                    continue;
                }
            };
            let _ = stream.set_read_timeout(Some(self.read_timeout));
            let _ = stream.set_write_timeout(Some(self.read_timeout));
            if let Err(error) = stream.write_all(format!("{query}\r\n").as_bytes()) {
                last_error = error.to_string();
                continue;
            }
            if let Err(error) = stream.flush() {
                last_error = error.to_string();
                continue;
            }

            let mut bytes = Vec::new();
            let mut buffer = [0_u8; 8192];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        bytes.extend_from_slice(&buffer[..read]);
                        if bytes.len() >= MAX_RESPONSE_BYTES {
                            break;
                        }
                    }
                    Err(error)
                        if error.kind() == ErrorKind::WouldBlock
                            || error.kind() == ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(error) => {
                        last_error = error.to_string();
                        break;
                    }
                }
            }
            if !bytes.is_empty() {
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
        }

        if last_error.is_empty() {
            Err(CheckError::Network(format!(
                "WHOIS sunucusuna bağlanılamadı: {server}"
            )))
        } else {
            Err(CheckError::Network(last_error))
        }
    }
}

fn is_valid_server(server: &str) -> bool {
    !server.is_empty()
        && server.len() <= 253
        && server.contains('.')
        && !server.starts_with('.')
        && !server.ends_with('.')
        && server
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn normalize_key(key: &str) -> String {
    key.trim()
        .trim_end_matches('.')
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_expiry(response: &str) -> Option<i64> {
    let mut best: Option<(usize, i64)> = None;
    for line in response.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = normalize_key(key);
        let Some(priority) = EXPIRY_KEYS.iter().position(|candidate| *candidate == key) else {
            continue;
        };
        let Some(timestamp) = util::parse_flexible_date(value.trim()) else {
            continue;
        };
        if best.is_none_or(|(best_priority, _)| priority < best_priority) {
            best = Some((priority, timestamp));
        }
    }
    best.map(|(_, timestamp)| timestamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verisign_response() {
        let response = r#"
   Domain Name: EXAMPLE.COM
   Registry Expiry Date: 2027-08-13T04:00:00Z
   Registrar Registration Expiration Date: 2027-08-14T04:00:00Z
"#;
        assert_eq!(parse_expiry(response), Some(1_818_129_600));
    }

    #[test]
    fn parses_trabis_response() {
        let response = r#"
** Domain Name: example.com.tr
** Additional Info:
Created on..............: 2022-Sep-14.
Expires on..............: 2028-Sep-13.
"#;
        assert!(parse_expiry(response).is_some());
    }

    #[test]
    fn parses_uk_response() {
        let response = "Expiry date: 13-Aug-2027\n";
        assert!(parse_expiry(response).is_some());
    }

    #[test]
    fn parses_paid_till() {
        let response = "paid-till: 2027-08-13\n";
        assert!(parse_expiry(response).is_some());
    }

    #[test]
    fn returns_none_without_expiry() {
        assert_eq!(parse_expiry("Domain Name: EXAMPLE.COM\n"), None);
    }

    #[test]
    fn normalizes_dotted_keys() {
        assert_eq!(normalize_key("Expires on.............."), "expires on");
        assert_eq!(
            normalize_key("Registry Expiry Date"),
            "registry expiry date"
        );
    }

    #[test]
    fn validates_whois_server_names() {
        assert!(is_valid_server("whois.verisign-grs.com"));
        assert!(is_valid_server("whois.trabis.gov.tr"));
        assert!(!is_valid_server("http://whois.example.com"));
        assert!(!is_valid_server("localhost"));
    }

    #[test]
    #[ignore = "canlı ağ"]
    fn live_tr_whois_has_expiry() {
        let expiry = WhoisChecker::new().fetch_expiry("example.com.tr").unwrap();
        assert!(expiry.is_some());
    }
}
