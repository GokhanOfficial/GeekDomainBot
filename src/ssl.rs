use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use x509_parser::prelude::*;

use crate::model::{CheckError, CheckOutcome};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(12);

pub struct SslChecker {
    config: Arc<ClientConfig>,
}

impl SslChecker {
    pub fn new() -> Result<Self, CheckError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| CheckError::Other(format!("TLS yapılandırması: {error}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    pub fn check(&self, host: &str) -> Result<CheckOutcome, CheckError> {
        let addresses = resolve_public(host)?;
        let deadline = Instant::now() + TOTAL_TIMEOUT;
        let mut last_error = None;

        for address in addresses {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_error = Some(CheckError::Timeout("SSL toplam süresi".to_string()));
                break;
            }
            match self.check_address(host, address, remaining) {
                Ok(outcome) => return Ok(outcome),
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error
            .unwrap_or_else(|| CheckError::Network(format!("SSL bağlantısı kurulamadı: {host}"))))
    }

    fn check_address(
        &self,
        host: &str,
        address: SocketAddr,
        remaining: Duration,
    ) -> Result<CheckOutcome, CheckError> {
        let connect_timeout = CONNECT_TIMEOUT.min(remaining);
        let tcp = TcpStream::connect_timeout(&address, connect_timeout).map_err(map_io_error)?;
        let io_timeout = HANDSHAKE_TIMEOUT.min(remaining);
        let _ = tcp.set_read_timeout(Some(io_timeout));
        let _ = tcp.set_write_timeout(Some(io_timeout));

        let server_name = ServerName::try_from(host.to_string())
            .map_err(|error| CheckError::Parse(format!("SNI: {error}")))?;
        let connection = ClientConnection::new(self.config.clone(), server_name)
            .map_err(|error| CheckError::Other(format!("TLS istemcisi: {error}")))?;
        let mut stream = StreamOwned::new(connection, tcp);
        let deadline = Instant::now() + io_timeout;

        while stream.conn.is_handshaking() {
            if Instant::now() >= deadline {
                return Err(CheckError::Timeout("TLS el sıkışması".to_string()));
            }
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(map_io_error)?;
        }

        let certificates = stream
            .conn
            .peer_certificates()
            .ok_or_else(|| CheckError::Parse("sertifika gönderilmedi".to_string()))?;
        let leaf = certificates
            .first()
            .ok_or_else(|| CheckError::Parse("sertifika zinciri boş".to_string()))?;
        cert_expiry_and_coverage(leaf.as_ref(), host)
    }
}

pub fn resolve_public(host: &str) -> Result<Vec<SocketAddr>, CheckError> {
    let resolved = (host, 443)
        .to_socket_addrs()
        .map_err(|error| CheckError::Network(format!("DNS: {error}")))?;
    let mut public = Vec::new();
    for address in resolved {
        if is_public_ip(address.ip()) {
            public.push(address);
        }
    }
    if public.is_empty() {
        return Err(CheckError::Blocked(
            "host yalnızca özel veya yerel IP adreslerine çözümleniyor".to_string(),
        ));
    }
    public.truncate(8);
    Ok(public)
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || is_documentation_v6(ip)
                || is_tunnel_broker_v6(ip)
                || is_ipv4_compatible(ip)
                || is_site_local(ip))
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)))
}

fn is_site_local(ip: std::net::Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] & 0xffc0) == 0xfec0
}

fn is_documentation_v6(ip: std::net::Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
}

fn is_tunnel_broker_v6(ip: std::net::Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2002 || (segments[0] == 0x2001 && segments[1] == 0)
}

fn is_ipv4_compatible(ip: std::net::Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[..6].iter().all(|segment| *segment == 0)
}

fn map_io_error(error: std::io::Error) -> CheckError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            CheckError::Timeout(error.to_string())
        }
        _ => CheckError::Network(error.to_string()),
    }
}

pub fn cert_expiry_and_coverage(der: &[u8], host: &str) -> Result<CheckOutcome, CheckError> {
    let (_, certificate) = parse_x509_certificate(der)
        .map_err(|error| CheckError::Parse(format!("X.509: {error}")))?;
    let expires_at = certificate.validity().not_after.timestamp();

    let mut names = Vec::new();
    match certificate.subject_alternative_name() {
        Ok(Some(extension)) => {
            for name in &extension.value.general_names {
                if let GeneralName::DNSName(dns) = name {
                    names.push(dns.to_ascii_lowercase());
                }
            }
        }
        Ok(None) => {}
        Err(error) => return Err(CheckError::Parse(format!("SAN: {error}"))),
    }

    if names.is_empty() {
        for common_name in certificate.subject().iter_common_name() {
            if let Ok(value) = common_name.as_str() {
                names.push(value.to_ascii_lowercase());
            }
        }
    }

    let covers_host = if names.is_empty() {
        None
    } else {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        Some(names.iter().any(|pattern| dns_name_matches(pattern, &host)))
    };

    Ok(CheckOutcome {
        expires_at: Some(expires_at),
        covers_host,
    })
}

pub fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    if pattern == host {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    if suffix.contains('*') || host.contains('*') || !suffix.contains('.') {
        return false;
    }
    let host_labels = host.split('.').count();
    let suffix_labels = suffix.split('.').count();
    host_labels == suffix_labels + 1 && host.ends_with(&format!(".{suffix}"))
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate(names: Vec<String>, not_after: (i32, u8, u8)) -> Vec<u8> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn parses_expiry_and_wildcard_coverage() {
        let der = certificate(
            vec!["example.com".to_string(), "*.example.com".to_string()],
            (2030, 1, 1),
        );
        let outcome = cert_expiry_and_coverage(&der, "api.example.com").unwrap();
        assert_eq!(outcome.expires_at, Some(1_893_456_000));
        assert_eq!(outcome.covers_host, Some(true));

        let outcome = cert_expiry_and_coverage(&der, "example.com").unwrap();
        assert_eq!(outcome.covers_host, Some(true));

        let outcome = cert_expiry_and_coverage(&der, "a.b.example.com").unwrap();
        assert_eq!(outcome.covers_host, Some(false));

        let outcome = cert_expiry_and_coverage(&der, "example.org").unwrap();
        assert_eq!(outcome.covers_host, Some(false));
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        assert!(dns_name_matches("*.example.com", "api.example.com"));
        assert!(!dns_name_matches("*.example.com", "example.com"));
        assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_name_matches("*.example.com", "badexample.com"));
        assert!(dns_name_matches("EXAMPLE.com.", "example.COM"));
        assert!(!dns_name_matches("*.com", "example.com"));
    }

    #[test]
    fn rejects_non_public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "100.64.0.1",
            "240.0.0.1",
            "198.18.0.1",
            "192.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "::127.0.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip} reddedilmeliydi");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip} kabul edilmeliydi");
        }
    }

    #[test]
    fn parses_certificate_without_san() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.subject_alt_names.clear();
        params.not_after = rcgen::date_time_ymd(2031, 6, 15);
        let der = params.self_signed(&key).unwrap().der().to_vec();
        let outcome = cert_expiry_and_coverage(&der, "example.com").unwrap();
        assert!(outcome.expires_at.is_some());
    }

    #[test]
    #[ignore = "canlı ağ"]
    fn live_example_com_ssl_has_expiry() {
        let outcome = SslChecker::new().unwrap().check("example.com").unwrap();
        assert!(outcome.expires_at.is_some());
        assert_eq!(outcome.covers_host, Some(true));
    }
}
