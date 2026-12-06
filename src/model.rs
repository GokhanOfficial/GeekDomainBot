use thiserror::Error;

pub type UserId = i64;
pub type DomainId = i64;
pub type TargetId = i64;

pub const ALLOWED_NOTIFICATION_DAYS: [i64; 6] = [1, 3, 7, 14, 30, 90];
pub const DEFAULT_NOTIFICATION_DAYS: [i64; 2] = [7, 1];

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct User {
    pub id: UserId,
    pub username: Option<String>,
    pub is_blocked: bool,
    pub created_at: i64,
    pub last_seen_at: i64,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Domain {
    pub id: DomainId,
    pub user_id: UserId,
    pub name: String,
    pub expires_at: Option<i64>,
    pub last_checked_at: Option<i64>,
    pub next_check_at: i64,
    pub fail_count: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Target {
    pub id: TargetId,
    pub domain_id: DomainId,
    pub host: String,
    pub expires_at: Option<i64>,
    pub last_checked_at: Option<i64>,
    pub next_check_at: i64,
    pub fail_count: i64,
    pub last_error: Option<String>,
    pub cert_covers_host: Option<bool>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct DomainListItem {
    pub domain: Domain,
    pub target_count: i64,
}

#[derive(Debug, Clone)]
pub struct DomainDetail {
    pub domain: Domain,
    pub targets: Vec<Target>,
    pub notification_days: Vec<i64>,
}

#[derive(Debug, Clone)]
pub struct AddDomainResult {
    pub domain: Domain,
    pub created_domain: bool,
    pub added_targets: Vec<Target>,
    pub existing_targets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AddTargetResult {
    pub target: Target,
    pub created: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingActionKind {
    AddDomain,
    AddTarget,
}

impl PendingActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AddDomain => "add_domain",
            Self::AddTarget => "add_target",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "add_domain" => Some(Self::AddDomain),
            "add_target" => Some(Self::AddTarget),
            _ => None,
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct PendingAction {
    pub user_id: UserId,
    pub action: PendingActionKind,
    pub domain_id: Option<DomainId>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    Domain(DomainId),
    Target(TargetId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationKind {
    Domain,
    Ssl,
}

impl NotificationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ssl => "ssl",
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "domain" => Some(Self::Domain),
            "ssl" => Some(Self::Ssl),
            _ => None,
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct NotificationRow {
    pub id: i64,
    pub user_id: UserId,
    pub domain_id: DomainId,
    pub target_id: Option<TargetId>,
    pub kind: NotificationKind,
    pub subject_key: String,
    pub expires_at: i64,
    pub threshold_days: i64,
    pub attempts: i64,
    pub domain_name: String,
    pub target_host: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub expires_at: Option<i64>,
    pub covers_host: Option<bool>,
}

#[derive(Debug, Clone, Error)]
pub enum CheckError {
    #[error("domain not found")]
    NotFound,
    #[error("expiry date not found")]
    NoExpiry,
    #[error("rate limited")]
    RateLimited,
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("blocked: {0}")]
    Blocked(String),
    #[error("check failed: {0}")]
    Other(String),
}

impl CheckError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::NoExpiry => "no_expiry",
            Self::RateLimited => "rate_limited",
            Self::Timeout(_) => "timeout",
            Self::Network(_) => "network",
            Self::Parse(_) => "parse",
            Self::Blocked(_) => "blocked",
            Self::Other(_) => "other",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub users: i64,
    pub blocked_users: i64,
    pub domains: i64,
    pub targets: i64,
    pub pending_notifications: i64,
    pub failed_notifications: i64,
}
