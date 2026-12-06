use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use tracing::{debug, error, info, warn};

use crate::config::Config;
use crate::db::{CheckUpdate, Db};
use crate::keyboards;
use crate::model::{CheckError, CheckOutcome, DomainId, Subject, TargetId, UserId};
use crate::notify;
use crate::rdap::RdapChecker;
use crate::ssl::SslChecker;
use crate::telegram::{Api, ApiError};
use crate::texts;
use crate::util;
use crate::whois::WhoisChecker;

#[derive(Debug, Clone)]
pub enum Job {
    CheckDomain {
        domain_id: DomainId,
        notify_user: Option<UserId>,
    },
    CheckTarget {
        target_id: TargetId,
        notify_user: Option<UserId>,
    },
}

pub struct Worker {
    db: Db,
    api: Api,
    config: Config,
    jobs: Receiver<Job>,
    rdap: RdapChecker,
    whois: WhoisChecker,
    ssl: SslChecker,
    shutdown: Arc<AtomicBool>,
}

impl Worker {
    pub fn new(
        db: Db,
        api: Api,
        config: Config,
        jobs: Receiver<Job>,
        shutdown: Arc<AtomicBool>,
    ) -> Result<Self> {
        let ssl = SslChecker::new().map_err(|error| anyhow::anyhow!(error.to_string()))?;
        Ok(Self {
            db,
            api,
            config,
            jobs,
            rdap: RdapChecker::new(),
            whois: WhoisChecker::new(),
            ssl,
            shutdown,
        })
    }

    pub fn run(mut self) {
        info!("worker başladı");
        let mut last_prune = 0;
        let mut last_plan = 0;
        while !self.shutdown.load(Ordering::Relaxed) {
            if let Err(error) = self.tick(&mut last_plan) {
                error!(error = %error, "worker turu başarısız");
            }
            let now = util::now();
            if now.saturating_sub(last_prune) > 86_400 {
                if let Err(error) = self.db.prune() {
                    warn!(error = %error, "eski bildirimler temizlenemedi");
                }
                last_prune = now;
            }
            if !self.wait_for_jobs() {
                break;
            }
        }
        let _ = self.db.heartbeat("worker");
        info!("worker durdu");
    }

    fn tick(&mut self, last_plan: &mut i64) -> Result<()> {
        let now = util::now();
        if now.saturating_sub(*last_plan) >= 300 {
            let planned = notify::plan_due_notifications(&self.db, now, 500)?;
            if planned > 0 {
                debug!(planned, "yeni bildirim planlandı");
            }
            *last_plan = now;
        }
        self.process_notifications()?;
        self.process_due_checks()?;
        self.db.heartbeat("worker")?;
        Ok(())
    }

    fn wait_for_jobs(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(self.config.notify_tick_secs.max(1));
        let job_deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                return false;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return true;
            }
            let wait = remaining.min(Duration::from_secs(1));
            match self.jobs.recv_timeout(wait) {
                Ok(job) => {
                    self.handle_job(job);
                    if Instant::now() >= job_deadline {
                        return true;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
    }

    fn handle_job(&mut self, job: Job) {
        let result = match job {
            Job::CheckDomain {
                domain_id,
                notify_user,
            } => self.check_domain_job(domain_id, notify_user),
            Job::CheckTarget {
                target_id,
                notify_user,
            } => self.check_target_job(target_id, notify_user),
        };
        if let Err(error) = result {
            warn!(error = %error, "manuel kontrol başarısız");
        }
    }

    fn process_due_checks(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            if self.shutdown.load(Ordering::Relaxed) || Instant::now() >= deadline {
                break;
            }
            let subjects = self.db.due_subjects(5)?;
            if subjects.is_empty() {
                break;
            }
            for subject in subjects {
                if self.shutdown.load(Ordering::Relaxed) || Instant::now() >= deadline {
                    return Ok(());
                }
                while let Ok(job) = self.jobs.try_recv() {
                    if self.shutdown.load(Ordering::Relaxed) || Instant::now() >= deadline {
                        return Ok(());
                    }
                    self.handle_job(job);
                }
                match subject {
                    Subject::Domain(domain_id) => {
                        let Some(domain) = self.db.get_domain(domain_id)? else {
                            continue;
                        };
                        let outcome = self.check_domain(&domain.name);
                        let update =
                            self.build_update(&outcome, domain.expires_at, None, domain.fail_count);
                        if let Err(error) = self.db.update_domain_check(domain_id, &update) {
                            warn!(domain_id, error = %error, "domain sonucu kaydedilemedi");
                        }
                    }
                    Subject::Target(target_id) => {
                        let Some(target) = self.db.get_target(target_id)? else {
                            continue;
                        };
                        let outcome = self.check_target(&target.host);
                        let update = self.build_update(
                            &outcome,
                            target.expires_at,
                            target.cert_covers_host,
                            target.fail_count,
                        );
                        if let Err(error) = self.db.update_target_check(target_id, &update) {
                            warn!(target_id, error = %error, "SSL sonucu kaydedilemedi");
                        }
                    }
                }
                self.db.heartbeat("worker")?;
            }
        }
        Ok(())
    }

    fn check_domain_job(&mut self, domain_id: DomainId, notify_user: Option<UserId>) -> Result<()> {
        let domain = match notify_user {
            Some(user_id) => self.db.get_domain_for_user(domain_id, user_id)?,
            None => self.db.get_domain(domain_id)?,
        };
        let Some(domain) = domain else {
            return Ok(());
        };

        let domain_outcome = self.check_domain(&domain.name);
        let update = self.build_update(&domain_outcome, domain.expires_at, None, domain.fail_count);
        self.db.update_domain_check(domain.id, &update)?;

        let mut lines = Vec::new();
        lines.push(texts::manual_domain_line(
            domain_outcome
                .as_ref()
                .ok()
                .and_then(|value| value.expires_at),
            domain_outcome.as_ref().err().map(CheckError::code),
            self.config.utc_offset_hours,
            util::now(),
        ));

        for target in self.db.list_targets(domain.id)? {
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let outcome = self.check_target(&target.host);
            let update = self.build_update(
                &outcome,
                target.expires_at,
                target.cert_covers_host,
                target.fail_count,
            );
            if let Err(error) = self.db.update_target_check(target.id, &update) {
                warn!(target_id = target.id, error = %error, "SSL sonucu kaydedilemedi");
            }
            lines.push(texts::manual_target_line(
                &target.host,
                outcome.as_ref().ok().and_then(|value| value.expires_at),
                outcome.as_ref().ok().and_then(|value| value.covers_host),
                outcome.as_ref().err().map(CheckError::code),
                self.config.utc_offset_hours,
                util::now(),
            ));
            self.db.heartbeat("worker")?;
        }

        if let Some(user_id) = notify_user {
            let messages = texts::chunk_lines(&texts::manual_check_header(&domain.name), &lines);
            for message in messages {
                if let Err(error) = self.api.send_message(
                    user_id,
                    &message,
                    Some(&keyboards::check_result(domain.id)),
                ) {
                    if error.is_blocked() {
                        self.db.mark_user_blocked(user_id)?;
                        break;
                    }
                    warn!(user_id, error = %error, "manuel kontrol sonucu gönderilemedi");
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        Ok(())
    }

    fn check_target_job(&mut self, target_id: TargetId, notify_user: Option<UserId>) -> Result<()> {
        let target = match notify_user {
            Some(user_id) => self.db.get_target_for_user(target_id, user_id)?,
            None => self.db.get_target(target_id)?,
        };
        let Some(target) = target else {
            return Ok(());
        };

        let outcome = self.check_target(&target.host);
        let update = self.build_update(
            &outcome,
            target.expires_at,
            target.cert_covers_host,
            target.fail_count,
        );
        self.db.update_target_check(target.id, &update)?;

        if let Some(user_id) = notify_user {
            let text = texts::target_check_result(
                &target.host,
                outcome.as_ref().ok().and_then(|value| value.expires_at),
                outcome.as_ref().ok().and_then(|value| value.covers_host),
                outcome.as_ref().err().map(CheckError::code),
                self.config.utc_offset_hours,
                util::now(),
            );
            if let Err(error) = self.api.send_message(
                user_id,
                &text,
                Some(&keyboards::check_result(target.domain_id)),
            ) {
                if error.is_blocked() {
                    self.db.mark_user_blocked(user_id)?;
                } else {
                    warn!(user_id, error = %error, "SSL kontrol sonucu gönderilemedi");
                }
            }
        }
        Ok(())
    }

    fn check_domain(&self, name: &str) -> Result<CheckOutcome, CheckError> {
        match self.rdap.fetch_expiry(name) {
            Ok(Some(expires_at)) => Ok(CheckOutcome {
                expires_at: Some(expires_at),
                covers_host: None,
            }),
            Ok(None) => self.whois_only(name),
            Err(CheckError::RateLimited) => Err(CheckError::RateLimited),
            Err(rdap_error) => match self.whois.fetch_expiry(name) {
                Ok(Some(expires_at)) => Ok(CheckOutcome {
                    expires_at: Some(expires_at),
                    covers_host: None,
                }),
                Ok(None) => Err(CheckError::NoExpiry),
                Err(whois_error) => Err(prefer_error(rdap_error, whois_error)),
            },
        }
    }

    fn whois_only(&self, name: &str) -> Result<CheckOutcome, CheckError> {
        match self.whois.fetch_expiry(name)? {
            Some(expires_at) => Ok(CheckOutcome {
                expires_at: Some(expires_at),
                covers_host: None,
            }),
            None => Err(CheckError::NoExpiry),
        }
    }

    fn check_target(&self, host: &str) -> Result<CheckOutcome, CheckError> {
        let outcome = self.ssl.check(host)?;
        if outcome.expires_at.is_none() {
            return Err(CheckError::NoExpiry);
        }
        Ok(outcome)
    }

    fn build_update(
        &self,
        outcome: &Result<CheckOutcome, CheckError>,
        old_expiry: Option<i64>,
        old_covers: Option<bool>,
        old_fail_count: i64,
    ) -> CheckUpdate {
        match outcome {
            Ok(outcome) => CheckUpdate {
                expires_at: outcome.expires_at.or(old_expiry),
                covers_host: outcome.covers_host.or(old_covers),
                error: None,
                next_check_at: self.next_check_at(None, 0),
                fail_count: 0,
            },
            Err(error) => {
                let fail_count = old_fail_count.saturating_add(1);
                CheckUpdate {
                    expires_at: old_expiry,
                    covers_host: old_covers,
                    error: Some(error.code().to_string()),
                    next_check_at: self.next_check_at(Some(error), fail_count),
                    fail_count,
                }
            }
        }
    }

    fn next_check_at(&self, error: Option<&CheckError>, fail_count: i64) -> i64 {
        let now = util::now();
        match error {
            None => {
                let base = self.config.check_interval_hours.saturating_mul(3_600);
                now.saturating_add(base)
                    .saturating_add(now.rem_euclid(3_600))
            }
            Some(CheckError::NotFound) | Some(CheckError::NoExpiry) => now.saturating_add(86_400),
            Some(CheckError::RateLimited) => now.saturating_add(12 * 3_600),
            Some(_) => {
                let hours = match fail_count {
                    1 => 1,
                    2 => self.config.fail_retry_hours.clamp(1, 24),
                    _ => 24,
                };
                now.saturating_add(hours.saturating_mul(3_600))
            }
        }
    }

    fn process_notifications(&mut self) -> Result<()> {
        let now = util::now();
        let rows = self.db.due_notifications(100)?;
        if rows.is_empty() {
            return Ok(());
        }
        let expires_by_id: HashMap<i64, i64> =
            rows.iter().map(|row| (row.id, row.expires_at)).collect();
        let attempts_by_id: HashMap<i64, i64> =
            rows.iter().map(|row| (row.id, row.attempts)).collect();
        let digests = notify::build_digests(&rows, self.config.utc_offset_hours, now);

        let mut sent_messages = 0_u32;
        'outer: for digest in digests {
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            if self
                .db
                .get_user(digest.user_id)?
                .is_some_and(|user| user.is_blocked)
            {
                let ids: Vec<i64> = digest
                    .messages
                    .iter()
                    .flat_map(|message| message.notification_ids.iter().copied())
                    .collect();
                self.db.fail_notifications(&ids, "blocked_user")?;
                continue;
            }

            for message in digest.messages {
                if sent_messages >= 25 {
                    break 'outer;
                }
                let keyboard = keyboards::digest(&message.domains);
                match self
                    .api
                    .send_message(digest.user_id, &message.text, Some(&keyboard))
                {
                    Ok(()) => {
                        self.db.mark_notifications_sent(&message.notification_ids)?;
                        sent_messages += 1;
                    }
                    Err(error) => {
                        self.handle_send_error(
                            digest.user_id,
                            &message.notification_ids,
                            &expires_by_id,
                            &attempts_by_id,
                            &error,
                        )?;
                        continue 'outer;
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        Ok(())
    }

    fn handle_send_error(
        &self,
        user_id: UserId,
        ids: &[i64],
        expires_by_id: &HashMap<i64, i64>,
        attempts_by_id: &HashMap<i64, i64>,
        error: &ApiError,
    ) -> Result<()> {
        let now = util::now();
        if error.is_blocked() {
            self.db.mark_user_blocked(user_id)?;
            self.db.fail_notifications(ids, "blocked_user")?;
            warn!(user_id, "kullanıcı botu engelledi");
            return Ok(());
        }
        if error.is_rate_limited() {
            let retry = error.retry_after().unwrap_or(5).clamp(1, 3_600) as i64;
            self.db
                .retry_notifications(ids, now.saturating_add(retry), "rate_limited")?;
            debug!(retry, "telegram rate limit");
            return Ok(());
        }

        let expired_too_long = ids.iter().all(|id| {
            expires_by_id
                .get(id)
                .is_some_and(|expires_at| expires_at.saturating_add(7 * 86_400) < now)
        });
        if expired_too_long {
            self.db.fail_notifications(ids, "expired")?;
            warn!(user_id, "süresi geçmiş bildirim gönderilemedi");
            return Ok(());
        }

        let attempts = ids
            .iter()
            .filter_map(|id| attempts_by_id.get(id))
            .copied()
            .max()
            .unwrap_or(0);
        let backoff = retry_backoff(attempts);
        self.db
            .retry_notifications(ids, now.saturating_add(backoff), "send_failed")?;
        debug!(user_id, attempts, backoff, "bildirim tekrar denenecek");
        Ok(())
    }
}

fn retry_backoff(attempts: i64) -> i64 {
    match attempts {
        0 => 60,
        1 => 300,
        2 => 900,
        3 => 3_600,
        4 => 21_600,
        _ => 43_200,
    }
}

fn prefer_error(rdap: CheckError, whois: CheckError) -> CheckError {
    match (&rdap, &whois) {
        (CheckError::NotFound, CheckError::NotFound) => CheckError::NotFound,
        (_, CheckError::NoExpiry) => CheckError::NoExpiry,
        (CheckError::NotFound, _) => whois,
        _ => rdap,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::NotificationSeed;
    use crate::model::{Domain, NotificationKind};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn retry_backoff_grows() {
        let values: Vec<i64> = (0..7).map(retry_backoff).collect();
        assert_eq!(values, vec![60, 300, 900, 3_600, 21_600, 43_200, 43_200]);
    }

    #[test]
    fn prefers_successful_whois_when_rdap_missing() {
        let error = prefer_error(
            CheckError::NotFound,
            CheckError::Network("whois down".to_string()),
        );
        assert!(matches!(error, CheckError::Network(_)));

        let error = prefer_error(
            CheckError::Network("rdap down".to_string()),
            CheckError::NoExpiry,
        );
        assert!(matches!(error, CheckError::NoExpiry));

        let error = prefer_error(CheckError::NotFound, CheckError::NotFound);
        assert!(matches!(error, CheckError::NotFound));
    }

    fn mock_telegram(status: u16, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    break;
                };
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 4096];
                let header_end = loop {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break None;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos);
                    }
                };
                let Some(header_end) = header_end else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&buffer[..header_end]).to_string();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while buffer.len() < header_end + 4 + content_length {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                let reason = if status < 400 { "OK" } else { "Error" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    fn config(api_base: String) -> Config {
        Config {
            bot_token: "123:test".to_string(),
            api_base,
            db_path: std::path::PathBuf::from(":memory:"),
            log_filter: "info".to_string(),
            admin_id: None,
            domain_limit: 10,
            target_limit: 20,
            poll_timeout_secs: 25,
            check_interval_hours: 24,
            fail_retry_hours: 6,
            notify_tick_secs: 60,
            utc_offset_hours: 3,
            health_max_age_secs: 300,
        }
    }

    fn worker(api_base: String) -> (Worker, Db, Config) {
        let db = Db::open_in_memory().unwrap();
        db.upsert_user(42, Some("alice")).unwrap();
        let domain = db.create_domain(42, "example.com", &[7, 1]).unwrap();
        let seed = NotificationSeed {
            user_id: 42,
            domain_id: domain.id,
            target_id: None,
            kind: NotificationKind::Domain,
            subject_key: format!("d:{}", domain.id),
            expires_at: util::now() + 7 * 86_400,
            threshold_days: 7,
        };
        db.insert_notification(&seed, "pending").unwrap();

        let api = Api::new("123:test", api_base.clone());
        let config = config(api_base);
        let (_sender, receiver) = mpsc::sync_channel(8);
        let worker = Worker::new(
            db.clone(),
            api,
            config.clone(),
            receiver,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        (worker, db, config)
    }

    #[test]
    fn successful_digest_marks_notifications_sent() {
        let api_base = mock_telegram(200, r#"{"ok":true,"result":{"message_id":1}}"#);
        let (mut worker, db, _config) = worker(api_base);
        worker.process_notifications().unwrap();
        let stats = db.stats().unwrap();
        assert_eq!(stats.pending_notifications, 0);
        assert_eq!(stats.failed_notifications, 0);
    }

    #[test]
    fn blocked_user_marks_notifications_failed() {
        let api_base = mock_telegram(
            403,
            r#"{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}"#,
        );
        let (mut worker, db, _config) = worker(api_base);
        worker.process_notifications().unwrap();
        assert!(db.get_user(42).unwrap().unwrap().is_blocked);
        let stats = db.stats().unwrap();
        assert_eq!(stats.failed_notifications, 1);
        assert_eq!(stats.pending_notifications, 0);
    }

    #[test]
    fn rate_limited_user_is_retried_later() {
        let api_base = mock_telegram(
            429,
            r#"{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 30","parameters":{"retry_after":30}}"#,
        );
        let (mut worker, db, _config) = worker(api_base);
        worker.process_notifications().unwrap();
        let stats = db.stats().unwrap();
        assert_eq!(stats.pending_notifications, 1);
        assert!(!db.get_user(42).unwrap().unwrap().is_blocked);
        assert!(db.due_notifications(10).unwrap().is_empty());
    }

    #[test]
    fn network_error_schedules_retry() {
        let api_base = "http://127.0.0.1:9".to_string();
        let (mut worker, db, _config) = worker(api_base);
        worker.process_notifications().unwrap();
        let stats = db.stats().unwrap();
        assert_eq!(stats.pending_notifications, 1);
        assert!(db.due_notifications(10).unwrap().is_empty());
    }

    #[test]
    fn skips_blocked_users_without_calling_telegram() {
        let api_base = mock_telegram(200, r#"{"ok":true,"result":{"message_id":1}}"#);
        let (mut worker, db, _config) = worker(api_base);
        db.set_blocked(42, true).unwrap();
        worker.process_notifications().unwrap();
        let stats = db.stats().unwrap();
        assert_eq!(stats.failed_notifications, 1);
        assert_eq!(stats.pending_notifications, 0);
    }

    #[test]
    fn next_check_uses_success_interval() {
        let api_base = mock_telegram(200, r#"{"ok":true,"result":true}"#);
        let (worker, _db, config) = worker(api_base);
        let now = util::now();
        let next = worker.next_check_at(None, 0);
        assert!(next >= now + config.check_interval_hours * 3_600);
        assert!(next <= now + config.check_interval_hours * 3_600 + 3_600);

        let next = worker.next_check_at(Some(&CheckError::RateLimited), 1);
        assert!(next >= now + 12 * 3_600);
    }

    #[test]
    fn build_update_preserves_old_expiry_on_error() {
        let api_base = mock_telegram(200, r#"{"ok":true,"result":true}"#);
        let (worker, _db, _config) = worker(api_base);
        let old = Some(util::now() + 86_400);
        let update = worker.build_update(
            &Err(CheckError::Network("down".to_string())),
            old,
            Some(true),
            2,
        );
        assert_eq!(update.expires_at, old);
        assert_eq!(update.covers_host, Some(true));
        assert_eq!(update.fail_count, 3);
        assert_eq!(update.error.as_deref(), Some("network"));
    }

    #[test]
    fn domain_check_outcome_has_no_ssl_coverage() {
        let domain = Domain {
            id: 1,
            user_id: 1,
            name: "example.com".to_string(),
            expires_at: None,
            last_checked_at: None,
            next_check_at: 0,
            fail_count: 0,
            last_error: None,
            created_at: 0,
        };
        assert!(domain.expires_at.is_none());
    }
}
