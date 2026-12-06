use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::model::{
    AddDomainResult, AddTargetResult, Domain, DomainDetail, DomainId, DomainListItem,
    NotificationKind, NotificationRow, PendingAction, PendingActionKind, Stats, Subject, Target,
    TargetId, User, UserId,
};
use crate::util;

const PRAGMAS: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA cache_size = -2048;
PRAGMA mmap_size = 0;
PRAGMA wal_autocheckpoint = 1000;
"#;

const SCHEMA: &str = r#"
CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    username        TEXT,
    is_blocked      INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL
);

CREATE TABLE domains (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    expires_at      INTEGER,
    last_checked_at INTEGER,
    next_check_at   INTEGER NOT NULL,
    fail_count      INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    created_at      INTEGER NOT NULL,
    UNIQUE(user_id, name)
);
CREATE INDEX idx_domains_due ON domains(next_check_at);

CREATE TABLE targets (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id       INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    host            TEXT NOT NULL,
    expires_at      INTEGER,
    last_checked_at INTEGER,
    next_check_at   INTEGER NOT NULL,
    fail_count      INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    cert_covers_host INTEGER,
    created_at      INTEGER NOT NULL,
    UNIQUE(domain_id, host)
);
CREATE INDEX idx_targets_due ON targets(next_check_at);

CREATE TABLE notification_days (
    domain_id       INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    days            INTEGER NOT NULL,
    PRIMARY KEY(domain_id, days)
);

CREATE TABLE notifications (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_id       INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    target_id       INTEGER REFERENCES targets(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    subject_key     TEXT NOT NULL,
    expires_at      INTEGER NOT NULL,
    threshold_days  INTEGER NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_error      TEXT,
    created_at      INTEGER NOT NULL,
    sent_at         INTEGER,
    UNIQUE(subject_key, expires_at, threshold_days)
);
CREATE INDEX idx_notifications_due ON notifications(status, next_attempt_at);

CREATE TABLE pending_actions (
    user_id         INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    action          TEXT NOT NULL,
    domain_id       INTEGER REFERENCES domains(id) ON DELETE CASCADE,
    expires_at      INTEGER NOT NULL
);

CREATE TABLE meta (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL
);
"#;

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct CheckUpdate {
    pub expires_at: Option<i64>,
    pub covers_host: Option<bool>,
    pub error: Option<String>,
    pub next_check_at: i64,
    pub fail_count: i64,
}

#[derive(Debug, Clone)]
pub struct NotificationSeed {
    pub user_id: UserId,
    pub domain_id: DomainId,
    pub target_id: Option<TargetId>,
    pub kind: NotificationKind,
    pub subject_key: String,
    pub expires_at: i64,
    pub threshold_days: i64,
}

impl Db {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("veri dizini oluşturulamadı: {}", parent.display()))?;
        }
        let conn = Connection::open(&path)
            .with_context(|| format!("SQLite açılamadı: {}", path.display()))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("bellek içi SQLite açılamadı")?;
        Self::init(conn)
    }

    fn init(mut conn: Connection) -> Result<Self> {
        conn.execute_batch(PRAGMAS)?;
        migrate(&mut conn)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.ensure_meta_defaults()?;
        Ok(db)
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn ensure_meta_defaults(&self) -> Result<()> {
        let now = util::now();
        let conn = self.lock();
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('last_update_id', '0')",
            [],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('processing_update_id', '0')",
            [],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('bot_heartbeat', ?1)",
            params![now.to_string()],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('worker_heartbeat', ?1)",
            params![now.to_string()],
        )?;
        Ok(())
    }

    pub fn checkpoint(&self) -> Result<()> {
        let conn = self.lock();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn upsert_user(&self, id: UserId, username: Option<&str>) -> Result<User> {
        let now = util::now();
        let conn = self.lock();
        conn.execute(
            "INSERT INTO users(id, username, is_blocked, created_at, last_seen_at)
             VALUES (?1, ?2, 0, ?3, ?3)
             ON CONFLICT(id) DO UPDATE SET
                 username = excluded.username,
                 last_seen_at = excluded.last_seen_at,
                 is_blocked = 0",
            params![id, username, now],
        )?;
        let user = conn.query_row(
            "SELECT id, username, is_blocked, created_at, last_seen_at FROM users WHERE id = ?1",
            params![id],
            row_to_user,
        )?;
        Ok(user)
    }

    pub fn get_user(&self, id: UserId) -> Result<Option<User>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, username, is_blocked, created_at, last_seen_at FROM users WHERE id = ?1",
            params![id],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_blocked(&self, id: UserId, blocked: bool) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE users SET is_blocked = ?2 WHERE id = ?1",
            params![id, i64::from(blocked)],
        )?;
        Ok(())
    }

    pub fn delete_user(&self, id: UserId) -> Result<bool> {
        let conn = self.lock();
        let changed = conn.execute("DELETE FROM users WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn count_domains(&self, user_id: UserId) -> Result<i64> {
        let conn = self.lock();
        let count = conn.query_row(
            "SELECT COUNT(*) FROM domains WHERE user_id = ?1",
            params![user_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    pub fn count_targets(&self, domain_id: DomainId) -> Result<i64> {
        let conn = self.lock();
        let count = conn.query_row(
            "SELECT COUNT(*) FROM targets WHERE domain_id = ?1",
            params![domain_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    #[cfg(test)]
    pub fn create_domain(&self, user_id: UserId, name: &str, days: &[i64]) -> Result<Domain> {
        let now = util::now();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO domains(user_id, name, next_check_at, created_at)
             VALUES (?1, ?2, ?3, ?3)",
            params![user_id, name, now],
        )?;
        let id = tx.last_insert_rowid();
        for day in days {
            tx.execute(
                "INSERT OR IGNORE INTO notification_days(domain_id, days) VALUES (?1, ?2)",
                params![id, day],
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.get_domain(id)?.context("domain oluşturulamadı")
    }

    pub fn add_domain_with_targets(
        &self,
        user_id: UserId,
        name: &str,
        hosts: &[String],
        days: &[i64],
    ) -> Result<AddDomainResult> {
        let now = util::now();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let existing = tx
            .query_row(
                "SELECT id FROM domains WHERE user_id = ?1 AND name = ?2",
                params![user_id, name],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;

        let (domain_id, created_domain) = match existing {
            Some(id) => (id, false),
            None => {
                tx.execute(
                    "INSERT INTO domains(user_id, name, next_check_at, created_at)
                     VALUES (?1, ?2, ?3, ?3)",
                    params![user_id, name, now],
                )?;
                let id = tx.last_insert_rowid();
                for day in days {
                    tx.execute(
                        "INSERT OR IGNORE INTO notification_days(domain_id, days) VALUES (?1, ?2)",
                        params![id, day],
                    )?;
                }
                (id, true)
            }
        };

        let mut added_ids = Vec::new();
        let mut existing_targets = Vec::new();
        for host in hosts {
            let target_id = tx
                .query_row(
                    "SELECT id FROM targets WHERE domain_id = ?1 AND host = ?2",
                    params![domain_id, host],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            match target_id {
                Some(_) => existing_targets.push(host.clone()),
                None => {
                    tx.execute(
                        "INSERT INTO targets(domain_id, host, next_check_at, created_at)
                         VALUES (?1, ?2, ?3, ?3)",
                        params![domain_id, host, now],
                    )?;
                    added_ids.push(tx.last_insert_rowid());
                }
            }
        }
        tx.commit()?;
        drop(conn);

        let domain = self
            .get_domain(domain_id)?
            .context("domain kaydı bulunamadı")?;
        let mut added_targets = Vec::new();
        for id in added_ids {
            if let Some(target) = self.get_target(id)? {
                added_targets.push(target);
            }
        }
        Ok(AddDomainResult {
            domain,
            created_domain,
            added_targets,
            existing_targets,
        })
    }

    pub fn get_domain(&self, id: DomainId) -> Result<Option<Domain>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, user_id, name, expires_at, last_checked_at, next_check_at,
                    fail_count, last_error, created_at
             FROM domains WHERE id = ?1",
            params![id],
            row_to_domain,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_domain_for_user(&self, id: DomainId, user_id: UserId) -> Result<Option<Domain>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, user_id, name, expires_at, last_checked_at, next_check_at,
                    fail_count, last_error, created_at
             FROM domains WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
            row_to_domain,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn find_domain(&self, user_id: UserId, name: &str) -> Result<Option<Domain>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, user_id, name, expires_at, last_checked_at, next_check_at,
                    fail_count, last_error, created_at
             FROM domains WHERE user_id = ?1 AND name = ?2",
            params![user_id, name],
            row_to_domain,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_domains(
        &self,
        user_id: UserId,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<DomainListItem>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT d.id, d.user_id, d.name, d.expires_at, d.last_checked_at, d.next_check_at,
                    d.fail_count, d.last_error, d.created_at,
                    (SELECT COUNT(*) FROM targets t WHERE t.domain_id = d.id)
             FROM domains d
             WHERE d.user_id = ?1
             ORDER BY (d.expires_at IS NULL) ASC, d.expires_at ASC, d.name ASC
             LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(params![user_id, limit, offset], |row| {
            Ok(DomainListItem {
                domain: row_to_domain(row)?,
                target_count: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_targets(&self, domain_id: DomainId) -> Result<Vec<Target>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, domain_id, host, expires_at, last_checked_at, next_check_at,
                    fail_count, last_error, cert_covers_host, created_at
             FROM targets
             WHERE domain_id = ?1
             ORDER BY (host = (SELECT name FROM domains WHERE id = ?1)) DESC, host ASC",
        )?;
        let rows = stmt.query_map(params![domain_id], row_to_target)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_target(&self, id: TargetId) -> Result<Option<Target>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, domain_id, host, expires_at, last_checked_at, next_check_at,
                    fail_count, last_error, cert_covers_host, created_at
             FROM targets WHERE id = ?1",
            params![id],
            row_to_target,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_target_for_user(&self, id: TargetId, user_id: UserId) -> Result<Option<Target>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT t.id, t.domain_id, t.host, t.expires_at, t.last_checked_at, t.next_check_at,
                    t.fail_count, t.last_error, t.cert_covers_host, t.created_at
             FROM targets t
             JOIN domains d ON d.id = t.domain_id
             WHERE t.id = ?1 AND d.user_id = ?2",
            params![id, user_id],
            row_to_target,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn add_target(&self, domain_id: DomainId, host: &str) -> Result<AddTargetResult> {
        let now = util::now();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let existing = tx
            .query_row(
                "SELECT id FROM targets WHERE domain_id = ?1 AND host = ?2",
                params![domain_id, host],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        let (id, created) = match existing {
            Some(id) => (id, false),
            None => {
                tx.execute(
                    "INSERT INTO targets(domain_id, host, next_check_at, created_at)
                     VALUES (?1, ?2, ?3, ?3)",
                    params![domain_id, host, now],
                )?;
                (tx.last_insert_rowid(), true)
            }
        };
        tx.commit()?;
        drop(conn);
        let target = self.get_target(id)?.context("SSL hedefi bulunamadı")?;
        Ok(AddTargetResult { target, created })
    }

    pub fn delete_target(
        &self,
        domain_id: DomainId,
        target_id: TargetId,
        user_id: UserId,
    ) -> Result<bool> {
        let conn = self.lock();
        let changed = conn.execute(
            "DELETE FROM targets
             WHERE id = ?1 AND domain_id = ?2
               AND domain_id IN (SELECT id FROM domains WHERE user_id = ?3)",
            params![target_id, domain_id, user_id],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_domain(&self, domain_id: DomainId, user_id: UserId) -> Result<bool> {
        let conn = self.lock();
        let changed = conn.execute(
            "DELETE FROM domains WHERE id = ?1 AND user_id = ?2",
            params![domain_id, user_id],
        )?;
        Ok(changed > 0)
    }

    pub fn get_domain_detail(
        &self,
        domain_id: DomainId,
        user_id: UserId,
    ) -> Result<Option<DomainDetail>> {
        let Some(domain) = self.get_domain_for_user(domain_id, user_id)? else {
            return Ok(None);
        };
        let targets = self.list_targets(domain_id)?;
        let notification_days = self.get_notification_days(domain_id)?;
        Ok(Some(DomainDetail {
            domain,
            targets,
            notification_days,
        }))
    }

    pub fn get_notification_days(&self, domain_id: DomainId) -> Result<Vec<i64>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT days FROM notification_days WHERE domain_id = ?1 ORDER BY days DESC",
        )?;
        let rows = stmt.query_map(params![domain_id], |row| row.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        if out.is_empty() {
            return Ok(crate::model::DEFAULT_NOTIFICATION_DAYS.to_vec());
        }
        Ok(out)
    }

    pub fn set_notification_days(&self, domain_id: DomainId, days: &[i64]) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM notification_days WHERE domain_id = ?1",
            params![domain_id],
        )?;
        for day in days {
            tx.execute(
                "INSERT OR IGNORE INTO notification_days(domain_id, days) VALUES (?1, ?2)",
                params![domain_id, day],
            )?;
        }
        for day in crate::model::ALLOWED_NOTIFICATION_DAYS {
            if !days.contains(&day) {
                tx.execute(
                    "DELETE FROM notifications
                     WHERE domain_id = ?1 AND status = 'pending' AND threshold_days = ?2",
                    params![domain_id, day],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn expiring_domains(
        &self,
        after_id: DomainId,
        from: i64,
        to: i64,
        limit: i64,
    ) -> Result<Vec<Domain>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, name, expires_at, last_checked_at, next_check_at,
                    fail_count, last_error, created_at
             FROM domains
             WHERE id > ?1 AND expires_at IS NOT NULL AND expires_at BETWEEN ?2 AND ?3
             ORDER BY id ASC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(params![after_id, from, to, limit], row_to_domain)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn expiring_targets(
        &self,
        after_id: TargetId,
        from: i64,
        to: i64,
        limit: i64,
    ) -> Result<Vec<(Target, UserId)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT t.id, t.domain_id, t.host, t.expires_at, t.last_checked_at, t.next_check_at,
                    t.fail_count, t.last_error, t.cert_covers_host, t.created_at, d.user_id
             FROM targets t
             JOIN domains d ON d.id = t.domain_id
             WHERE t.id > ?1 AND t.expires_at IS NOT NULL AND t.expires_at BETWEEN ?2 AND ?3
             ORDER BY t.id ASC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(params![after_id, from, to, limit], |row| {
            Ok((row_to_target(row)?, row.get::<_, i64>(10)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn notification_threshold_map(&self, since: i64) -> Result<HashMap<String, HashSet<i64>>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT subject_key, expires_at, threshold_days FROM notifications WHERE expires_at >= ?1",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out: HashMap<String, HashSet<i64>> = HashMap::new();
        for row in rows {
            let (key, expires_at, day) = row?;
            out.entry(format!("{key}@{expires_at}"))
                .or_default()
                .insert(day);
        }
        Ok(out)
    }

    pub fn due_subjects(&self, limit: i64) -> Result<Vec<Subject>> {
        let now = util::now();
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT kind, id FROM (
                 SELECT 'domain' AS kind, id, next_check_at FROM domains WHERE next_check_at <= ?1
                 UNION ALL
                 SELECT 'target' AS kind, id, next_check_at FROM targets WHERE next_check_at <= ?1
             )
             ORDER BY next_check_at ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit], |row| {
            let kind: String = row.get(0)?;
            let id: i64 = row.get(1)?;
            Ok((kind, id))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (kind, id) = row?;
            match kind.as_str() {
                "domain" => out.push(Subject::Domain(id)),
                "target" => out.push(Subject::Target(id)),
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn update_domain_check(&self, id: DomainId, update: &CheckUpdate) -> Result<Option<i64>> {
        let now = util::now();
        let subject_key = format!("d:{id}");
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let old: Option<Option<i64>> = tx
            .query_row(
                "SELECT expires_at FROM domains WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        let old = old.flatten();
        let changed = tx.execute(
            "UPDATE domains
             SET expires_at = ?2, last_checked_at = ?3, next_check_at = ?4,
                 fail_count = ?5, last_error = ?6
             WHERE id = ?1",
            params![
                id,
                update.expires_at,
                now,
                update.next_check_at,
                update.fail_count,
                update.error
            ],
        )?;
        if changed == 0 {
            bail!("domain bulunamadı: {id}");
        }
        if old != update.expires_at {
            tx.execute(
                "DELETE FROM notifications WHERE subject_key = ?1 AND status = 'pending'",
                params![subject_key],
            )?;
        }
        tx.commit()?;
        Ok(old)
    }

    pub fn update_target_check(&self, id: TargetId, update: &CheckUpdate) -> Result<Option<i64>> {
        let now = util::now();
        let subject_key = format!("t:{id}");
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let old: Option<Option<i64>> = tx
            .query_row(
                "SELECT expires_at FROM targets WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        let old = old.flatten();
        let changed = tx.execute(
            "UPDATE targets
             SET expires_at = ?2, last_checked_at = ?3, next_check_at = ?4,
                 fail_count = ?5, last_error = ?6, cert_covers_host = ?7
             WHERE id = ?1",
            params![
                id,
                update.expires_at,
                now,
                update.next_check_at,
                update.fail_count,
                update.error,
                update.covers_host.map(i64::from)
            ],
        )?;
        if changed == 0 {
            bail!("SSL hedefi bulunamadı: {id}");
        }
        if old != update.expires_at {
            tx.execute(
                "DELETE FROM notifications WHERE subject_key = ?1 AND status = 'pending'",
                params![subject_key],
            )?;
        }
        tx.commit()?;
        Ok(old)
    }

    pub fn insert_notification(&self, seed: &NotificationSeed, status: &str) -> Result<()> {
        let now = util::now();
        let conn = self.lock();
        conn.execute(
            "INSERT OR IGNORE INTO notifications(
                 user_id, domain_id, target_id, kind, subject_key, expires_at,
                 threshold_days, status, next_attempt_at, created_at, sent_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)",
            params![
                seed.user_id,
                seed.domain_id,
                seed.target_id,
                seed.kind.as_str(),
                seed.subject_key,
                seed.expires_at,
                seed.threshold_days,
                status,
                now,
                if status == "skipped" { Some(now) } else { None }
            ],
        )?;
        Ok(())
    }

    pub fn due_notifications(&self, limit: i64) -> Result<Vec<NotificationRow>> {
        let now = util::now();
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT n.id, n.user_id, n.domain_id, n.target_id, n.kind, n.subject_key,
                    n.expires_at, n.threshold_days, n.attempts, d.name, t.host
             FROM notifications n
             JOIN domains d ON d.id = n.domain_id
             LEFT JOIN targets t ON t.id = n.target_id
             WHERE n.status = 'pending' AND n.next_attempt_at <= ?1
             ORDER BY n.user_id, n.domain_id, n.id
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit], |row| {
            let kind: String = row.get(4)?;
            Ok(NotificationRow {
                id: row.get(0)?,
                user_id: row.get(1)?,
                domain_id: row.get(2)?,
                target_id: row.get(3)?,
                kind: NotificationKind::from_str(&kind).unwrap_or(NotificationKind::Domain),
                subject_key: row.get(5)?,
                expires_at: row.get(6)?,
                threshold_days: row.get(7)?,
                attempts: row.get(8)?,
                domain_name: row.get(9)?,
                target_host: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn mark_notifications_sent(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let now = util::now();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for id in ids {
            tx.execute(
                "UPDATE notifications SET status = 'sent', sent_at = ?1, last_error = NULL
                 WHERE id = ?2",
                params![now, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn retry_notifications(
        &self,
        ids: &[i64],
        next_attempt_at: i64,
        error: &str,
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for id in ids {
            tx.execute(
                "UPDATE notifications
                 SET attempts = attempts + 1, next_attempt_at = ?1, last_error = ?2
                 WHERE id = ?3 AND status = 'pending'",
                params![next_attempt_at, error, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn fail_notifications(&self, ids: &[i64], error: &str) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for id in ids {
            tx.execute(
                "UPDATE notifications
                 SET status = 'failed', attempts = attempts + 1, last_error = ?1
                 WHERE id = ?2 AND status = 'pending'",
                params![error, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn mark_user_blocked(&self, user_id: UserId) -> Result<()> {
        self.set_blocked(user_id, true)
    }

    pub fn pending_action(&self, user_id: UserId) -> Result<Option<PendingAction>> {
        let now = util::now();
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT user_id, action, domain_id, expires_at
                 FROM pending_actions WHERE user_id = ?1",
                params![user_id],
                |row| {
                    let action: String = row.get(1)?;
                    Ok((
                        row.get::<_, i64>(0)?,
                        action,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((user_id, action, domain_id, expires_at)) = row else {
            return Ok(None);
        };
        if expires_at <= now {
            conn.execute(
                "DELETE FROM pending_actions WHERE user_id = ?1",
                params![user_id],
            )?;
            return Ok(None);
        }
        let Some(action) = PendingActionKind::from_str(&action) else {
            conn.execute(
                "DELETE FROM pending_actions WHERE user_id = ?1",
                params![user_id],
            )?;
            return Ok(None);
        };
        Ok(Some(PendingAction {
            user_id,
            action,
            domain_id,
            expires_at,
        }))
    }

    pub fn set_pending_action(
        &self,
        user_id: UserId,
        action: PendingActionKind,
        domain_id: Option<DomainId>,
        ttl_secs: i64,
    ) -> Result<()> {
        let expires_at = util::now().saturating_add(ttl_secs);
        let conn = self.lock();
        conn.execute(
            "INSERT INTO pending_actions(user_id, action, domain_id, expires_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_id) DO UPDATE SET
                 action = excluded.action,
                 domain_id = excluded.domain_id,
                 expires_at = excluded.expires_at",
            params![user_id, action.as_str(), domain_id, expires_at],
        )?;
        Ok(())
    }

    pub fn clear_pending_action(&self, user_id: UserId) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM pending_actions WHERE user_id = ?1",
            params![user_id],
        )?;
        Ok(())
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn meta_get_i64(&self, key: &str) -> Result<i64> {
        Ok(self
            .meta_get(key)?
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0))
    }

    pub fn meta_set_i64(&self, key: &str, value: i64) -> Result<()> {
        self.meta_set(key, &value.to_string())
    }

    pub fn last_update_id(&self) -> Result<i64> {
        self.meta_get_i64("last_update_id")
    }

    pub fn set_last_update_id(&self, id: i64) -> Result<()> {
        self.meta_set_i64("last_update_id", id)
    }

    pub fn set_processing_update_id(&self, id: i64) -> Result<()> {
        self.meta_set_i64("processing_update_id", id)
    }

    pub fn clear_processing_update_id(&self) -> Result<()> {
        self.meta_set_i64("processing_update_id", 0)
    }

    pub fn recover_processing_update(&self) -> Result<()> {
        let last = self.last_update_id()?;
        let processing = self.meta_get_i64("processing_update_id")?;
        if processing > last {
            tracing::warn!(
                processing,
                last,
                "yarıda kalan update atlanıyor (crash-loop koruması)"
            );
            self.set_last_update_id(processing)?;
        }
        self.clear_processing_update_id()
    }

    pub fn heartbeat(&self, kind: &str) -> Result<()> {
        let key = match kind {
            "bot" => "bot_heartbeat",
            "worker" => "worker_heartbeat",
            _ => "bot_heartbeat",
        };
        self.meta_set_i64(key, util::now())
    }

    pub fn heartbeats(&self) -> Result<(i64, i64)> {
        Ok((
            self.meta_get_i64("bot_heartbeat")?,
            self.meta_get_i64("worker_heartbeat")?,
        ))
    }

    pub fn heartbeats_from_path(path: impl AsRef<Path>) -> Result<(i64, i64)> {
        let conn = Connection::open_with_flags(
            path.as_ref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(3))?;
        let read = |key: &str| -> Result<i64> {
            let value = conn
                .query_row(
                    "SELECT value FROM meta WHERE key = ?1",
                    params![key],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            Ok(value
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(0))
        };
        Ok((read("bot_heartbeat")?, read("worker_heartbeat")?))
    }

    pub fn backup_to_file(db_path: impl AsRef<Path>, target: impl AsRef<Path>) -> Result<()> {
        let target = target.as_ref();
        if fs::metadata(target).is_ok() {
            bail!("yedek dosyası zaten var: {}", target.display());
        }
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path.as_ref())
            .with_context(|| format!("SQLite açılamadı: {}", db_path.as_ref().display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        conn.execute("VACUUM INTO ?1", params![target.to_string_lossy().as_ref()])?;
        Ok(())
    }

    pub fn prune(&self) -> Result<()> {
        let now = util::now();
        let conn = self.lock();
        conn.execute(
            "DELETE FROM notifications WHERE expires_at < ?1",
            params![now.saturating_sub(400 * 86_400)],
        )?;
        Ok(())
    }

    pub fn stats(&self) -> Result<Stats> {
        let conn = self.lock();
        let users = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        let blocked_users = conn.query_row(
            "SELECT COUNT(*) FROM users WHERE is_blocked = 1",
            [],
            |row| row.get(0),
        )?;
        let domains = conn.query_row("SELECT COUNT(*) FROM domains", [], |row| row.get(0))?;
        let targets = conn.query_row("SELECT COUNT(*) FROM targets", [], |row| row.get(0))?;
        let pending_notifications = conn.query_row(
            "SELECT COUNT(*) FROM notifications WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        let failed_notifications = conn.query_row(
            "SELECT COUNT(*) FROM notifications WHERE status = 'failed'",
            [],
            |row| row.get(0),
        )?;
        Ok(Stats {
            users,
            blocked_users,
            domains,
            targets,
            pending_notifications,
            failed_notifications,
        })
    }

    pub fn count_user_targets(&self, user_id: UserId) -> Result<i64> {
        let conn = self.lock();
        let count = conn.query_row(
            "SELECT COUNT(*) FROM targets t
             JOIN domains d ON d.id = t.domain_id
             WHERE d.user_id = ?1",
            params![user_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }
}

fn migrate(conn: &mut Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > 1 {
        bail!("veritabanı şema sürümü {version}; bu binary en fazla sürüm 1 destekliyor");
    }
    if version == 0 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.commit()?;
    }
    Ok(())
}

fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        is_blocked: row.get::<_, i64>(2)? != 0,
        created_at: row.get(3)?,
        last_seen_at: row.get(4)?,
    })
}

fn row_to_domain(row: &rusqlite::Row<'_>) -> rusqlite::Result<Domain> {
    Ok(Domain {
        id: row.get(0)?,
        user_id: row.get(1)?,
        name: row.get(2)?,
        expires_at: row.get(3)?,
        last_checked_at: row.get(4)?,
        next_check_at: row.get(5)?,
        fail_count: row.get(6)?,
        last_error: row.get(7)?,
        created_at: row.get(8)?,
    })
}

fn row_to_target(row: &rusqlite::Row<'_>) -> rusqlite::Result<Target> {
    Ok(Target {
        id: row.get(0)?,
        domain_id: row.get(1)?,
        host: row.get(2)?,
        expires_at: row.get(3)?,
        last_checked_at: row.get(4)?,
        next_check_at: row.get(5)?,
        fail_count: row.get(6)?,
        last_error: row.get(7)?,
        cert_covers_host: row.get::<_, Option<i64>>(8)?.map(|value| value != 0),
        created_at: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ALLOWED_NOTIFICATION_DAYS, DEFAULT_NOTIFICATION_DAYS};

    fn db() -> Db {
        Db::open_in_memory().unwrap()
    }

    #[test]
    fn creates_user_and_domain() {
        let db = db();
        let user = db.upsert_user(1, Some("alice")).unwrap();
        assert_eq!(user.id, 1);
        assert!(!user.is_blocked);

        let domain = db
            .create_domain(1, "example.com", &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        assert_eq!(domain.name, "example.com");
        assert_eq!(db.count_domains(1).unwrap(), 1);
        assert_eq!(db.get_notification_days(domain.id).unwrap(), vec![7, 1]);
    }

    #[test]
    fn adds_domain_with_targets_once() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        let hosts = vec!["example.com".to_string(), "www.example.com".to_string()];
        let first = db
            .add_domain_with_targets(1, "example.com", &hosts, &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        assert!(first.created_domain);
        assert_eq!(first.added_targets.len(), 2);

        let second = db
            .add_domain_with_targets(1, "example.com", &hosts, &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        assert!(!second.created_domain);
        assert_eq!(second.added_targets.len(), 0);
        assert_eq!(second.existing_targets.len(), 2);
    }

    #[test]
    fn enforces_foreign_keys_and_cascades() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        let domain = db
            .create_domain(1, "example.com", &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        db.add_target(domain.id, "example.com").unwrap();
        assert!(db.delete_domain(domain.id, 1).unwrap());
        assert!(db.get_domain(domain.id).unwrap().is_none());
        assert_eq!(db.count_targets(domain.id).unwrap(), 0);
    }

    #[test]
    fn rejects_foreign_domain_access() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        db.upsert_user(2, None).unwrap();
        let domain = db
            .create_domain(1, "example.com", &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        assert!(db.get_domain_for_user(domain.id, 2).unwrap().is_none());
        assert!(!db.delete_domain(domain.id, 2).unwrap());
    }

    #[test]
    fn stores_pending_action_and_expires_it() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        db.set_pending_action(1, PendingActionKind::AddDomain, None, 600)
            .unwrap();
        let action = db.pending_action(1).unwrap().unwrap();
        assert_eq!(action.action, PendingActionKind::AddDomain);
        db.clear_pending_action(1).unwrap();
        assert!(db.pending_action(1).unwrap().is_none());
    }

    #[test]
    fn notification_unique_key_prevents_duplicates() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        let domain = db
            .create_domain(1, "example.com", &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        let seed = NotificationSeed {
            user_id: 1,
            domain_id: domain.id,
            target_id: None,
            kind: NotificationKind::Domain,
            subject_key: format!("d:{}", domain.id),
            expires_at: util::now() + 86_400,
            threshold_days: 7,
        };
        db.insert_notification(&seed, "pending").unwrap();
        db.insert_notification(&seed, "pending").unwrap();
        let rows = db.due_notifications(10).unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn update_check_removes_pending_notifications_on_expiry_change() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        let domain = db
            .create_domain(1, "example.com", &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        let seed = NotificationSeed {
            user_id: 1,
            domain_id: domain.id,
            target_id: None,
            kind: NotificationKind::Domain,
            subject_key: format!("d:{}", domain.id),
            expires_at: 1_000,
            threshold_days: 7,
        };
        db.insert_notification(&seed, "pending").unwrap();
        db.update_domain_check(
            domain.id,
            &CheckUpdate {
                expires_at: Some(2_000),
                covers_host: None,
                error: None,
                next_check_at: util::now() + 100,
                fail_count: 0,
            },
        )
        .unwrap();
        assert!(db.due_notifications(10).unwrap().is_empty());
    }

    #[test]
    fn all_allowed_days_are_six() {
        assert_eq!(ALLOWED_NOTIFICATION_DAYS.len(), 6);
        assert_eq!(ALLOWED_NOTIFICATION_DAYS, [1, 3, 7, 14, 30, 90]);
    }

    #[test]
    fn stats_are_counts() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        db.upsert_user(2, None).unwrap();
        db.create_domain(1, "example.com", &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        let stats = db.stats().unwrap();
        assert_eq!(stats.users, 2);
        assert_eq!(stats.domains, 1);
    }

    #[test]
    fn notification_threshold_map_groups_by_expiry() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        let domain = db
            .create_domain(1, "example.com", &DEFAULT_NOTIFICATION_DAYS)
            .unwrap();
        let expires_at = util::now() + 30 * 86_400;
        let seed = NotificationSeed {
            user_id: 1,
            domain_id: domain.id,
            target_id: None,
            kind: NotificationKind::Domain,
            subject_key: format!("d:{}", domain.id),
            expires_at,
            threshold_days: 14,
        };
        db.insert_notification(&seed, "pending").unwrap();
        let stale = NotificationSeed {
            expires_at: expires_at - 30 * 86_400,
            ..seed
        };
        db.insert_notification(&stale, "pending").unwrap();

        let map = db.notification_threshold_map(0).unwrap();
        assert_eq!(
            map.get(&format!("d:{}@{expires_at}", domain.id)),
            Some(&[14].into_iter().collect::<HashSet<_>>())
        );
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn removing_days_deletes_matching_pending_only() {
        let db = db();
        db.upsert_user(1, None).unwrap();
        let domain = db.create_domain(1, "example.com", &[7, 1]).unwrap();
        let expired = util::now() + 7 * 86_400;
        let seven = NotificationSeed {
            user_id: 1,
            domain_id: domain.id,
            target_id: None,
            kind: NotificationKind::Domain,
            subject_key: format!("d:{}", domain.id),
            expires_at: expired,
            threshold_days: 7,
        };
        db.insert_notification(&seven, "pending").unwrap();
        let mut one = seven.clone();
        one.threshold_days = 1;
        db.insert_notification(&one, "pending").unwrap();
        let mut sent = seven.clone();
        sent.threshold_days = 7;
        db.insert_notification(&sent, "sent").unwrap();

        db.set_notification_days(domain.id, &[1]).unwrap();
        let rows = db.due_notifications(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].threshold_days, 1);

        db.set_notification_days(domain.id, &[7]).unwrap();
        let rows = db.due_notifications(10).unwrap();
        assert!(rows.is_empty());
        assert_eq!(db.get_notification_days(domain.id).unwrap(), vec![7]);
    }
}
