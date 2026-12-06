use std::env;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

#[derive(Clone, Debug)]
pub struct Config {
    pub bot_token: String,
    pub api_base: String,
    pub db_path: PathBuf,
    pub log_filter: String,
    pub admin_id: Option<i64>,
    pub domain_limit: i64,
    pub target_limit: i64,
    pub poll_timeout_secs: u64,
    pub check_interval_hours: i64,
    pub fail_retry_hours: i64,
    pub notify_tick_secs: u64,
    pub utc_offset_hours: i32,
    pub health_max_age_secs: i64,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bot_token = env::var("BOT_TOKEN")
            .context("BOT_TOKEN ortam değişkeni zorunlu")?
            .trim()
            .to_string();
        if bot_token.is_empty() {
            bail!("BOT_TOKEN boş olamaz");
        }
        if !bot_token.contains(':') {
            bail!("BOT_TOKEN geçersiz görünüyor (bot_id:secret bekleniyor)");
        }

        let db_path = db_path_from_env();
        let log_filter = env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
        let api_base = env::var("TELEGRAM_API_BASE")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "https://api.telegram.org".to_string());

        let admin_id = match env::var("ADMIN_ID") {
            Ok(value) if !value.trim().is_empty() => Some(
                value
                    .trim()
                    .parse::<i64>()
                    .context("ADMIN_ID sayısal olmalı")?,
            ),
            _ => None,
        };

        let utc_offset_hours = env_i32("UTC_OFFSET_HOURS", 3)?;
        if !(-12..=14).contains(&utc_offset_hours) {
            bail!("UTC_OFFSET_HOURS -12 ile 14 arasında olmalı");
        }

        Ok(Self {
            bot_token,
            api_base,
            db_path,
            log_filter,
            admin_id,
            domain_limit: env_i64("DOMAIN_LIMIT", 10)?.max(1),
            target_limit: env_i64("TARGET_LIMIT", 20)?.max(1),
            poll_timeout_secs: env_u64("POLL_TIMEOUT_SECS", 25)?.clamp(5, 50),
            check_interval_hours: env_i64("CHECK_INTERVAL_HOURS", 24)?.max(1),
            fail_retry_hours: env_i64("FAIL_RETRY_HOURS", 6)?.max(1),
            notify_tick_secs: env_u64("NOTIFY_TICK_SECS", 60)?.clamp(10, 3_600),
            utc_offset_hours,
            health_max_age_secs: env_i64("HEALTH_MAX_AGE_SECS", 300)?.max(60),
        })
    }
}

pub fn data_dir_from_env() -> PathBuf {
    env::var("DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/data"))
}

pub fn db_path_from_env() -> PathBuf {
    if let Ok(path) = env::var("DB_PATH")
        && !path.trim().is_empty()
    {
        return PathBuf::from(path);
    }
    data_dir_from_env().join("bot.db")
}

fn env_i64(key: &str, default: i64) -> Result<i64> {
    match env::var(key) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<i64>()
            .with_context(|| format!("{key} sayısal olmalı")),
        _ => Ok(default),
    }
}

fn env_u64(key: &str, default: u64) -> Result<u64> {
    match env::var(key) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<u64>()
            .with_context(|| format!("{key} sayısal olmalı")),
        _ => Ok(default),
    }
}

fn env_i32(key: &str, default: i32) -> Result<i32> {
    match env::var(key) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<i32>()
            .with_context(|| format!("{key} sayısal olmalı")),
        _ => Ok(default),
    }
}
