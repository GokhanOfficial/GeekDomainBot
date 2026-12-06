mod config;
mod db;
mod domain;
mod handlers;
mod keyboards;
mod logging;
mod model;
mod notify;
mod rdap;
mod ssl;
mod telegram;
mod texts;
mod util;
mod watchdog;
mod whois;
mod worker;

use std::env;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use signal_hook::consts::{SIGINT, SIGTERM};
use tracing::{error, info, warn};

use crate::config::Config;
use crate::db::Db;
use crate::handlers::Handler;
use crate::telegram::{Api, BotCommand};
use crate::worker::Worker;

fn main() {
    let mut args = env::args().skip(1);
    let command = args.next();
    let code = match command.as_deref() {
        Some("healthcheck") => healthcheck(),
        Some("backup") => backup(args.next()),
        Some("check") => check(args.next()),
        Some("--help") | Some("-h") | Some("help") => {
            print_usage();
            0
        }
        Some(other) => {
            eprintln!("Bilinmeyen komut: {other}");
            print_usage();
            2
        }
        None => match run_bot() {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("HATA: {error:#}");
                1
            }
        },
    };
    process::exit(code);
}

fn print_usage() {
    println!(
        "GeekDomainBot\n\n\
         Kullanım:\n\
         \x20 geekdomainbot              Botu çalıştır\n\
         \x20 geekdomainbot healthcheck  Heartbeat kontrolü\n\
         \x20 geekdomainbot backup FILE  Veritabanı yedeği al\n\
         \x20 geekdomainbot check HOST   Domain/SSL kontrolünü dene"
    );
}

fn healthcheck() -> i32 {
    let path = config::db_path_from_env();
    if !path.exists() {
        eprintln!("veritabanı bulunamadı: {}", path.display());
        return 1;
    }
    let max_age = env_i64("HEALTH_MAX_AGE_SECS", 300).max(60);
    match Db::heartbeats_from_path(&path) {
        Ok((bot, worker)) => {
            let now = util::now();
            let bot_age = now.saturating_sub(bot);
            let worker_age = now.saturating_sub(worker);
            if bot_age <= max_age && worker_age <= max_age {
                0
            } else {
                eprintln!("heartbeat eski: bot {bot_age}s, worker {worker_age}s (eşik {max_age}s)");
                1
            }
        }
        Err(error) => {
            eprintln!("healthcheck hatası: {error:#}");
            1
        }
    }
}

fn backup(path: Option<String>) -> i32 {
    let Some(path) = path else {
        eprintln!("kullanım: geekdomainbot backup <dosya>");
        return 2;
    };
    let db_path = config::db_path_from_env();
    if !db_path.exists() {
        eprintln!("veritabanı bulunamadı: {}", db_path.display());
        return 1;
    }
    match Db::backup_to_file(&db_path, &path) {
        Ok(()) => {
            println!("yedek oluşturuldu: {path}");
            0
        }
        Err(error) => {
            eprintln!("yedek alınamadı: {error:#}");
            1
        }
    }
}

fn check(host: Option<String>) -> i32 {
    let Some(raw) = host else {
        eprintln!("kullanım: geekdomainbot check <host>");
        return 2;
    };
    let parsed = match domain::parse_input(&raw) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("geçersiz host: {error}");
            return 2;
        }
    };

    let utc_offset_hours = env::var("UTC_OFFSET_HOURS")
        .ok()
        .and_then(|value| value.trim().parse::<i32>().ok())
        .filter(|value| (-12..=14).contains(value))
        .unwrap_or(3);

    let whois = whois::WhoisChecker::new();
    let rdap = rdap::RdapChecker::new();
    let domain_result = match rdap.fetch_expiry(&parsed.registrable) {
        Ok(Some(expires_at)) => Ok(Some(expires_at)),
        Ok(None) => whois.fetch_expiry(&parsed.registrable),
        Err(model::CheckError::RateLimited) => Err(model::CheckError::RateLimited),
        Err(_) => whois.fetch_expiry(&parsed.registrable),
    };
    let mut failed = false;
    match domain_result {
        Ok(Some(expires_at)) => println!(
            "domain {}: {}",
            parsed.registrable,
            util::format_date(expires_at, utc_offset_hours)
        ),
        Ok(None) => {
            failed = true;
            println!("domain {}: bitiş tarihi bulunamadı", parsed.registrable);
        }
        Err(error) => {
            failed = true;
            println!("domain {}: {error}", parsed.registrable);
        }
    }

    let hosts = if parsed.is_apex {
        vec![parsed.host.clone()]
    } else {
        vec![parsed.registrable.clone(), parsed.host.clone()]
    };
    let ssl = match ssl::SslChecker::new() {
        Ok(ssl) => ssl,
        Err(error) => {
            eprintln!("TLS istemcisi kurulamadı: {error}");
            return 1;
        }
    };
    for item in hosts {
        match ssl.check(&item) {
            Ok(outcome) => match outcome.expires_at {
                Some(expires_at) => println!(
                    "ssl {item}: {} (kapsam: {:?})",
                    util::format_date(expires_at, utc_offset_hours),
                    outcome.covers_host
                ),
                None => {
                    failed = true;
                    println!("ssl {item}: bitiş tarihi bulunamadı");
                }
            },
            Err(error) => {
                failed = true;
                println!("ssl {item}: {error}");
            }
        }
    }
    i32::from(failed)
}

fn run_bot() -> Result<()> {
    let config = Config::from_env()?;
    logging::init(&config.log_filter);
    info!(
        version = env!("CARGO_PKG_VERSION"),
        "GeekDomainBot başlıyor"
    );

    let db = Db::open(&config.db_path)?;
    db.recover_processing_update()?;
    if let Err(error) = db.prune() {
        warn!(error = %error, "eski kayıtlar temizlenemedi");
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGTERM, shutdown.clone())
        .context("SIGTERM dinleyicisi kurulamadı")?;
    signal_hook::flag::register(SIGINT, shutdown.clone())
        .context("SIGINT dinleyicisi kurulamadı")?;

    let api = Api::new(config.bot_token.clone(), config.api_base.clone());
    let me = loop {
        match api.get_me() {
            Ok(me) => break me,
            Err(_) if shutdown.load(Ordering::Relaxed) => return Ok(()),
            Err(error) if error.is_unauthorized() => {
                error!(
                    "BOT_TOKEN geçersiz (401 Unauthorized); .env dosyasını düzeltin ve container'ı yeniden başlatın"
                );
                sleep_with_shutdown(300, &shutdown);
            }
            Err(error) => {
                warn!(error = %error, "Telegram bağlantısı kurulamadı; 15 sn sonra tekrar denenecek");
                sleep_with_shutdown(15, &shutdown);
            }
        }
    };
    let bot_username = me
        .get("username")
        .and_then(|value| value.as_str())
        .unwrap_or("bilinmiyor");
    info!(bot = bot_username, "telegram bağlantısı kuruldu");

    let commands = vec![
        BotCommand {
            command: "start".to_string(),
            description: "Ana menü".to_string(),
        },
        BotCommand {
            command: "help".to_string(),
            description: "Yardım".to_string(),
        },
        BotCommand {
            command: "cancel".to_string(),
            description: "Bekleyen işlemi iptal et".to_string(),
        },
    ];
    if let Err(error) = api.set_my_commands(&commands) {
        warn!(error = %error, "bot komutları ayarlanamadı");
    }

    let (job_tx, job_rx) = mpsc::sync_channel(256);
    let worker = Worker::new(
        db.clone(),
        api.clone(),
        config.clone(),
        job_rx,
        shutdown.clone(),
    )?;
    let worker_handle = thread::Builder::new()
        .name("worker".to_string())
        .spawn(move || worker.run())
        .context("worker thread başlatılamadı")?;
    let watchdog_handle = watchdog::spawn(db.clone(), config.clone(), shutdown.clone())?;

    let mut handler = Handler::new(db.clone(), api.clone(), config.clone(), job_tx);
    let result = bot_loop(&db, &api, &config, &mut handler, &shutdown);

    shutdown.store(true, Ordering::Relaxed);
    info!("kapatma sinyali alındı");
    let _ = worker_handle.join();
    let _ = watchdog_handle.join();
    if let Err(error) = db.checkpoint() {
        warn!(error = %error, "WAL checkpoint başarısız");
    }
    info!("kapatma tamamlandı");
    result
}

fn bot_loop(
    db: &Db,
    api: &Api,
    config: &Config,
    handler: &mut Handler,
    shutdown: &AtomicBool,
) -> Result<()> {
    info!("bot döngüsü başladı");
    let mut backoff = 2_u64;

    while !shutdown.load(Ordering::Relaxed) {
        let offset = db.last_update_id()?.saturating_add(1);
        match api.get_updates(offset, config.poll_timeout_secs) {
            Ok(updates) => {
                backoff = 2;
                if updates.is_empty() {
                    db.heartbeat("bot")?;
                    continue;
                }
                for update in updates {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    let update_id = update.update_id;
                    if update_id < offset {
                        warn!(update_id, offset, "eski update atlandı");
                        continue;
                    }
                    db.set_processing_update_id(update_id)?;
                    if let Err(error) = handler.handle_update(update) {
                        error!(update_id, error = %error, "update işlenemedi");
                    }
                    db.set_last_update_id(update_id)?;
                    db.clear_processing_update_id()?;
                    db.heartbeat("bot")?;
                }
            }
            Err(error) => {
                if error.is_conflict() {
                    error!("getUpdates 409: başka bir bot örneği çalışıyor olabilir");
                    sleep_with_shutdown(10, shutdown);
                } else if error.is_rate_limited() {
                    let secs = error.retry_after().unwrap_or(5).clamp(1, 60);
                    warn!(secs, "telegram rate limit");
                    sleep_with_shutdown(secs, shutdown);
                } else {
                    warn!(error = %error, "getUpdates başarısız");
                    sleep_with_shutdown(backoff, shutdown);
                    backoff = (backoff * 2).min(30);
                }
            }
        }
    }
    Ok(())
}

fn sleep_with_shutdown(seconds: u64, shutdown: &AtomicBool) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn env_i64(key: &str, default: i64) -> i64 {
    env::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .unwrap_or(default)
}
