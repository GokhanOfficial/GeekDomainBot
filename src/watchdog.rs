use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use tracing::{error, info};

use crate::config::Config;
use crate::db::Db;
use crate::util;

pub fn spawn(db: Db, config: Config, shutdown: Arc<AtomicBool>) -> Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("watchdog".to_string())
        .spawn(move || run(db, config, shutdown))
        .context("watchdog thread başlatılamadı")
}

fn run(db: Db, config: Config, shutdown: Arc<AtomicBool>) {
    info!("watchdog başladı");
    let mut waited = 0_u64;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        thread::sleep(Duration::from_secs(1));
        waited += 1;
        if waited < 60 {
            continue;
        }
        waited = 0;

        match db.heartbeats() {
            Ok((bot, worker)) => {
                let now = util::now();
                let bot_age = now.saturating_sub(bot);
                let worker_age = now.saturating_sub(worker);
                if bot_age > config.health_max_age_secs {
                    error!(
                        bot_age,
                        "bot heartbeat çok eski; süreç yeniden başlatılıyor"
                    );
                    std::process::exit(1);
                }
                if worker_age > config.health_max_age_secs {
                    error!(
                        worker_age,
                        "worker heartbeat çok eski; süreç yeniden başlatılıyor"
                    );
                    std::process::exit(1);
                }
            }
            Err(error) => {
                error!(error = %error, "watchdog heartbeat okuyamadı");
            }
        }
    }
}
