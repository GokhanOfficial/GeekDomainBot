use std::collections::{HashMap, HashSet};
use std::sync::mpsc::SyncSender;

use anyhow::Result;
use tracing::{debug, warn};

use crate::config::Config;
use crate::db::Db;
use crate::domain;
use crate::keyboards;
use crate::model::{
    ALLOWED_NOTIFICATION_DAYS, DEFAULT_NOTIFICATION_DAYS, DomainId, PendingActionKind, UserId,
};
use crate::telegram::{Api, ApiError, CallbackQuery, InlineKeyboardMarkup, Message, Update};
use crate::texts;
use crate::util;
use crate::worker::Job;

const PENDING_TTL_SECS: i64 = 900;

#[derive(Default)]
struct Window {
    started_at: i64,
    count: u32,
}

#[derive(Default)]
struct RateLimits {
    callbacks: HashMap<UserId, Window>,
    texts: HashMap<UserId, Window>,
    adds: HashMap<UserId, Window>,
    checks: HashMap<DomainId, i64>,
}

impl RateLimits {
    fn allow_callback(&mut self, user_id: UserId, now: i64) -> bool {
        allow_window(&mut self.callbacks, user_id, 30, 60, now)
    }

    fn allow_text(&mut self, user_id: UserId, now: i64) -> bool {
        allow_window(&mut self.texts, user_id, 10, 60, now)
    }

    fn allow_add(&mut self, user_id: UserId, now: i64) -> bool {
        allow_window(&mut self.adds, user_id, 5, 3_600, now)
    }

    fn allow_check(&mut self, domain_id: DomainId, now: i64) -> bool {
        match self.checks.get(&domain_id) {
            Some(last) if now.saturating_sub(*last) < 60 => false,
            _ => {
                self.checks.insert(domain_id, now);
                true
            }
        }
    }

    fn cleanup(&mut self, now: i64) {
        if self.callbacks.len() + self.texts.len() + self.adds.len() > 10_000 {
            self.callbacks
                .retain(|_, window| now.saturating_sub(window.started_at) < 3_600);
            self.texts
                .retain(|_, window| now.saturating_sub(window.started_at) < 3_600);
            self.adds
                .retain(|_, window| now.saturating_sub(window.started_at) < 7_200);
            self.checks
                .retain(|_, last| now.saturating_sub(*last) < 3_600);
        }
    }
}

fn allow_window(
    windows: &mut HashMap<UserId, Window>,
    user_id: UserId,
    limit: u32,
    window_secs: i64,
    now: i64,
) -> bool {
    let window = windows.entry(user_id).or_insert(Window {
        started_at: now,
        count: 0,
    });
    if now.saturating_sub(window.started_at) >= window_secs {
        window.started_at = now;
        window.count = 0;
    }
    if window.count >= limit {
        return false;
    }
    window.count += 1;
    true
}

struct CallbackReply {
    toast: Option<String>,
    alert: bool,
    edit: Option<(String, InlineKeyboardMarkup)>,
    send: Option<(String, InlineKeyboardMarkup)>,
}

impl CallbackReply {
    fn none() -> Self {
        Self {
            toast: None,
            alert: false,
            edit: None,
            send: None,
        }
    }

    fn edit(text: impl Into<String>, keyboard: InlineKeyboardMarkup) -> Self {
        Self {
            edit: Some((text.into(), keyboard)),
            ..Self::none()
        }
    }

    fn edit_toast(
        text: impl Into<String>,
        keyboard: InlineKeyboardMarkup,
        toast: impl Into<String>,
    ) -> Self {
        Self {
            toast: Some(toast.into()),
            ..Self::edit(text, keyboard)
        }
    }

    fn toast(text: impl Into<String>) -> Self {
        Self {
            toast: Some(text.into()),
            ..Self::none()
        }
    }

    fn alert(text: impl Into<String>) -> Self {
        Self {
            alert: true,
            ..Self::toast(text)
        }
    }
}

pub struct Handler {
    db: Db,
    api: Api,
    config: Config,
    jobs: SyncSender<Job>,
    limits: RateLimits,
}

impl Handler {
    pub fn new(db: Db, api: Api, config: Config, jobs: SyncSender<Job>) -> Self {
        Self {
            db,
            api,
            config,
            jobs,
            limits: RateLimits::default(),
        }
    }

    pub fn handle_update(&mut self, update: Update) -> Result<()> {
        self.limits.cleanup(util::now());
        if let Some(message) = update.message {
            return self.handle_message(message);
        }
        if let Some(callback) = update.callback_query {
            return self.handle_callback(callback);
        }
        Ok(())
    }

    fn handle_message(&mut self, message: Message) -> Result<()> {
        let Some(text) = message.text.as_deref().map(str::trim) else {
            return Ok(());
        };
        if message.chat.chat_type != "private" {
            if text.starts_with('/') {
                self.api.send_message(
                    message.chat.id,
                    &texts::group_only(),
                    Some(&keyboards::back_to_menu()),
                )?;
            }
            return Ok(());
        }

        let Some(from) = message.from.as_ref() else {
            return Ok(());
        };
        let user_id = from.id;
        self.db.upsert_user(user_id, from.username.as_deref())?;

        let text = text.to_string();
        if text.is_empty() {
            self.api.send_message(
                user_id,
                &texts::choose_action(),
                Some(&keyboards::back_to_menu()),
            )?;
            return Ok(());
        }

        if !self.limits.allow_text(user_id, util::now()) {
            self.api
                .send_message(user_id, &texts::rate_limited(), None)?;
            return Ok(());
        }

        if let Some(command) = command_of(&text) {
            return self.handle_command(user_id, command);
        }

        match self.db.pending_action(user_id)? {
            Some(action) if action.action == PendingActionKind::AddDomain => {
                self.handle_add_domain_text(user_id, &text)
            }
            Some(action) if action.action == PendingActionKind::AddTarget => {
                let Some(domain_id) = action.domain_id else {
                    self.db.clear_pending_action(user_id)?;
                    return self.send_main_menu(user_id);
                };
                self.handle_add_target_text(user_id, domain_id, &text)
            }
            _ => {
                self.api.send_message(
                    user_id,
                    &texts::choose_action(),
                    Some(&keyboards::back_to_menu()),
                )?;
                Ok(())
            }
        }
    }

    fn handle_command(&mut self, user_id: UserId, command: &str) -> Result<()> {
        match command {
            "/start" => {
                self.db.clear_pending_action(user_id)?;
                self.send_main_menu(user_id)
            }
            "/help" => {
                self.db.clear_pending_action(user_id)?;
                self.send_help(user_id)
            }
            "/cancel" => {
                self.db.clear_pending_action(user_id)?;
                self.api.send_message(
                    user_id,
                    &texts::cancelled(),
                    Some(&keyboards::back_to_menu()),
                )?;
                Ok(())
            }
            "/verilerimi_sil" => {
                self.db.clear_pending_action(user_id)?;
                self.api.send_message(
                    user_id,
                    &texts::delete_all_confirm(),
                    Some(&keyboards::delete_all_confirm()),
                )?;
                Ok(())
            }
            "/stats" => {
                if self.config.admin_id != Some(user_id) {
                    return Ok(());
                }
                let stats = self.db.stats()?;
                self.api.send_message(
                    user_id,
                    &texts::stats(&stats),
                    Some(&keyboards::back_to_menu()),
                )?;
                Ok(())
            }
            _ => {
                self.api.send_message(
                    user_id,
                    &texts::unknown_command(),
                    Some(&keyboards::back_to_menu()),
                )?;
                Ok(())
            }
        }
    }

    fn send_main_menu(&self, user_id: UserId) -> Result<()> {
        let domains = self.db.count_domains(user_id)?;
        let targets = self.db.count_user_targets(user_id)?;
        self.api.send_message(
            user_id,
            &texts::main_menu(domains, targets),
            Some(&keyboards::main_menu()),
        )?;
        Ok(())
    }

    fn send_help(&self, user_id: UserId) -> Result<()> {
        self.api.send_message(
            user_id,
            &texts::help(self.config.domain_limit, self.config.target_limit),
            Some(&keyboards::help()),
        )?;
        Ok(())
    }

    fn handle_add_domain_text(&mut self, user_id: UserId, text: &str) -> Result<()> {
        if !self.limits.allow_add(user_id, util::now()) {
            self.api.send_message(
                user_id,
                &texts::rate_limited(),
                Some(&keyboards::add_prompt()),
            )?;
            return Ok(());
        }

        let parsed = match domain::parse_input(text) {
            Ok(parsed) => parsed,
            Err(error) => {
                self.api.send_message(
                    user_id,
                    &texts::invalid_domain(&error.to_string()),
                    Some(&keyboards::add_prompt()),
                )?;
                return Ok(());
            }
        };

        let existing = self.db.find_domain(user_id, &parsed.registrable)?;
        if existing.is_none() && self.db.count_domains(user_id)? >= self.config.domain_limit {
            self.api.send_message(
                user_id,
                &texts::domain_limit(self.config.domain_limit),
                Some(&keyboards::add_prompt()),
            )?;
            return Ok(());
        }

        let hosts = if parsed.is_apex {
            vec![parsed.host.clone()]
        } else {
            vec![parsed.registrable.clone(), parsed.host.clone()]
        };

        let existing_hosts: HashSet<String> = match &existing {
            Some(domain) => self
                .db
                .list_targets(domain.id)?
                .into_iter()
                .map(|target| target.host)
                .collect(),
            None => HashSet::new(),
        };
        let new_hosts: Vec<String> = hosts
            .iter()
            .filter(|host| !existing_hosts.contains(*host))
            .cloned()
            .collect();

        if existing_hosts.len() + new_hosts.len() > self.config.target_limit as usize {
            self.api.send_message(
                user_id,
                &texts::target_limit(self.config.target_limit),
                Some(&keyboards::add_prompt()),
            )?;
            return Ok(());
        }

        let result = self.db.add_domain_with_targets(
            user_id,
            &parsed.registrable,
            &hosts,
            &DEFAULT_NOTIFICATION_DAYS,
        )?;
        self.db.clear_pending_action(user_id)?;

        let added_hosts: Vec<String> = result
            .added_targets
            .iter()
            .map(|target| target.host.clone())
            .collect();
        self.api.send_message(
            user_id,
            &texts::add_domain_result(
                &result.domain.name,
                &added_hosts,
                result.created_domain,
                &result.existing_targets,
            ),
            Some(&keyboards::check_result(result.domain.id)),
        )?;

        if result.created_domain {
            self.enqueue(Job::CheckDomain {
                domain_id: result.domain.id,
                notify_user: Some(user_id),
            });
        } else {
            for target in result.added_targets {
                self.enqueue(Job::CheckTarget {
                    target_id: target.id,
                    notify_user: Some(user_id),
                });
            }
        }
        Ok(())
    }

    fn handle_add_target_text(
        &mut self,
        user_id: UserId,
        domain_id: DomainId,
        text: &str,
    ) -> Result<()> {
        let Some(domain) = self.db.get_domain_for_user(domain_id, user_id)? else {
            self.db.clear_pending_action(user_id)?;
            self.api.send_message(
                user_id,
                &texts::stale_callback(),
                Some(&keyboards::back_to_menu()),
            )?;
            return Ok(());
        };

        let host = match domain::normalize_host(text) {
            Ok(host) => host,
            Err(error) => {
                self.api.send_message(
                    user_id,
                    &texts::invalid_domain(&error.to_string()),
                    Some(&keyboards::add_target_prompt(domain_id, 0)),
                )?;
                return Ok(());
            }
        };

        if let Err(error) = domain::ensure_subdomain(&host, &domain.name) {
            self.api.send_message(
                user_id,
                &texts::invalid_domain(&error.to_string()),
                Some(&keyboards::add_target_prompt(domain_id, 0)),
            )?;
            return Ok(());
        }

        if self.db.count_targets(domain_id)? >= self.config.target_limit {
            self.db.clear_pending_action(user_id)?;
            self.api.send_message(
                user_id,
                &texts::target_limit(self.config.target_limit),
                Some(&keyboards::check_result(domain_id)),
            )?;
            return Ok(());
        }

        let result = self.db.add_target(domain_id, &host)?;
        self.db.clear_pending_action(user_id)?;

        if result.created {
            self.api.send_message(
                user_id,
                &texts::target_added(&result.target.host),
                Some(&keyboards::check_result(domain_id)),
            )?;
            self.enqueue(Job::CheckTarget {
                target_id: result.target.id,
                notify_user: Some(user_id),
            });
        } else {
            self.api.send_message(
                user_id,
                &texts::target_exists(&result.target.host),
                Some(&keyboards::check_result(domain_id)),
            )?;
        }
        Ok(())
    }

    fn handle_callback(&mut self, query: CallbackQuery) -> Result<()> {
        let Some(message) = query.message.as_ref() else {
            self.answer(&query.id, Some(&texts::stale_callback()), true);
            return Ok(());
        };
        if message.chat.chat_type != "private" {
            self.answer(&query.id, Some(&texts::group_only()), true);
            return Ok(());
        }

        let user_id = query.from.id;
        self.db
            .upsert_user(user_id, query.from.username.as_deref())?;

        if !self.limits.allow_callback(user_id, util::now()) {
            self.answer(&query.id, Some(&texts::rate_limited()), true);
            return Ok(());
        }

        let data = query.data.as_deref().unwrap_or_default();
        if !util::callback_data_valid(data) {
            self.answer(&query.id, Some(&texts::stale_callback()), true);
            return Ok(());
        }

        let reply = match self.route_callback(user_id, data) {
            Ok(reply) => reply,
            Err(error) => {
                warn!(user_id, error = %error, "callback işlenemedi");
                CallbackReply::alert(texts::generic_error())
            }
        };

        self.answer(&query.id, reply.toast.as_deref(), reply.alert);

        if let Some((text, keyboard)) = reply.edit {
            match self.api.edit_message_text(
                message.chat.id,
                message.message_id,
                &text,
                Some(&keyboard),
            ) {
                Ok(()) => {}
                Err(error) if is_not_modified(&error) => {}
                Err(error) => {
                    debug!(user_id, error = %error, "mesaj düzenlenemedi, yeni mesaj gönderiliyor");
                    self.api.send_message(user_id, &text, Some(&keyboard))?;
                }
            }
        }

        if let Some((text, keyboard)) = reply.send {
            self.api.send_message(user_id, &text, Some(&keyboard))?;
        }
        Ok(())
    }

    fn answer(&self, callback_id: &str, text: Option<&str>, alert: bool) {
        if let Err(error) = self.api.answer_callback_query(callback_id, text, alert) {
            debug!(error = %error, "callback cevabı gönderilemedi");
        }
    }

    fn route_callback(&mut self, user_id: UserId, data: &str) -> Result<CallbackReply> {
        let parts: Vec<&str> = data.split(':').collect();
        let action = parts.first().copied().unwrap_or_default();

        match action {
            "noop" => Ok(CallbackReply::none()),
            "menu" => {
                self.db.clear_pending_action(user_id)?;
                let domains = self.db.count_domains(user_id)?;
                let targets = self.db.count_user_targets(user_id)?;
                Ok(CallbackReply::edit(
                    texts::main_menu(domains, targets),
                    keyboards::main_menu(),
                ))
            }
            "add" => {
                self.db.set_pending_action(
                    user_id,
                    PendingActionKind::AddDomain,
                    None,
                    PENDING_TTL_SECS,
                )?;
                Ok(CallbackReply::edit(
                    texts::add_domain_prompt(),
                    keyboards::add_prompt(),
                ))
            }
            "list" => {
                self.db.clear_pending_action(user_id)?;
                let page = util::page_from(parts.get(1).copied());
                self.domain_list_reply(user_id, page)
            }
            "d" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let page = util::page_from(parts.get(2).copied());
                self.domain_detail_reply(user_id, domain_id, page)
            }
            "chk" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(domain) = self.db.get_domain_for_user(domain_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                if !self.limits.allow_check(domain_id, util::now()) {
                    return Ok(CallbackReply::alert(texts::check_too_soon()));
                }
                if self
                    .jobs
                    .try_send(Job::CheckDomain {
                        domain_id,
                        notify_user: Some(user_id),
                    })
                    .is_err()
                {
                    return Ok(CallbackReply::alert(texts::queue_full()));
                }
                debug!(domain_id, domain = %domain.name, "manuel kontrol istendi");
                Ok(CallbackReply::toast(texts::check_started()))
            }
            "sadd" => {
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(domain) = self.db.get_domain_for_user(domain_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                self.db.set_pending_action(
                    user_id,
                    PendingActionKind::AddTarget,
                    Some(domain_id),
                    PENDING_TTL_SECS,
                )?;
                let page = util::page_from(parts.get(2).copied());
                Ok(CallbackReply::edit(
                    texts::add_target_prompt(&domain.name),
                    keyboards::add_target_prompt(domain_id, page),
                ))
            }
            "nd" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(detail) = self.db.get_domain_detail(domain_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let page = util::page_from(parts.get(2).copied());
                Ok(CallbackReply::edit(
                    texts::notification_days(&detail.domain.name, &detail.notification_days),
                    keyboards::notification_days(domain_id, &detail.notification_days, page),
                ))
            }
            "nt" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(day) = id_at(&parts, 2) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(state) = parts
                    .get(3)
                    .and_then(|value| value.parse::<i64>().ok())
                    .filter(|value| *value == 0 || *value == 1)
                else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                if !ALLOWED_NOTIFICATION_DAYS.contains(&day) {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                }
                let Some(detail) = self.db.get_domain_detail(domain_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };

                let mut days = detail.notification_days.clone();
                if state == 1 {
                    if days.len() <= 1 {
                        return Ok(CallbackReply::alert(texts::last_day_required()));
                    }
                    days.retain(|value| *value != day);
                } else {
                    days.push(day);
                }
                let days = domain::normalize_notification_days(&days);
                self.db.set_notification_days(domain_id, &days)?;
                let page = util::page_from(parts.get(4).copied());

                Ok(CallbackReply::edit_toast(
                    texts::notification_days(&detail.domain.name, &days),
                    keyboards::notification_days(domain_id, &days, page),
                    texts::days_updated(),
                ))
            }
            "sdelmenu" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(detail) = self.db.get_domain_detail(domain_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                if detail.targets.len() < 2 {
                    return Ok(CallbackReply::alert(texts::last_target_required()));
                }
                let page = util::page_from(parts.get(2).copied());
                Ok(CallbackReply::edit(
                    texts::ssl_delete_menu(&detail.domain.name),
                    keyboards::ssl_delete_menu(domain_id, &detail.targets, page),
                ))
            }
            "sdel" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(target_id) = id_at(&parts, 2) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(target) = self.db.get_target_for_user(target_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                if target.domain_id != domain_id {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                }
                let page = util::page_from(parts.get(3).copied());
                Ok(CallbackReply::edit(
                    texts::ssl_delete_confirm(&target.host),
                    keyboards::ssl_delete_confirm(domain_id, target_id, page),
                ))
            }
            "sdelok" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(target_id) = id_at(&parts, 2) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(detail) = self.db.get_domain_detail(domain_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                if detail.targets.len() <= 1 {
                    return Ok(CallbackReply::alert(texts::last_target_required()));
                }
                if !self.db.delete_target(domain_id, target_id, user_id)? {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                }
                let page = util::page_from(parts.get(3).copied());
                let mut reply = self.domain_detail_reply(user_id, domain_id, page)?;
                reply.toast = Some(texts::target_deleted());
                Ok(reply)
            }
            "del" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let Some(domain) = self.db.get_domain_for_user(domain_id, user_id)? else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                let page = util::page_from(parts.get(2).copied());
                Ok(CallbackReply::edit(
                    texts::domain_delete_confirm(&domain.name),
                    keyboards::domain_delete_confirm(domain_id, page),
                ))
            }
            "delok" => {
                self.db.clear_pending_action(user_id)?;
                let Some(domain_id) = id_at(&parts, 1) else {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                };
                if !self.db.delete_domain(domain_id, user_id)? {
                    return Ok(CallbackReply::alert(texts::stale_callback()));
                }
                let domains = self.db.count_domains(user_id)?;
                let targets = self.db.count_user_targets(user_id)?;
                Ok(CallbackReply::edit_toast(
                    texts::main_menu(domains, targets),
                    keyboards::main_menu(),
                    texts::domain_deleted(),
                ))
            }
            "help" => {
                self.db.clear_pending_action(user_id)?;
                Ok(CallbackReply::edit(
                    texts::help(self.config.domain_limit, self.config.target_limit),
                    keyboards::help(),
                ))
            }
            "delall" => {
                self.db.clear_pending_action(user_id)?;
                Ok(CallbackReply::edit(
                    texts::delete_all_confirm(),
                    keyboards::delete_all_confirm(),
                ))
            }
            "delallok" => {
                self.db.clear_pending_action(user_id)?;
                self.db.delete_user(user_id)?;
                Ok(CallbackReply::edit_toast(
                    texts::deleted_all(),
                    keyboards::start_over(),
                    texts::all_deleted(),
                ))
            }
            _ => Ok(CallbackReply::alert(texts::stale_callback())),
        }
    }

    fn domain_list_reply(&self, user_id: UserId, page: usize) -> Result<CallbackReply> {
        let mut items = self
            .db
            .list_domains(user_id, 9, page.saturating_mul(8) as i64)?;
        if items.is_empty() && page > 0 {
            return self.domain_list_reply(user_id, 0);
        }
        let has_next = items.len() > 8;
        items.truncate(8);
        let has_prev = page > 0;
        let text = if items.is_empty() {
            texts::domain_list_empty()
        } else {
            texts::domain_list_header()
        };
        Ok(CallbackReply::edit(
            text,
            keyboards::domain_list(&items, page, has_prev, has_next),
        ))
    }

    fn domain_detail_reply(
        &self,
        user_id: UserId,
        domain_id: DomainId,
        page: usize,
    ) -> Result<CallbackReply> {
        let Some(detail) = self.db.get_domain_detail(domain_id, user_id)? else {
            return Ok(CallbackReply::alert(texts::stale_callback()));
        };
        let text = texts::domain_detail(
            &detail,
            self.config.utc_offset_hours,
            util::now(),
            self.config.target_limit,
        );
        let keyboard = keyboards::domain_detail(domain_id, page, detail.targets.len() as i64);
        Ok(CallbackReply::edit(text, keyboard))
    }

    fn enqueue(&self, job: Job) {
        if self.jobs.try_send(job).is_err() {
            warn!("kontrol kuyruğu dolu; iş planlı kontrole bırakıldı");
        }
    }
}

fn command_of(text: &str) -> Option<&str> {
    let token = text.split_whitespace().next()?;
    if !token.starts_with('/') {
        return None;
    }
    Some(token.split('@').next().unwrap_or(token))
}

fn id_at(parts: &[&str], index: usize) -> Option<i64> {
    parts
        .get(index)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0)
}

fn is_not_modified(error: &ApiError) -> bool {
    matches!(
        error,
        ApiError::Telegram { description, .. }
            if description.to_ascii_lowercase().contains("message is not modified")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telegram::{Chat, InlineKeyboardButton, Message, TgUser};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn parses_commands_with_bot_suffix() {
        assert_eq!(command_of("/start"), Some("/start"));
        assert_eq!(command_of("/help@GeekDomainBot"), Some("/help"));
        assert_eq!(command_of("example.com"), None);
    }

    #[test]
    fn validates_callback_ids() {
        assert_eq!(id_at(&["d", "12", "0"], 1), Some(12));
        assert_eq!(id_at(&["d", "-1", "0"], 1), None);
        assert_eq!(id_at(&["d", "abc", "0"], 1), None);
        assert_eq!(id_at(&["d"], 1), None);
    }

    #[test]
    fn rate_limit_window_resets() {
        let mut windows = HashMap::new();
        assert!(allow_window(&mut windows, 1, 2, 60, 100));
        assert!(allow_window(&mut windows, 1, 2, 60, 101));
        assert!(!allow_window(&mut windows, 1, 2, 60, 102));
        assert!(allow_window(&mut windows, 1, 2, 60, 161));
    }

    type Calls = Arc<Mutex<Vec<(String, String)>>>;

    fn mock_telegram() -> (String, Calls) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let recorder = calls.clone();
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
                let body = String::from_utf8_lossy(&buffer[header_end + 4..]).to_string();
                let method = headers
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|path| path.rsplit('/').next())
                    .unwrap_or_default()
                    .to_string();
                if let Ok(mut calls) = recorder.lock() {
                    calls.push((method, body));
                }
                let response = r#"{"ok":true,"result":{"message_id":1}}"#;
                let message = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                );
                let _ = stream.write_all(message.as_bytes());
            }
        });
        (format!("http://127.0.0.1:{port}"), calls)
    }

    fn message(user_id: i64, text: &str) -> Update {
        Update {
            update_id: 1,
            message: Some(Message {
                message_id: 10,
                chat: Chat {
                    id: user_id,
                    chat_type: "private".to_string(),
                },
                from: Some(TgUser {
                    id: user_id,
                    username: Some("alice".to_string()),
                }),
                text: Some(text.to_string()),
                date: 0,
            }),
            callback_query: None,
        }
    }

    fn callback(user_id: i64, data: &str) -> Update {
        Update {
            update_id: 2,
            message: None,
            callback_query: Some(CallbackQuery {
                id: "cb".to_string(),
                from: TgUser {
                    id: user_id,
                    username: None,
                },
                message: Some(Message {
                    message_id: 11,
                    chat: Chat {
                        id: user_id,
                        chat_type: "private".to_string(),
                    },
                    from: None,
                    text: None,
                    date: 0,
                }),
                data: Some(data.to_string()),
            }),
        }
    }

    fn test_config(api_base: String) -> Config {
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

    fn record(calls: &Calls, method: &str) -> String {
        calls
            .lock()
            .unwrap()
            .iter()
            .find(|(name, _)| name == method)
            .map(|(_, body)| body.clone())
            .unwrap_or_default()
    }

    fn last_record(calls: &Calls, method: &str) -> String {
        calls
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(name, _)| name == method)
            .map(|(_, body)| body.clone())
            .unwrap_or_default()
    }

    #[test]
    fn full_add_domain_flow() {
        let (base, calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        handler.handle_update(message(42, "/start")).unwrap();
        let start = record(&calls, "sendMessage");
        assert!(start.contains("GeekDomainBot"));
        assert!(start.contains("inline_keyboard"));

        handler.handle_update(callback(42, "add")).unwrap();
        handler
            .handle_update(message(42, "https://www.Example.COM/path"))
            .unwrap();

        let domain = db.find_domain(42, "example.com").unwrap().unwrap();
        let targets = db.list_targets(domain.id).unwrap();
        let hosts: Vec<&str> = targets.iter().map(|target| target.host.as_str()).collect();
        assert_eq!(hosts, vec!["example.com", "www.example.com"]);
        assert!(db.pending_action(42).unwrap().is_none());

        handler.handle_update(callback(42, "list:0")).unwrap();
        let bodies: Vec<String> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|(name, body)| format!("{name}: {body}"))
            .collect();
        let list = bodies
            .iter()
            .filter(|line| line.starts_with("editMessageText") && line.contains("Domainlerim"))
            .count();
        assert_eq!(list, 1, "{bodies:#?}");
    }

    #[test]
    fn notification_days_toggle_and_keep_last() {
        let (base, calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        handler.handle_update(message(7, "/start")).unwrap();
        handler.handle_update(callback(7, "add")).unwrap();
        handler.handle_update(message(7, "example.com")).unwrap();
        let domain = db.find_domain(7, "example.com").unwrap().unwrap();

        handler
            .handle_update(callback(7, &format!("nt:{}:90:0:0", domain.id)))
            .unwrap();
        let mut days = db.get_notification_days(domain.id).unwrap();
        assert_eq!(days, vec![90, 7, 1]);

        handler
            .handle_update(callback(7, &format!("nt:{}:7:1:0", domain.id)))
            .unwrap();
        days = db.get_notification_days(domain.id).unwrap();
        assert_eq!(days, vec![90, 1]);

        handler
            .handle_update(callback(7, &format!("nt:{}:90:1:0", domain.id)))
            .unwrap();
        handler
            .handle_update(callback(7, &format!("nt:{}:1:1:0", domain.id)))
            .unwrap();
        days = db.get_notification_days(domain.id).unwrap();
        assert_eq!(days.len(), 1);

        let bodies: Vec<String> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|(name, body)| format!("{name}: {body}"))
            .collect();
        let alerts: Vec<&String> = bodies
            .iter()
            .filter(|line| {
                line.starts_with("answerCallbackQuery") && line.contains("\"show_alert\": true")
            })
            .collect();
        assert!(!alerts.is_empty(), "{bodies:#?}");
    }

    #[test]
    fn foreign_domain_callback_is_rejected() {
        let (base, _calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        handler.handle_update(message(1, "/start")).unwrap();
        handler.handle_update(callback(1, "add")).unwrap();
        handler.handle_update(message(1, "example.com")).unwrap();
        let domain = db.find_domain(1, "example.com").unwrap().unwrap();
        handler
            .handle_update(callback(2, &format!("d:{}:0", domain.id)))
            .unwrap();
        assert!(db.find_domain(2, "example.com").unwrap().is_none());
    }

    fn add_domain(
        handler: &mut Handler,
        db: &Db,
        user_id: i64,
        name: &str,
    ) -> crate::model::Domain {
        handler.handle_update(message(user_id, "/start")).unwrap();
        handler.handle_update(callback(user_id, "add")).unwrap();
        handler.handle_update(message(user_id, name)).unwrap();
        let parsed = crate::domain::parse_input(name).unwrap();
        db.find_domain(user_id, &parsed.registrable)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn adds_subdomain_through_pending_action() {
        let (base, calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        let domain = add_domain(&mut handler, &db, 5, "example.com");
        handler
            .handle_update(callback(5, &format!("sadd:{}:0", domain.id)))
            .unwrap();
        assert_eq!(
            db.pending_action(5).unwrap().unwrap().action,
            crate::model::PendingActionKind::AddTarget
        );

        handler
            .handle_update(message(5, "https://API.Example.com/health"))
            .unwrap();
        let hosts: Vec<String> = db
            .list_targets(domain.id)
            .unwrap()
            .into_iter()
            .map(|target| target.host)
            .collect();
        assert_eq!(hosts, vec!["example.com", "api.example.com"]);
        assert!(db.pending_action(5).unwrap().is_none());

        let send = last_record(&calls, "sendMessage");
        assert!(send.contains("api.example.com"));
    }

    #[test]
    fn rejects_subdomain_outside_registrable_domain() {
        let (base, _calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        let domain = add_domain(&mut handler, &db, 6, "example.com");
        handler
            .handle_update(callback(6, &format!("sadd:{}:0", domain.id)))
            .unwrap();
        handler.handle_update(message(6, "other.org")).unwrap();
        assert_eq!(db.list_targets(domain.id).unwrap().len(), 1);
        assert!(db.pending_action(6).unwrap().is_some());
    }

    #[test]
    fn deletes_target_but_keeps_at_least_one() {
        let (base, _calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        let domain = add_domain(&mut handler, &db, 8, "example.com");
        db.add_target(domain.id, "api.example.com").unwrap();
        let targets = db.list_targets(domain.id).unwrap();
        assert_eq!(targets.len(), 2);
        let removed = targets
            .iter()
            .find(|target| target.host == "api.example.com")
            .unwrap()
            .id;

        handler
            .handle_update(callback(8, &format!("sdelmenu:{}:0", domain.id)))
            .unwrap();
        handler
            .handle_update(callback(8, &format!("sdel:{}:{}:0", domain.id, removed)))
            .unwrap();
        handler
            .handle_update(callback(8, &format!("sdelok:{}:{}:0", domain.id, removed)))
            .unwrap();
        let remaining = db.list_targets(domain.id).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].host, "example.com");

        let last = remaining[0].id;
        handler
            .handle_update(callback(8, &format!("sdelok:{}:{}:0", domain.id, last)))
            .unwrap();
        assert_eq!(db.list_targets(domain.id).unwrap().len(), 1);
    }

    #[test]
    fn deletes_domain_and_all_data() {
        let (base, _calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        let domain = add_domain(&mut handler, &db, 9, "example.com");
        handler
            .handle_update(callback(9, &format!("del:{}:0", domain.id)))
            .unwrap();
        assert_eq!(db.count_domains(9).unwrap(), 1);
        handler
            .handle_update(callback(9, &format!("delok:{}:0", domain.id)))
            .unwrap();
        assert_eq!(db.count_domains(9).unwrap(), 0);

        add_domain(&mut handler, &db, 9, "example.org");
        handler.handle_update(callback(9, "delall")).unwrap();
        assert_eq!(db.count_domains(9).unwrap(), 1);
        handler.handle_update(callback(9, "delallok")).unwrap();
        assert!(db.get_user(9).unwrap().is_none());
    }

    #[test]
    fn group_chat_is_rejected() {
        let (base, calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        let mut update = message(11, "/start");
        if let Some(message) = update.message.as_mut() {
            message.chat.chat_type = "group".to_string();
        }
        handler.handle_update(update).unwrap();
        let send = record(&calls, "sendMessage");
        assert!(send.contains("özel mesajlarda"));
        assert!(db.get_user(11).unwrap().is_none());
    }

    #[test]
    fn cancel_clears_pending_action() {
        let (base, calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        handler.handle_update(message(12, "/start")).unwrap();
        handler.handle_update(callback(12, "add")).unwrap();
        assert!(db.pending_action(12).unwrap().is_some());
        handler.handle_update(message(12, "/cancel")).unwrap();
        assert!(db.pending_action(12).unwrap().is_none());
        let send = last_record(&calls, "sendMessage");
        assert!(send.contains("iptal"));
    }

    #[test]
    fn invalid_input_keeps_pending_action() {
        let (base, _calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut handler = Handler::new(db.clone(), api, test_config(base), jobs);

        handler.handle_update(message(13, "/start")).unwrap();
        handler.handle_update(callback(13, "add")).unwrap();
        for invalid in ["127.0.0.1", "localhost", "-bad.com", "example.com:abc"] {
            handler.handle_update(message(13, invalid)).unwrap();
            assert!(db.pending_action(13).unwrap().is_some(), "{invalid}");
        }
        assert_eq!(db.count_domains(13).unwrap(), 0);
    }

    #[test]
    fn help_and_stats_are_admin_scoped() {
        let (base, calls) = mock_telegram();
        let db = Db::open_in_memory().unwrap();
        let api = Api::new("123:test", base.clone());
        let (jobs, _job_rx) = std::sync::mpsc::sync_channel(16);
        let mut config = test_config(base);
        config.admin_id = Some(100);
        let mut handler = Handler::new(db.clone(), api, config, jobs);

        handler.handle_update(message(100, "/stats")).unwrap();
        assert!(last_record(&calls, "sendMessage").contains("İstatistikler"));
        let sent = calls.lock().unwrap().len();

        handler.handle_update(message(200, "/stats")).unwrap();
        assert_eq!(calls.lock().unwrap().len(), sent);

        handler.handle_update(message(100, "/help")).unwrap();
        assert!(last_record(&calls, "sendMessage").contains("Yardım"));
        assert!(db.get_user(200).unwrap().is_some());
    }

    #[test]
    fn callback_data_with_button_contract() {
        let markup = InlineKeyboardMarkup::new(vec![vec![InlineKeyboardButton::new("x", "menu")]]);
        assert_eq!(markup.inline_keyboard.len(), 1);
    }
}
