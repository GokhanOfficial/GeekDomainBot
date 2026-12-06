use std::collections::{HashMap, HashSet};

use anyhow::Result;

use crate::db::{Db, NotificationSeed};
use crate::model::{DomainId, NotificationKind, NotificationRow, UserId};
use crate::util;

const MAX_MESSAGE_BYTES: usize = 3_800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdPlan {
    pub send: Option<i64>,
    pub skip: Vec<i64>,
}

#[derive(Debug, Clone)]
pub struct DigestMessage {
    pub text: String,
    pub notification_ids: Vec<i64>,
    pub domains: Vec<(DomainId, String)>,
}

impl DigestMessage {
    #[cfg(test)]
    pub fn domain_ids(&self) -> Vec<DomainId> {
        self.domains.iter().map(|(id, _)| *id).collect()
    }
}

struct Section {
    domain_id: DomainId,
    domain_name: String,
    lines: Vec<(String, i64)>,
}

pub fn select_thresholds(
    remaining: i64,
    selected: &[i64],
    existing: &HashSet<i64>,
) -> ThresholdPlan {
    let remaining = remaining.max(0);
    let mut candidates: Vec<i64> = selected
        .iter()
        .copied()
        .filter(|day| *day >= 1 && remaining <= *day)
        .collect();
    if remaining == 0 {
        candidates.push(0);
    }
    candidates.sort_unstable();
    candidates.dedup();

    let smallest_recorded = existing.iter().copied().min();
    let send = candidates.iter().copied().find(|day| {
        !existing.contains(day) && smallest_recorded.is_none_or(|recorded| recorded > *day)
    });
    let skip = match send {
        Some(chosen) => candidates
            .iter()
            .copied()
            .filter(|day| *day > chosen && !existing.contains(day))
            .collect(),
        None => Vec::new(),
    };
    ThresholdPlan { send, skip }
}

pub fn plan_due_notifications(db: &Db, now: i64, batch: i64) -> Result<usize> {
    let from = now.saturating_sub(30 * 86_400);
    let horizon = now.saturating_add(91 * 86_400);
    let mut days_cache: HashMap<DomainId, Vec<i64>> = HashMap::new();
    let mut existing = db.notification_threshold_map(from)?;
    let mut planned = 0;

    let mut after = 0;
    loop {
        let rows = db.expiring_domains(after, from, horizon, batch)?;
        if rows.is_empty() {
            break;
        }
        after = rows.last().map(|domain| domain.id).unwrap_or(after);
        for domain in rows {
            let Some(expires_at) = domain.expires_at else {
                continue;
            };
            let days = notification_days(db, &mut days_cache, domain.id)?;
            let seed = NotificationSeed {
                user_id: domain.user_id,
                domain_id: domain.id,
                target_id: None,
                kind: NotificationKind::Domain,
                subject_key: format!("d:{}", domain.id),
                expires_at,
                threshold_days: 0,
            };
            planned += plan_subject(db, &seed, now, &days, &mut existing)?;
        }
    }

    let mut after = 0;
    loop {
        let rows = db.expiring_targets(after, from, horizon, batch)?;
        if rows.is_empty() {
            break;
        }
        after = rows.last().map(|(target, _)| target.id).unwrap_or(after);
        for (target, user_id) in rows {
            let Some(expires_at) = target.expires_at else {
                continue;
            };
            let days = notification_days(db, &mut days_cache, target.domain_id)?;
            let seed = NotificationSeed {
                user_id,
                domain_id: target.domain_id,
                target_id: Some(target.id),
                kind: NotificationKind::Ssl,
                subject_key: format!("t:{}", target.id),
                expires_at,
                threshold_days: 0,
            };
            planned += plan_subject(db, &seed, now, &days, &mut existing)?;
        }
    }

    Ok(planned)
}

fn notification_days(
    db: &Db,
    cache: &mut HashMap<DomainId, Vec<i64>>,
    domain_id: DomainId,
) -> Result<Vec<i64>> {
    if let Some(days) = cache.get(&domain_id) {
        return Ok(days.clone());
    }
    let days = db.get_notification_days(domain_id)?;
    cache.insert(domain_id, days.clone());
    Ok(days)
}

fn plan_subject(
    db: &Db,
    seed: &NotificationSeed,
    now: i64,
    days: &[i64],
    existing: &mut HashMap<String, HashSet<i64>>,
) -> Result<usize> {
    let sent = existing
        .get(&threshold_key(seed))
        .cloned()
        .unwrap_or_default();
    let remaining = util::remaining_days(seed.expires_at, now);
    let plan = select_thresholds(remaining, days, &sent);

    let Some(send) = plan.send else {
        return Ok(0);
    };

    let mut pending = seed.clone();
    pending.threshold_days = send;
    db.insert_notification(&pending, "pending")?;
    existing
        .entry(threshold_key(seed))
        .or_default()
        .insert(send);

    let mut skipped = seed.clone();
    for day in plan.skip {
        skipped.threshold_days = day;
        db.insert_notification(&skipped, "skipped")?;
        existing.entry(threshold_key(seed)).or_default().insert(day);
    }
    Ok(1)
}

fn threshold_key(seed: &NotificationSeed) -> String {
    format!("{}@{}", seed.subject_key, seed.expires_at)
}

pub fn build_user_digest(
    rows: &[NotificationRow],
    offset_hours: i32,
    now: i64,
) -> Vec<DigestMessage> {
    let sections = build_sections(rows, offset_hours, now);
    pack_sections(sections)
}

fn build_sections(rows: &[NotificationRow], offset_hours: i32, now: i64) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    for row in rows {
        let line = notification_line(row, offset_hours, now);
        if let Some(section) = sections
            .iter_mut()
            .find(|section| section.domain_id == row.domain_id)
        {
            section.lines.push((line, row.id));
            continue;
        }
        sections.push(Section {
            domain_id: row.domain_id,
            domain_name: row.domain_name.clone(),
            lines: vec![(line, row.id)],
        });
    }
    sections
}

fn notification_line(row: &NotificationRow, offset_hours: i32, now: i64) -> String {
    let date = util::format_date(row.expires_at, offset_hours);
    let remaining = util::remaining_label(row.expires_at, now);
    match row.kind {
        NotificationKind::Domain => format!("🌐 Domain: {date} ({remaining})"),
        NotificationKind::Ssl => {
            let host = row.target_host.as_deref().unwrap_or(&row.domain_name);
            format!(
                "🔐 SSL <code>{}</code>: {date} ({remaining})",
                util::html_escape(host)
            )
        }
    }
}

fn pack_sections(sections: Vec<Section>) -> Vec<DigestMessage> {
    let mut messages = Vec::new();
    let mut current = String::new();
    let mut ids = Vec::new();
    let mut domains: Vec<(DomainId, String)> = Vec::new();
    for section in chunk_sections(sections) {
        let mut section_text = format!("<b>{}</b>", util::html_escape(&section.domain_name));
        for (line, _) in &section.lines {
            section_text.push('\n');
            section_text.push_str(line);
        }

        let addition = section_text.len() + 2;
        if !current.is_empty() && current.len() + addition > MAX_MESSAGE_BYTES {
            messages.push(DigestMessage {
                text: std::mem::take(&mut current),
                notification_ids: std::mem::take(&mut ids),
                domains: std::mem::take(&mut domains),
            });
        }

        if current.is_empty() {
            current.push_str("🔔 <b>Süre uyarısı</b>\n\n");
        } else {
            current.push_str("\n\n");
        }
        current.push_str(&section_text);
        for (_, id) in &section.lines {
            ids.push(*id);
        }
        if !domains
            .iter()
            .any(|(domain_id, _)| *domain_id == section.domain_id)
        {
            domains.push((section.domain_id, section.domain_name.clone()));
        }
    }

    if !current.is_empty() {
        messages.push(DigestMessage {
            text: current,
            notification_ids: ids,
            domains,
        });
    }
    messages
}

fn chunk_sections(sections: Vec<Section>) -> Vec<Section> {
    const MAX_SECTION_BYTES: usize = 1_500;
    const MAX_SECTION_LINES: usize = 10;

    let mut out = Vec::new();
    for section in sections {
        let mut chunk = Vec::new();
        let mut size = 0;
        for line in section.lines {
            let line_size = line.0.len() + 1;
            if !chunk.is_empty()
                && (size + line_size > MAX_SECTION_BYTES || chunk.len() >= MAX_SECTION_LINES)
            {
                out.push(Section {
                    domain_id: section.domain_id,
                    domain_name: section.domain_name.clone(),
                    lines: std::mem::take(&mut chunk),
                });
                size = 0;
            }
            size += line_size;
            chunk.push(line);
        }
        if !chunk.is_empty() {
            out.push(Section {
                domain_id: section.domain_id,
                domain_name: section.domain_name.clone(),
                lines: chunk,
            });
        }
    }
    out
}

pub struct UserDigest {
    pub user_id: UserId,
    pub messages: Vec<DigestMessage>,
}

pub fn build_digests(rows: &[NotificationRow], offset_hours: i32, now: i64) -> Vec<UserDigest> {
    let mut grouped: Vec<(UserId, Vec<NotificationRow>)> = Vec::new();
    for row in rows {
        if let Some((_, group)) = grouped
            .iter_mut()
            .find(|(user_id, _)| *user_id == row.user_id)
        {
            group.push(row.clone());
            continue;
        }
        grouped.push((row.user_id, vec![row.clone()]));
    }

    grouped
        .into_iter()
        .filter_map(|(user_id, group)| {
            let messages = build_user_digest(&group, offset_hours, now);
            if messages.is_empty() {
                None
            } else {
                Some(UserDigest { user_id, messages })
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(values: &[i64]) -> HashSet<i64> {
        values.iter().copied().collect()
    }

    fn row(
        id: i64,
        user_id: UserId,
        domain_id: DomainId,
        kind: NotificationKind,
        expires_at: i64,
        target_host: Option<&str>,
    ) -> NotificationRow {
        NotificationRow {
            id,
            user_id,
            domain_id,
            target_id: None,
            kind,
            subject_key: "x".to_string(),
            expires_at,
            threshold_days: 7,
            attempts: 0,
            domain_name: "example.com".to_string(),
            target_host: target_host.map(ToString::to_string),
        }
    }

    #[test]
    fn sends_smallest_due_threshold() {
        let plan = select_thresholds(14, &[30, 14, 7, 1], &set(&[]));
        assert_eq!(plan.send, Some(14));
        assert_eq!(plan.skip, vec![30]);

        let plan = select_thresholds(13, &[30, 14, 7, 1], &set(&[30]));
        assert_eq!(plan.send, Some(14));
        assert!(plan.skip.is_empty());
    }

    #[test]
    fn skips_already_sent_thresholds() {
        let plan = select_thresholds(7, &[30, 14, 7, 1], &set(&[30, 14, 7]));
        assert_eq!(plan.send, None);

        let plan = select_thresholds(1, &[30, 14, 7, 1], &set(&[30, 14, 7]));
        assert_eq!(plan.send, Some(1));
    }

    #[test]
    fn catches_up_with_one_message() {
        let plan = select_thresholds(5, &[30, 14, 7, 1], &set(&[]));
        assert_eq!(plan.send, Some(7));
        assert_eq!(plan.skip, vec![14, 30]);

        let plan = select_thresholds(100, &[30, 14, 7, 1], &set(&[]));
        assert_eq!(plan.send, None);
    }

    #[test]
    fn does_not_send_larger_threshold_after_smaller_one() {
        let plan = select_thresholds(5, &[90, 30, 14, 7, 1], &set(&[7]));
        assert_eq!(plan.send, None);

        let plan = select_thresholds(5, &[90, 30, 14, 7, 1], &set(&[7, 1]));
        assert_eq!(plan.send, None);
    }

    #[test]
    fn expiry_notification_is_sent_once() {
        let plan = select_thresholds(0, &[7, 1], &set(&[]));
        assert_eq!(plan.send, Some(0));
        assert_eq!(plan.skip, vec![1, 7]);

        let plan = select_thresholds(0, &[7, 1], &set(&[0]));
        assert_eq!(plan.send, None);

        let plan = select_thresholds(0, &[7, 1], &set(&[1]));
        assert_eq!(plan.send, Some(0));
    }

    #[test]
    fn builds_grouped_digest() {
        let now = 1_000_000_000;
        let expires = now + 7 * 86_400;
        let rows = vec![
            row(1, 42, 10, NotificationKind::Domain, expires, None),
            row(
                2,
                42,
                10,
                NotificationKind::Ssl,
                expires,
                Some("api.example.com"),
            ),
            row(
                3,
                42,
                11,
                NotificationKind::Ssl,
                now - 60,
                Some("old.example.org"),
            ),
        ];
        let messages = build_user_digest(&rows, 3, now);
        assert_eq!(messages.len(), 1);
        let message = &messages[0];
        assert_eq!(message.notification_ids, vec![1, 2, 3]);
        assert_eq!(message.domain_ids(), vec![10, 11]);
        assert!(message.text.contains("<b>example.com</b>"));
        assert!(message.text.contains("api.example.com"));
        assert!(message.text.contains("7 gün"));
        assert!(message.text.contains("süresi doldu"));
    }

    #[test]
    fn escapes_html_in_digest() {
        let now = 1_000_000_000;
        let mut item = row(
            1,
            42,
            10,
            NotificationKind::Ssl,
            now + 86_400,
            Some("<evil>"),
        );
        item.domain_name = "<domain>".to_string();
        let messages = build_user_digest(&[item], 3, now);
        assert!(messages[0].text.contains("&lt;domain&gt;"));
        assert!(messages[0].text.contains("&lt;evil&gt;"));
        assert!(!messages[0].text.contains("<evil>"));
    }

    #[test]
    fn splits_long_digests() {
        let now = 1_000_000_000;
        let expires = now + 86_400;
        let rows: Vec<NotificationRow> = (0..120)
            .map(|id| {
                let mut item = row(
                    id,
                    42,
                    id,
                    NotificationKind::Ssl,
                    expires,
                    Some(&format!("host-{id}.example.com")),
                );
                item.domain_name = format!("domain-{id}.example.com");
                item
            })
            .collect();
        let messages = build_user_digest(&rows, 3, now);
        assert!(messages.len() > 1);
        for message in &messages {
            assert!(message.text.len() <= MAX_MESSAGE_BYTES + 200);
            assert!(!message.notification_ids.is_empty());
        }
        let total: usize = messages
            .iter()
            .map(|message| message.notification_ids.len())
            .sum();
        assert_eq!(total, 120);
    }

    #[test]
    fn chunks_giant_domain_section() {
        let now = 1_000_000_000;
        let expires = now + 86_400;
        let rows: Vec<NotificationRow> = (0..500)
            .map(|id| {
                row(
                    id,
                    42,
                    7,
                    NotificationKind::Ssl,
                    expires,
                    Some(&format!("host-{id}.example.com")),
                )
            })
            .collect();
        let messages = build_user_digest(&rows, 3, now);
        assert!(messages.len() > 1);
        for message in &messages {
            assert!(message.text.len() <= MAX_MESSAGE_BYTES + 200);
            assert!(message.text.contains("<b>example.com</b>"));
        }
        let total: usize = messages
            .iter()
            .map(|message| message.notification_ids.len())
            .sum();
        assert_eq!(total, 500);
    }
}
