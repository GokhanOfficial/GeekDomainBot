use crate::model::{DomainId, DomainListItem, Target, TargetId};
use crate::telegram::{InlineKeyboardButton, InlineKeyboardMarkup};
use crate::util;

fn button(text: impl Into<String>, data: impl Into<String>) -> InlineKeyboardButton {
    InlineKeyboardButton::new(text, data)
}

pub fn main_menu() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![button("➕ Domain Ekle", "add")],
        vec![button("📋 Domainlerim", "list:0")],
        vec![button("❓ Yardım", "help")],
    ])
}

pub fn back_to_menu() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![button("⬅️ Ana Menü", "menu")]])
}

pub fn start_over() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![button("🚀 Başla", "menu")]])
}

pub fn add_prompt() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![button("⬅️ Ana Menü", "menu")]])
}

pub fn domain_list(
    items: &[DomainListItem],
    page: usize,
    has_prev: bool,
    has_next: bool,
) -> InlineKeyboardMarkup {
    let mut rows = Vec::new();
    for item in items {
        let expiry = match item.domain.expires_at {
            Some(expires_at) => format!("{}g", util::remaining_days(expires_at, util::now())),
            None => "?".to_string(),
        };
        let label = format!(
            "{} · {} · {} SSL",
            item.domain.name, expiry, item.target_count
        );
        rows.push(vec![button(
            util::truncate_chars(&label, 60),
            format!("d:{}:{}", item.domain.id, page),
        )]);
    }

    let mut navigation = Vec::new();
    if has_prev {
        navigation.push(button(
            "⬅️ Önceki",
            format!("list:{}", page.saturating_sub(1)),
        ));
    }
    if has_next {
        navigation.push(button("Sonraki ➡️", format!("list:{}", page + 1)));
    }
    if !navigation.is_empty() {
        rows.push(navigation);
    }
    rows.push(vec![button("➕ Domain Ekle", "add")]);
    rows.push(vec![button("⬅️ Ana Menü", "menu")]);
    InlineKeyboardMarkup::new(rows)
}

pub fn domain_detail(domain_id: DomainId, page: usize, target_count: i64) -> InlineKeyboardMarkup {
    let mut rows = vec![
        vec![
            button("🔄 Şimdi Kontrol Et", format!("chk:{domain_id}:{page}")),
            button(
                "➕ SSL / Subdomain Ekle",
                format!("sadd:{domain_id}:{page}"),
            ),
        ],
        vec![button(
            "🔔 Bildirim Günleri",
            format!("nd:{domain_id}:{page}"),
        )],
    ];
    if target_count >= 2 {
        rows.push(vec![button(
            "🗑 SSL Hedefi Sil",
            format!("sdelmenu:{domain_id}:{page}"),
        )]);
    }
    rows.push(vec![button(
        "🗑 Domaini Sil",
        format!("del:{domain_id}:{page}"),
    )]);
    rows.push(vec![button("⬅️ Domainler", format!("list:{page}"))]);
    InlineKeyboardMarkup::new(rows)
}

pub fn notification_days(domain_id: DomainId, days: &[i64], page: usize) -> InlineKeyboardMarkup {
    let mut rows = Vec::new();
    let all = crate::model::ALLOWED_NOTIFICATION_DAYS;
    for chunk in all.chunks(3) {
        let mut row = Vec::new();
        for day in chunk {
            let selected = days.contains(day);
            let text = if selected {
                format!("✅ {day}")
            } else {
                format!("▫️ {day}")
            };
            let state = i64::from(selected);
            row.push(button(text, format!("nt:{domain_id}:{day}:{state}:{page}")));
        }
        rows.push(row);
    }
    rows.push(vec![button(
        "⬅️ Domain Detayı",
        format!("d:{domain_id}:{page}"),
    )]);
    InlineKeyboardMarkup::new(rows)
}

pub fn add_target_prompt(domain_id: DomainId, page: usize) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![button(
        "⬅️ Domain Detayı",
        format!("d:{domain_id}:{page}"),
    )]])
}

pub fn ssl_delete_menu(
    domain_id: DomainId,
    targets: &[Target],
    page: usize,
) -> InlineKeyboardMarkup {
    let mut rows = Vec::new();
    for target in targets {
        rows.push(vec![button(
            util::truncate_chars(&target.host, 58),
            format!("sdel:{domain_id}:{}:{page}", target.id),
        )]);
    }
    rows.push(vec![button(
        "⬅️ Domain Detayı",
        format!("d:{domain_id}:{page}"),
    )]);
    InlineKeyboardMarkup::new(rows)
}

pub fn ssl_delete_confirm(
    domain_id: DomainId,
    target_id: TargetId,
    page: usize,
) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![button(
            "✅ Evet, sil",
            format!("sdelok:{domain_id}:{target_id}:{page}"),
        )],
        vec![button("❌ Vazgeç", format!("d:{domain_id}:{page}"))],
    ])
}

pub fn domain_delete_confirm(domain_id: DomainId, page: usize) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![button("✅ Evet, sil", format!("delok:{domain_id}:{page}"))],
        vec![button("❌ Vazgeç", format!("d:{domain_id}:{page}"))],
    ])
}

pub fn help() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![button("🗑 Verilerimi Sil", "delall")],
        vec![button("⬅️ Ana Menü", "menu")],
    ])
}

pub fn delete_all_confirm() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![button("✅ Evet, tümünü sil", "delallok")],
        vec![button("❌ Vazgeç", "help")],
    ])
}

pub fn check_result(domain_id: DomainId) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![button("🔍 Domain Detayı", format!("d:{domain_id}:0"))],
        vec![button("📋 Domainlerim", "list:0")],
    ])
}

pub fn digest(domains: &[(DomainId, String)]) -> InlineKeyboardMarkup {
    let mut rows = Vec::new();
    for (domain_id, name) in domains.iter().take(8) {
        rows.push(vec![button(
            util::truncate_chars(&format!("🔍 {name}"), 60),
            format!("d:{domain_id}:0"),
        )]);
    }
    rows.push(vec![button("📋 Domainlerim", "list:0")]);
    InlineKeyboardMarkup::new(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(markup: &InlineKeyboardMarkup) -> Vec<String> {
        markup
            .inline_keyboard
            .iter()
            .flatten()
            .map(|button| button.callback_data.clone())
            .collect()
    }

    #[test]
    fn notification_buttons_have_six_days_and_state() {
        let markup = notification_days(5, &[7, 1], 0);
        let data = flat(&markup);
        assert_eq!(
            data,
            vec![
                "nt:5:1:1:0",
                "nt:5:3:0:0",
                "nt:5:7:1:0",
                "nt:5:14:0:0",
                "nt:5:30:0:0",
                "nt:5:90:0:0",
                "d:5:0",
            ]
        );
    }

    #[test]
    fn callback_data_fits_telegram_limit() {
        let markups = vec![
            main_menu(),
            domain_detail(9_999_999_999, 12, 20),
            notification_days(9_999_999_999, &[1, 3, 7, 14, 30, 90], 12),
            ssl_delete_confirm(9_999_999_999, 9_999_999_999, 12),
            domain_delete_confirm(9_999_999_999, 12),
        ];
        for markup in markups {
            for data in flat(&markup) {
                assert!(util::callback_data_valid(&data), "{data}");
            }
        }
    }
}
