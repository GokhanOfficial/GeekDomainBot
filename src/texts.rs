use crate::model::{DomainDetail, Stats, Target};
use crate::util;

pub fn main_menu(domains: i64, targets: i64) -> String {
    format!(
        "👋 <b>GeekDomainBot</b>\n\n\
         Domainlerinizin ve SSL sertifikalarınızın süresini takip eder.\n\n\
         📊 {domains} domain · {targets} SSL hedefi"
    )
}

pub fn add_domain_prompt() -> String {
    "➕ <b>Domain Ekle</b>\n\n\
     Takip etmek istediğiniz domaini yazın.\n\
     Örnek: <code>example.com</code> veya <code>https://example.com</code>\n\n\
     Alt domain yazarsanız ana domain de otomatik eklenir."
        .to_string()
}

pub fn add_domain_result(
    domain: &str,
    hosts: &[String],
    created_domain: bool,
    existing_targets: &[String],
) -> String {
    let escaped = util::html_escape(domain);
    let mut text = if created_domain {
        format!("✅ <b>{escaped}</b> takibe alındı.")
    } else if hosts.is_empty() {
        format!("ℹ️ <b>{escaped}</b> zaten takipte; eklenecek yeni hedef yok.")
    } else {
        format!("✅ <b>{escaped}</b> için yeni SSL hedefi eklendi.")
    };

    if !hosts.is_empty() {
        text.push_str("\n\n🔐 Yeni SSL hedefleri:");
        for host in hosts {
            let label = if host == domain {
                "ana domain".to_string()
            } else {
                "subdomain".to_string()
            };
            text.push_str(&format!(
                "\n• <code>{}</code> ({label})",
                util::html_escape(host)
            ));
        }
    }

    if !existing_targets.is_empty() {
        text.push_str(&format!(
            "\n\nℹ️ {} hedef zaten takipteydi.",
            existing_targets.len()
        ));
    }

    if created_domain || !hosts.is_empty() {
        text.push_str("\n\n🔄 Kontroller başlatıldı; sonuç ayrı mesajla gelecek.");
    }
    text
}

pub fn invalid_domain(error: &str) -> String {
    format!(
        "❌ {}\n\nTekrar deneyin veya /cancel yazın.",
        util::html_escape(error)
    )
}

pub fn domain_limit(limit: i64) -> String {
    format!("❌ Domain limitine ulaştınız ({limit}). Devam etmek için önce bir domain silin.")
}

pub fn target_limit(limit: i64) -> String {
    format!("❌ SSL hedef limitine ulaştınız ({limit}). Önce bir SSL hedefi silin.")
}

pub fn domain_list_header() -> String {
    "📋 <b>Domainlerim</b>\n\nBir domain seçin:".to_string()
}

pub fn domain_list_empty() -> String {
    "📋 <b>Domainlerim</b>\n\nHenüz takip ettiğiniz domain yok.".to_string()
}

pub fn domain_detail(
    detail: &DomainDetail,
    offset_hours: i32,
    now: i64,
    target_limit: i64,
) -> String {
    let domain = &detail.domain;
    let mut text = format!("<b>{}</b>\n\n", util::html_escape(&domain.name));

    match domain.expires_at {
        Some(expires_at) => {
            text.push_str(&format!(
                "🌐 Domain: {} ({})\n",
                util::format_date(expires_at, offset_hours),
                util::remaining_label(expires_at, now)
            ));
        }
        None => {
            text.push_str("🌐 Domain: bilinmiyor\n");
        }
    }

    let days: Vec<String> = detail
        .notification_days
        .iter()
        .map(ToString::to_string)
        .collect();
    text.push_str(&format!("🔔 Bildirim: {} gün kala\n", days.join(", ")));

    match domain.last_checked_at {
        Some(last_checked_at) => {
            text.push_str(&format!(
                "🕒 Son kontrol: {}\n",
                util::humanize_ago(last_checked_at, now)
            ));
        }
        None => text.push_str("🕒 Son kontrol: henüz yapılmadı\n"),
    }

    if domain.expires_at.is_none()
        && let Some(error) = &domain.last_error
    {
        text.push_str(&format!("⚠️ {}\n", error_text(error)));
    }

    text.push_str(&format!(
        "\n🔐 <b>SSL hedefleri</b> ({}/{target_limit}):\n",
        detail.targets.len()
    ));

    if detail.targets.is_empty() {
        text.push_str("• Henüz SSL hedefi yok.\n");
    }

    for target in &detail.targets {
        text.push_str(&target_line(target, offset_hours, now));
        text.push('\n');
    }

    if text.len() > 3_800 {
        let mut cut = 3_800;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        if let Some(newline) = text.rfind('\n') {
            text.truncate(newline);
        }
        text.push_str("\n<i>… liste kısaltıldı</i>");
    }

    text.trim_end().to_string()
}

fn target_line(target: &Target, offset_hours: i32, now: i64) -> String {
    let host = util::html_escape(&util::truncate_chars(&target.host, 60));
    match target.expires_at {
        Some(expires_at) => {
            let mut line = format!(
                "• <code>{host}</code> — {} ({})",
                util::format_date(expires_at, offset_hours),
                util::remaining_label(expires_at, now)
            );
            match target.cert_covers_host {
                Some(true) => line.push_str(" ✅"),
                Some(false) => line.push_str(" ⚠️ kapsam dışı"),
                None => {}
            }
            line
        }
        None => {
            let mut line = format!("• <code>{host}</code> — kontrol edilemedi ⚠️");
            if let Some(error) = &target.last_error {
                line.push_str(&format!("\n  <i>{}</i>", error_text(error)));
            }
            line
        }
    }
}

pub fn notification_days(domain: &str, days: &[i64]) -> String {
    let selected = days
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "🔔 <b>Bildirim günleri — {}</b>\n\n\
         Seçili: {selected}\n\
         En az bir gün seçili kalmalıdır.\n\n\
         Bu ayarlar domain ve tüm SSL hedefleri için geçerlidir.",
        util::html_escape(domain)
    )
}

pub fn add_target_prompt(domain: &str) -> String {
    format!(
        "➕ <b>SSL / Subdomain Ekle</b>\n\n\
         <code>{}</code> altındaki host'u yazın.\n\
         Örnek: <code>api.{}</code>",
        util::html_escape(domain),
        util::html_escape(domain)
    )
}

pub fn target_added(host: &str) -> String {
    format!(
        "✅ <code>{}</code> SSL hedefi olarak eklendi.\n\n🔄 Kontrol başlatıldı; sonuç ayrı mesajla gelecek.",
        util::html_escape(host)
    )
}

pub fn target_exists(host: &str) -> String {
    format!(
        "ℹ️ <code>{}</code> zaten SSL hedefi olarak takipte.",
        util::html_escape(host)
    )
}

pub fn ssl_delete_menu(domain: &str) -> String {
    format!(
        "🗑 <b>SSL hedefi sil — {}</b>\n\nSilmek istediğiniz hedefi seçin:",
        util::html_escape(domain)
    )
}

pub fn ssl_delete_confirm(host: &str) -> String {
    format!(
        "🗑 <b>SSL hedefini sil</b>\n\n<code>{}</code> takipten çıkarılacak.\nDevam edilsin mi?",
        util::html_escape(host)
    )
}

pub fn domain_delete_confirm(domain: &str) -> String {
    format!(
        "🗑 <b>Domaini sil</b>\n\n<code>{}</code> ve tüm SSL hedefleri silinecek.\nBu işlem geri alınamaz.",
        util::html_escape(domain)
    )
}

pub fn help(domain_limit: i64, target_limit: i64) -> String {
    format!(
        "❓ <b>Yardım</b>\n\n\
         • <b>Domain Ekle</b> ile domain veya alt domain yazın.\n\
         • Alt domain eklerseniz ana domain de otomatik takip edilir.\n\
         • Domain bitiş tarihi RDAP, gerekirse WHOIS üzerinden alınır.\n\
         • SSL bitiş tarihi yalnızca <b>443</b> portundan okunur.\n\
         • SSL sertifikası domaini kapsamıyorsa detayda uyarı görünür.\n\
         • Bildirim günleri domain bazındadır; tüm SSL hedeflerine uygulanır.\n\
         • Limitler: {domain_limit} domain, domain başına {target_limit} SSL hedefi.\n\
         • Bot yalnızca özel sohbetlerde çalışır.\n\n\
         Komutlar: /start, /help, /cancel"
    )
}

pub fn delete_all_confirm() -> String {
    "🗑 <b>Verilerimi sil</b>\n\n\
     Tüm domainleriniz, SSL hedefleriniz ve bildirim ayarlarınız kalıcı olarak silinecek.\n\
     Bu işlem geri alınamaz."
        .to_string()
}

pub fn deleted_all() -> String {
    "✅ Tüm verileriniz silindi.\n\nYeniden başlamak için /start yazabilirsiniz.".to_string()
}

pub fn cancelled() -> String {
    "İşlem iptal edildi.".to_string()
}

pub fn group_only() -> String {
    "Bu bot yalnızca özel mesajlarda çalışır. Lütfen bota özel mesajdan yazın.".to_string()
}

pub fn unknown_command() -> String {
    "Bilinmeyen komut. Menü için /start yazın.".to_string()
}

pub fn choose_action() -> String {
    "Bir işlem seçin veya menü için /start yazın.".to_string()
}

pub fn rate_limited() -> String {
    "⏳ Çok fazla istek. Lütfen biraz sonra tekrar deneyin.".to_string()
}

pub fn check_started() -> String {
    "🔄 Kontrol başlatıldı.".to_string()
}

pub fn stale_callback() -> String {
    "⚠️ Bu işlem artık geçerli değil. Menüyü yenileyin.".to_string()
}

pub fn generic_error() -> String {
    "Bir hata oluştu, lütfen tekrar deneyin.".to_string()
}

pub fn queue_full() -> String {
    "Kontrol kuyruğu dolu, biraz sonra tekrar deneyin.".to_string()
}

pub fn check_too_soon() -> String {
    "Bu domain 60 saniyede bir kontrol edilebilir.".to_string()
}

pub fn last_target_required() -> String {
    "En az bir SSL hedefi kalmalıdır.".to_string()
}

pub fn days_updated() -> String {
    "Bildirim günleri güncellendi.".to_string()
}

pub fn target_deleted() -> String {
    "SSL hedefi silindi.".to_string()
}

pub fn domain_deleted() -> String {
    "Domain silindi.".to_string()
}

pub fn all_deleted() -> String {
    "Tüm veriler silindi.".to_string()
}

pub fn last_day_required() -> String {
    "En az bir bildirim günü seçili kalmalıdır.".to_string()
}

pub fn target_check_result(
    host: &str,
    expires_at: Option<i64>,
    covers_host: Option<bool>,
    error: Option<&str>,
    offset_hours: i32,
    now: i64,
) -> String {
    let host = util::html_escape(host);
    match expires_at {
        Some(expires_at) => {
            let mut text = format!(
                "✅ <b>{host}</b>\n🔐 SSL bitişi: {} ({})",
                util::format_date(expires_at, offset_hours),
                util::remaining_label(expires_at, now)
            );
            match covers_host {
                Some(true) => text.push_str("\n✅ Sertifika bu host'u kapsıyor."),
                Some(false) => text.push_str("\n⚠️ Sertifika bu host'u kapsamıyor."),
                None => {}
            }
            text
        }
        None => {
            let reason = error.map(error_text).unwrap_or("sertifika okunamadı");
            format!("⚠️ <b>{host}</b>\nSSL kontrol edilemedi: {reason}")
        }
    }
}

pub fn manual_check_header(domain: &str) -> String {
    format!("🔄 <b>{}</b> kontrol sonucu", util::html_escape(domain))
}

pub fn manual_domain_line(
    expires_at: Option<i64>,
    error: Option<&str>,
    offset_hours: i32,
    now: i64,
) -> String {
    match expires_at {
        Some(expires_at) => format!(
            "🌐 Domain: {} ({})",
            util::format_date(expires_at, offset_hours),
            util::remaining_label(expires_at, now)
        ),
        None => format!(
            "🌐 Domain: ⚠️ {}",
            error.map(error_text).unwrap_or("kontrol edilemedi")
        ),
    }
}

pub fn manual_target_line(
    host: &str,
    expires_at: Option<i64>,
    covers_host: Option<bool>,
    error: Option<&str>,
    offset_hours: i32,
    now: i64,
) -> String {
    let host = util::html_escape(host);
    match expires_at {
        Some(expires_at) => {
            let mut line = format!(
                "🔐 <code>{host}</code>: {} ({})",
                util::format_date(expires_at, offset_hours),
                util::remaining_label(expires_at, now)
            );
            match covers_host {
                Some(true) => line.push_str(" ✅"),
                Some(false) => line.push_str(" ⚠️ kapsam dışı"),
                None => {}
            }
            line
        }
        None => format!(
            "🔐 <code>{host}</code>: ⚠️ {}",
            error.map(error_text).unwrap_or("kontrol edilemedi")
        ),
    }
}

pub fn chunk_lines(header: &str, lines: &[String]) -> Vec<String> {
    const MAX_BYTES: usize = 3_800;
    let mut messages = Vec::new();
    let mut current = header.to_string();
    let mut has_line = false;

    for line in lines {
        if has_line && current.len() + 1 + line.len() > MAX_BYTES {
            messages.push(current);
            current = format!("{header} (devam)");
        }
        current.push('\n');
        current.push_str(line);
        has_line = true;
    }

    if has_line {
        messages.push(current);
    }
    messages
}

pub fn stats(stats: &Stats) -> String {
    format!(
        "📊 <b>İstatistikler</b>\n\n\
         Kullanıcı: {}\n\
         Engelli: {}\n\
         Domain: {}\n\
         SSL hedefi: {}\n\
         Bekleyen bildirim: {}\n\
         Başarısız bildirim: {}",
        stats.users,
        stats.blocked_users,
        stats.domains,
        stats.targets,
        stats.pending_notifications,
        stats.failed_notifications
    )
}

pub fn error_text(code: &str) -> &'static str {
    match code {
        "not_found" => "domain kaydı bulunamadı",
        "no_expiry" => "bitiş tarihi alınamadı",
        "rate_limited" => "sorgu limiti nedeniyle beklemede",
        "timeout" => "zaman aşımı",
        "network" => "bağlantı hatası",
        "parse" => "gelen yanıt okunamadı",
        "blocked" => "güvenlik nedeniyle kontrol edilmedi",
        "blocked_user" => "kullanıcı botu engelledi",
        "too_long" => "mesaj çok uzun",
        _ => "kontrol tamamlanamadı",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Domain;

    fn detail() -> DomainDetail {
        DomainDetail {
            domain: Domain {
                id: 1,
                user_id: 42,
                name: "example.com".to_string(),
                expires_at: Some(1_000_000_000),
                last_checked_at: Some(999_999_000),
                next_check_at: 1_000_000_000,
                fail_count: 0,
                last_error: None,
                created_at: 999_000_000,
            },
            targets: vec![
                Target {
                    id: 1,
                    domain_id: 1,
                    host: "example.com".to_string(),
                    expires_at: Some(1_000_000_000),
                    last_checked_at: Some(999_999_000),
                    next_check_at: 1_000_000_000,
                    fail_count: 0,
                    last_error: None,
                    cert_covers_host: Some(true),
                    created_at: 999_000_000,
                },
                Target {
                    id: 2,
                    domain_id: 1,
                    host: "api.example.com".to_string(),
                    expires_at: None,
                    last_checked_at: None,
                    next_check_at: 1_000_000_000,
                    fail_count: 1,
                    last_error: Some("network".to_string()),
                    cert_covers_host: None,
                    created_at: 999_000_000,
                },
            ],
            notification_days: vec![7, 1],
        }
    }

    #[test]
    fn renders_domain_detail() {
        let text = domain_detail(&detail(), 3, 999_999_000, 20);
        assert!(text.contains("<b>example.com</b>"));
        assert!(text.contains("🔔 Bildirim: 7, 1 gün kala"));
        assert!(text.contains("api.example.com"));
        assert!(text.contains("bağlantı hatası"));
    }

    #[test]
    fn escapes_user_supplied_domain() {
        let mut detail = detail();
        detail.domain.name = "<script>".to_string();
        let text = domain_detail(&detail, 3, 0, 20);
        assert!(!text.contains("<script>"));
        assert!(text.contains("&lt;script&gt;"));
    }

    #[test]
    fn caps_long_detail_messages() {
        let mut detail = detail();
        detail.targets = (0..20)
            .map(|id| Target {
                id,
                domain_id: 1,
                host: format!("very-long-subdomain-name-{id}.example.com"),
                expires_at: Some(1_000_000_000),
                last_checked_at: None,
                next_check_at: 0,
                fail_count: 0,
                last_error: Some("network".to_string()),
                cert_covers_host: Some(false),
                created_at: 0,
            })
            .collect();
        let text = domain_detail(&detail, 3, 0, 20);
        assert!(text.len() <= 4_000, "len={}", text.len());
        assert!(text.is_char_boundary(text.len()));
    }
}
