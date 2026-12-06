use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::util;

#[derive(Clone)]
pub struct Api {
    agent: ureq::Agent,
    poll_agent: ureq::Agent,
    base: String,
    token: String,
}

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("ağ hatası: {0}")]
    Network(String),
    #[error("telegram hatası ({code:?}): {description}")]
    Telegram {
        code: Option<i64>,
        description: String,
        retry_after: Option<u64>,
    },
    #[error("protokol hatası: {0}")]
    Protocol(String),
}

impl ApiError {
    pub fn is_blocked(&self) -> bool {
        match self {
            Self::Telegram {
                code, description, ..
            } => {
                *code == Some(403)
                    || description.to_ascii_lowercase().contains("blocked")
                    || description.to_ascii_lowercase().contains("chat not found")
                    || description
                        .to_ascii_lowercase()
                        .contains("user is deactivated")
                    || description.to_ascii_lowercase().contains("bot was kicked")
            }
            _ => false,
        }
    }

    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Telegram { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    pub fn is_rate_limited(&self) -> bool {
        matches!(
            self,
            Self::Telegram {
                code: Some(429),
                ..
            }
        )
    }

    pub fn is_conflict(&self) -> bool {
        matches!(
            self,
            Self::Telegram {
                code: Some(409),
                ..
            }
        )
    }

    pub fn is_unauthorized(&self) -> bool {
        matches!(
            self,
            Self::Telegram {
                code: Some(401),
                ..
            }
        )
    }
}

impl Api {
    pub fn new(token: impl Into<String>, base: impl Into<String>) -> Self {
        let token = token.into();
        let base = base.into().trim_end_matches('/').to_string();
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)))
            .user_agent("GeekDomainBot/0.1")
            .build();
        let poll_config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(45)))
            .user_agent("GeekDomainBot/0.1")
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
            poll_agent: ureq::Agent::new_with_config(poll_config),
            base,
            token,
        }
    }

    fn url(&self, method: &str) -> String {
        format!("{}/bot{}/{}", self.base, self.token, method)
    }

    fn call<T, P>(&self, method: &str, payload: &P, long_poll: bool) -> Result<T, ApiError>
    where
        T: DeserializeOwned,
        P: Serialize + ?Sized,
    {
        let agent = if long_poll {
            &self.poll_agent
        } else {
            &self.agent
        };
        let mut response = agent
            .post(&self.url(method))
            .send_json(payload)
            .map_err(|error| {
                ApiError::Network(util::sanitize_secret(&error.to_string(), &self.token))
            })?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(2_000_000)
            .read_to_string()
            .map_err(|error| {
                ApiError::Network(util::sanitize_secret(&error.to_string(), &self.token))
            })?;
        let envelope: Envelope<T> = serde_json::from_str(&body).map_err(|error| {
            ApiError::Protocol(util::sanitize_secret(&error.to_string(), &self.token))
        })?;
        if !envelope.ok || status >= 400 {
            return Err(ApiError::Telegram {
                code: envelope.error_code.or_else(|| Some(i64::from(status))),
                description: envelope
                    .description
                    .unwrap_or_else(|| "bilinmeyen Telegram hatası".to_string()),
                retry_after: envelope.parameters.and_then(|params| params.retry_after),
            });
        }
        envelope
            .result
            .ok_or_else(|| ApiError::Protocol("Telegram yanıtında result alanı yok".to_string()))
    }

    pub fn get_me(&self) -> Result<serde_json::Value, ApiError> {
        #[derive(Serialize)]
        struct Empty {}
        self.call("getMe", &Empty {}, false)
    }

    pub fn get_updates(&self, offset: i64, timeout_secs: u64) -> Result<Vec<Update>, ApiError> {
        #[derive(Serialize)]
        struct GetUpdates {
            offset: i64,
            timeout: u64,
            limit: u64,
            allowed_updates: Vec<&'static str>,
        }
        self.call(
            "getUpdates",
            &GetUpdates {
                offset,
                timeout: timeout_secs,
                limit: 100,
                allowed_updates: vec!["message", "callback_query"],
            },
            true,
        )
    }

    pub fn send_message(
        &self,
        chat_id: i64,
        text: &str,
        reply_markup: Option<&InlineKeyboardMarkup>,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct SendMessage<'a> {
            chat_id: i64,
            text: &'a str,
            parse_mode: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            reply_markup: Option<&'a InlineKeyboardMarkup>,
            link_preview_options: LinkPreviewOptions,
        }
        let _: serde_json::Value = self.call(
            "sendMessage",
            &SendMessage {
                chat_id,
                text,
                parse_mode: "HTML",
                reply_markup,
                link_preview_options: LinkPreviewOptions { is_disabled: true },
            },
            false,
        )?;
        Ok(())
    }

    pub fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        reply_markup: Option<&InlineKeyboardMarkup>,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct EditMessageText<'a> {
            chat_id: i64,
            message_id: i64,
            text: &'a str,
            parse_mode: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            reply_markup: Option<&'a InlineKeyboardMarkup>,
            link_preview_options: LinkPreviewOptions,
        }
        let _: serde_json::Value = self.call(
            "editMessageText",
            &EditMessageText {
                chat_id,
                message_id,
                text,
                parse_mode: "HTML",
                reply_markup,
                link_preview_options: LinkPreviewOptions { is_disabled: true },
            },
            false,
        )?;
        Ok(())
    }

    pub fn answer_callback_query(
        &self,
        callback_query_id: &str,
        text: Option<&str>,
        show_alert: bool,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct AnswerCallbackQuery<'a> {
            callback_query_id: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            text: Option<&'a str>,
            show_alert: bool,
        }
        let _: serde_json::Value = self.call(
            "answerCallbackQuery",
            &AnswerCallbackQuery {
                callback_query_id,
                text,
                show_alert,
            },
            false,
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn delete_message(&self, chat_id: i64, message_id: i64) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct DeleteMessage {
            chat_id: i64,
            message_id: i64,
        }
        let _: serde_json::Value = self.call(
            "deleteMessage",
            &DeleteMessage {
                chat_id,
                message_id,
            },
            false,
        )?;
        Ok(())
    }

    pub fn set_my_commands(&self, commands: &[BotCommand]) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct SetMyCommands<'a> {
            commands: &'a [BotCommand],
        }
        let _: serde_json::Value =
            self.call("setMyCommands", &SetMyCommands { commands }, false)?;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct Envelope<T> {
    ok: bool,
    result: Option<T>,
    description: Option<String>,
    error_code: Option<i64>,
    parameters: Option<ResponseParameters>,
}

#[derive(Debug, Deserialize)]
struct ResponseParameters {
    #[serde(default)]
    retry_after: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
struct LinkPreviewOptions {
    is_disabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BotCommand {
    pub command: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct InlineKeyboardMarkup {
    pub inline_keyboard: Vec<Vec<InlineKeyboardButton>>,
}

impl InlineKeyboardMarkup {
    pub fn new(inline_keyboard: Vec<Vec<InlineKeyboardButton>>) -> Self {
        Self { inline_keyboard }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InlineKeyboardButton {
    pub text: String,
    pub callback_data: String,
}

impl InlineKeyboardButton {
    pub fn new(text: impl Into<String>, callback_data: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            callback_data: callback_data.into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Update {
    pub update_id: i64,
    #[serde(default)]
    pub message: Option<Message>,
    #[serde(default)]
    pub callback_query: Option<CallbackQuery>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct Message {
    pub message_id: i64,
    pub chat: Chat,
    #[serde(default)]
    pub from: Option<TgUser>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub date: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Chat {
    pub id: i64,
    #[serde(rename = "type")]
    pub chat_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TgUser {
    pub id: i64,
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CallbackQuery {
    pub id: String,
    pub from: TgUser,
    #[serde(default)]
    pub message: Option<Message>,
    #[serde(default)]
    pub data: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn mock_server(status: u16, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                let read = stream.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&buffer[..pos]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("Content-Length:")
                                .or_else(|| line.strip_prefix("content-length:"))
                        })
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if buffer.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            let reason = if status == 200 { "OK" } else { "Error" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn parses_updates() {
        let base = mock_server(
            200,
            r#"{"ok":true,"result":[{"update_id":10,"message":{"message_id":1,"chat":{"id":42,"type":"private"},"from":{"id":42,"username":"alice"},"text":"/start","date":0}}]}"#,
        );
        let api = Api::new("123:secret", base);
        let updates = api.get_updates(11, 1).unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].update_id, 10);
        assert_eq!(updates[0].message.as_ref().unwrap().chat.id, 42);
    }

    #[test]
    fn parses_rate_limit_error() {
        let base = mock_server(
            429,
            r#"{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 5","parameters":{"retry_after":5}}"#,
        );
        let api = Api::new("123:secret", base);
        let error = api.send_message(1, "hi", None).unwrap_err();
        assert!(error.is_rate_limited());
        assert_eq!(error.retry_after(), Some(5));
    }

    #[test]
    fn detects_blocked_user() {
        let base = mock_server(
            403,
            r#"{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}"#,
        );
        let api = Api::new("123:secret", base);
        let error = api.send_message(1, "hi", None).unwrap_err();
        assert!(error.is_blocked());
    }

    #[test]
    fn sends_message_payload() {
        let base = mock_server(200, r#"{"ok":true,"result":{"message_id":5}}"#);
        let api = Api::new("123:secret", base);
        let markup =
            InlineKeyboardMarkup::new(vec![vec![InlineKeyboardButton::new("Geri", "menu")]]);
        api.send_message(1, "hello", Some(&markup)).unwrap();
    }
}
