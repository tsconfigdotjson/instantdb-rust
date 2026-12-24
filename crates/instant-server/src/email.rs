//! Magic-code email delivery (legacy magic_code_auth.clj).
//!
//! Delivery is a provider seam selected by `EMAIL_PROVIDER`:
//!   - `log` (default): print the code to the server log, as before.
//!   - `cloudflare`: send via the Cloudflare Email Service REST API
//!     (POST /accounts/{account_id}/email/sending/send), configured with
//!     `CLOUDFLARE_ACCOUNT_ID` + `CLOUDFLARE_API_TOKEN`.
//!   - `postmark`: send through Postmark's Messages API with the server token
//!     from `POSTMARK_SERVER_TOKEN` (or legacy's `POSTMARK_TOKEN`).
//!   - `smtp`: send through a generic SMTP relay configured with `SMTP_HOST`,
//!     `SMTP_PORT`, `SMTP_USERNAME` / `SMTP_PASSWORD` and `SMTP_TLS`.
//!
//! The send path honors per-app `app_email_templates` (email_type
//! 'magic-code', placeholders {code} {app_title} {user_email} {expiration})
//! and `app_email_senders` (custom sender only when verified), falling back
//! to the legacy default subject/body. Delivery is fire-and-forget: the
//! HTTP response is `{"sent": true}` no matter what happens here.

use std::sync::Arc;

#[cfg(not(target_os = "emscripten"))]
use lettre::{
    message::{header::ContentType, Mailbox},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
    },
    Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use sqlx::Row;
use uuid::Uuid;

use crate::state::{env_nonblank, AppState};

pub enum EmailProvider {
    Log,
    Cloudflare {
        account_id: String,
        api_token: String,
        client: reqwest::Client,
    },
    Postmark {
        server_token: String,
        client: reqwest::Client,
    },
    #[cfg(not(target_os = "emscripten"))]
    Smtp {
        transport: Box<AsyncSmtpTransport<Tokio1Executor>>,
    },
}

#[cfg(not(target_os = "emscripten"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmtpTls {
    Starttls,
    Implicit,
    None,
}

#[cfg(not(target_os = "emscripten"))]
impl SmtpTls {
    fn parse(value: Option<&str>) -> Result<Self, String> {
        match value
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("starttls")
            .to_ascii_lowercase()
            .as_str()
        {
            "starttls" => Ok(Self::Starttls),
            "implicit" | "tls" | "ssl" => Ok(Self::Implicit),
            "none" | "plain" => Ok(Self::None),
            other => Err(format!(
                "unknown SMTP_TLS {other:?} (expected starttls, implicit, or none)"
            )),
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Starttls => 587,
            Self::Implicit => 465,
            Self::None => 25,
        }
    }
}

#[cfg(not(target_os = "emscripten"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SmtpConfig {
    host: String,
    port: u16,
    tls: SmtpTls,
    username: Option<String>,
    password: Option<String>,
}

#[cfg(not(target_os = "emscripten"))]
impl SmtpConfig {
    fn from_env() -> Result<Self, String> {
        let host = env_nonblank("SMTP_HOST").ok_or_else(|| "SMTP_HOST is unset".to_string())?;
        let tls = SmtpTls::parse(env_nonblank("SMTP_TLS").as_deref())?;
        let port = smtp_port(env_nonblank("SMTP_PORT").as_deref(), tls)?;
        let username = env_nonblank("SMTP_USERNAME");
        let password = env_nonblank("SMTP_PASSWORD");
        if username.is_some() != password.is_some() {
            return Err("SMTP_USERNAME and SMTP_PASSWORD must be set together".into());
        }
        Ok(Self {
            host,
            port,
            tls,
            username,
            password,
        })
    }

    fn into_transport(self) -> Result<AsyncSmtpTransport<Tokio1Executor>, String> {
        let tls = match self.tls {
            SmtpTls::Starttls => Tls::Required(
                TlsParameters::new(self.host.clone())
                    .map_err(|e| format!("SMTP TLS setup failed: {e}"))?,
            ),
            SmtpTls::Implicit => Tls::Wrapper(
                TlsParameters::new(self.host.clone())
                    .map_err(|e| format!("SMTP TLS setup failed: {e}"))?,
            ),
            SmtpTls::None => Tls::None,
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&self.host)
            .port(self.port)
            .tls(tls);
        if let (Some(username), Some(password)) = (self.username, self.password) {
            builder = builder.credentials(Credentials::new(username, password));
        }
        Ok(builder.build())
    }
}

#[cfg(not(target_os = "emscripten"))]
fn smtp_port(value: Option<&str>, tls: SmtpTls) -> Result<u16, String> {
    match value {
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| format!("SMTP_PORT {raw:?} is not a port number")),
        None => Ok(tls.default_port()),
    }
}

pub struct EmailConfig {
    pub provider: EmailProvider,
    /// Default (always-verified) sender address, same env var as legacy.
    pub default_sender_email: String,
}

impl EmailConfig {
    pub fn from_env() -> Self {
        let default_sender_email = crate::state::env_nonblank("INSTANT_APP_EMAIL_SENDER_EMAIL")
            .unwrap_or_else(|| "verify@auth-pm.instantdb.com".into());
        let provider_name = env_nonblank("EMAIL_PROVIDER").map(|v| v.to_ascii_lowercase());
        let provider = match provider_name.as_deref() {
            Some("cloudflare") => {
                let account_id = std::env::var("CLOUDFLARE_ACCOUNT_ID").unwrap_or_default();
                let api_token = std::env::var("CLOUDFLARE_API_TOKEN").unwrap_or_default();
                if account_id.is_empty() || api_token.is_empty() {
                    tracing::warn!(
                        "EMAIL_PROVIDER=cloudflare but CLOUDFLARE_ACCOUNT_ID or \
                         CLOUDFLARE_API_TOKEN is unset; falling back to log-only delivery"
                    );
                    EmailProvider::Log
                } else {
                    EmailProvider::Cloudflare {
                        account_id,
                        api_token,
                        client: reqwest::Client::new(),
                    }
                }
            }
            Some("postmark") => {
                let server_token = env_nonblank("POSTMARK_SERVER_TOKEN")
                    .or_else(|| env_nonblank("POSTMARK_TOKEN"));
                match server_token {
                    Some(server_token) => EmailProvider::Postmark {
                        server_token,
                        client: reqwest::Client::new(),
                    },
                    None => {
                        tracing::warn!(
                            "EMAIL_PROVIDER=postmark but POSTMARK_SERVER_TOKEN or \
                             POSTMARK_TOKEN is unset; falling back to log-only delivery"
                        );
                        EmailProvider::Log
                    }
                }
            }
            // SMTP needs TLS sockets, which the Workers build does not have
            #[cfg(not(target_os = "emscripten"))]
            Some("smtp") => match SmtpConfig::from_env().and_then(SmtpConfig::into_transport) {
                Ok(transport) => EmailProvider::Smtp {
                    transport: Box::new(transport),
                },
                Err(e) => {
                    tracing::warn!(
                        "EMAIL_PROVIDER=smtp is not configured ({e}); falling back to \
                         log-only delivery"
                    );
                    EmailProvider::Log
                }
            },
            Some("log") | None => EmailProvider::Log,
            Some(other) => {
                tracing::warn!("Unknown EMAIL_PROVIDER {other:?}; using log-only delivery");
                EmailProvider::Log
            }
        };
        EmailConfig {
            provider,
            default_sender_email,
        }
    }

    /// A configured provider whose every send fails: nothing listens on port 1.
    #[cfg(test)]
    pub fn unreachable() -> Self {
        let smtp = SmtpConfig {
            host: "127.0.0.1".into(),
            port: 1,
            tls: SmtpTls::None,
            username: None,
            password: None,
        };
        EmailConfig {
            provider: EmailProvider::Smtp {
                transport: Box::new(smtp.into_transport().expect("plaintext transport")),
            },
            default_sender_email: "verify@example.com".into(),
        }
    }
}

struct RenderedEmail {
    sender_name: String,
    sender_email: String,
    to: String,
    subject: String,
    html: String,
}

/// Kick off delivery of a magic-code email. Never blocks the caller on the
/// network and never fails the request: template lookup + send run in a
/// spawned task and errors are only logged.
pub fn deliver_magic_code(
    state: &Arc<AppState>,
    app_id: Uuid,
    app_title: &str,
    email: &str,
    code: &str,
) {
    // Log-only mode keeps the exact legacy-stub behavior, synchronously.
    if matches!(state.email.provider, EmailProvider::Log) {
        tracing::info!("magic code for {email} (app {app_id}): {code}");
        println!("MAGIC CODE for {email}: {code}");
        return;
    }
    let state = state.clone();
    let app_title = app_title.to_string();
    let email = email.to_string();
    let code = code.to_string();
    tokio::spawn(async move {
        if let Err(e) = send_magic_code_email(&state, app_id, &app_title, &email, &code).await {
            tracing::warn!("magic-code email to {email} (app {app_id}) failed: {e}");
        }
    });
}

/// Dashboard login code (legacy dash/routes.clj:276-286): logged when no
/// provider is configured, otherwise sent from the default sender.
pub fn deliver_dashboard_magic_code(state: &Arc<AppState>, email: &str, code: &str) {
    if matches!(state.email.provider, EmailProvider::Log) {
        tracing::info!("INSTANT DASHBOARD LOGIN CODE for {email}: {code}");
        println!("DASHBOARD LOGIN CODE for {email}: {code}");
        return;
    }
    let state = state.clone();
    let email = email.to_string();
    let code = code.to_string();
    tokio::spawn(async move {
        let msg = RenderedEmail {
            sender_name: "Instant".to_string(),
            sender_email: state.email.default_sender_email.clone(),
            to: email.clone(),
            subject: format!("{code} is your Instant verification code"),
            html: default_body(&[
                ("code", &code),
                ("app_title", "Instant"),
                ("user_email", &email),
                ("expiration", "10 minutes"),
            ]),
        };
        if let Err(e) = send(&state, &msg).await {
            tracing::warn!("dashboard magic-code email to {email} failed: {e}");
        }
    });
}

/// Legacy `magic-code-auth/send-test!` (magic_code_auth.clj:138-168): render
/// the dashboard's draft template with sample params and send it to `to`;
/// a custom sender is used only when it is verified for the app, else the
/// default sender.
#[allow(clippy::too_many_arguments)]
pub async fn send_test_email(
    state: &AppState,
    app_id: Uuid,
    app_title: &str,
    to: &str,
    subject: &str,
    body: &str,
    sender_email: Option<String>,
    sender_name: Option<String>,
) -> Result<(), String> {
    let expiration = friendly_expiration(
        magic_code_expiry_minutes(state, app_id)
            .await
            .map_err(|e| e.to_string())?,
    );
    let params: [(&str, &str); 4] = [
        ("code", "123456"),
        ("app_title", app_title),
        ("user_email", to),
        ("expiration", &expiration),
    ];
    let default_sender = state.email.default_sender_email.clone();
    let sender_email = match sender_email {
        Some(custom) if custom != default_sender => {
            let verified = sqlx::query(
                "SELECT 1 AS x FROM app_email_senders s
                   JOIN app_email_verifications v ON v.sender_id = s.id AND v.app_id = $1
                  WHERE s.email = $2 AND v.verified",
            )
            .bind(app_id)
            .bind(&custom)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| e.to_string())?
            .is_some();
            if verified {
                custom
            } else {
                default_sender
            }
        }
        _ => default_sender,
    };
    let msg = RenderedEmail {
        sender_name: sender_name.unwrap_or_else(|| app_title.to_string()),
        sender_email,
        to: to.to_string(),
        subject: template_replace(subject, &params, false),
        html: template_replace(body, &params, true),
    };
    send(state, &msg).await
}

async fn send_magic_code_email(
    state: &AppState,
    app_id: Uuid,
    app_title: &str,
    email: &str,
    code: &str,
) -> Result<(), String> {
    let msg = render_magic_code_email(state, app_id, app_title, email, code)
        .await
        .map_err(|e| format!("render failed: {e}"))?;
    let default_sender = &state.email.default_sender_email;
    match send(state, &msg).await {
        Ok(()) => Ok(()),
        // Legacy falls back to the default sender when the custom sender is
        // rejected by the provider; retry once the same way.
        Err(e) if msg.sender_email != *default_sender => {
            tracing::warn!(
                "magic-code email via sender {} failed ({e}); retrying with default sender",
                msg.sender_email
            );
            send(
                state,
                &RenderedEmail {
                    sender_email: default_sender.clone(),
                    sender_name: msg.sender_name.clone(),
                    to: msg.to.clone(),
                    subject: msg.subject.clone(),
                    html: msg.html.clone(),
                },
            )
            .await
        }
        Err(e) => Err(e),
    }
}

async fn render_magic_code_email(
    state: &AppState,
    app_id: Uuid,
    app_title: &str,
    email: &str,
    code: &str,
) -> Result<RenderedEmail, sqlx::Error> {
    let expiration = friendly_expiration(magic_code_expiry_minutes(state, app_id).await?);
    let template = sqlx::query(
        "SELECT t.subject, t.body, t.name,
                s.email AS sender_email,
                coalesce(v.verified, false) AS verified
         FROM app_email_templates t
         LEFT JOIN app_email_senders s ON t.sender_id = s.id
         LEFT JOIN app_email_verifications v
           ON v.sender_id = t.sender_id AND v.app_id = t.app_id
         WHERE t.app_id = $1 AND t.email_type = 'magic-code'",
    )
    .bind(app_id)
    .fetch_optional(&state.pool)
    .await?;

    let params: [(&str, &str); 4] = [
        ("code", code),
        ("app_title", app_title),
        ("user_email", email),
        ("expiration", &expiration),
    ];
    let default_sender = &state.email.default_sender_email;

    let (sender_name, sender_email, subject, html) = match template {
        Some(t) => {
            let custom_email: Option<String> = t.get("sender_email");
            let verified: bool = t.get("verified");
            let sender_email = match custom_email {
                Some(e) if !e.is_empty() && verified => e,
                _ => default_sender.clone(),
            };
            let name: Option<String> = t.get("name");
            (
                name.unwrap_or_else(|| app_title.to_string()),
                sender_email,
                template_replace(t.get::<String, _>("subject").as_str(), &params, false),
                template_replace(t.get::<String, _>("body").as_str(), &params, true),
            )
        }
        None => (
            app_title.to_string(),
            default_sender.clone(),
            format!("{code} is your verification code for {app_title}"),
            default_body(&params),
        ),
    };
    Ok(RenderedEmail {
        sender_name,
        sender_email,
        to: email.to_string(),
        subject,
        html,
    })
}

async fn magic_code_expiry_minutes(state: &AppState, app_id: Uuid) -> Result<i64, sqlx::Error> {
    let row = sqlx::query(
        "SELECT coalesce(magic_code_expiry_minutes, 1440) AS m FROM apps WHERE id = $1",
    )
    .bind(app_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|r| r.get::<i32, _>("m") as i64).unwrap_or(1440))
}

/// "<n> hour(s)" when >= 60 minutes, else "<n> minute(s)" (legacy
/// friendly-expiration).
fn friendly_expiration(minutes: i64) -> String {
    if minutes >= 60 {
        let hours = minutes / 60;
        format!("{hours} hour{}", if hours > 1 { "s" } else { "" })
    } else {
        format!("{minutes} minute{}", if minutes > 1 { "s" } else { "" })
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Replace `{key}` placeholders; values are html-escaped for bodies
/// (legacy template-replace with escape?).
fn template_replace(template: &str, params: &[(&str, &str)], escape: bool) -> String {
    let mut out = template.to_string();
    for (k, v) in params {
        let val = if escape {
            html_escape(v)
        } else {
            (*v).to_string()
        };
        out = out.replace(&format!("{{{k}}}"), &val);
    }
    out
}

/// Legacy default magic-code body (magic_code_auth.clj default-body inside
/// util.email standard-body).
/// The default magic-code body with its placeholders left in, as
/// `GET /dash/default-email-template` returns it (legacy
/// `default-email-template-params`, magic_code_auth.clj:180-186).
pub fn default_template_body() -> String {
    default_body(&[
        ("code", "{code}"),
        ("app_title", "{app_title}"),
        ("user_email", "{user_email}"),
        ("expiration", "{expiration}"),
    ])
}

fn default_body(params: &[(&str, &str)]) -> String {
    let inner = template_replace(
        "<p><strong>Welcome,</strong></p>\
         <p>You asked to join {app_title}. To complete your registration, use this \
         verification code:</p>\
         <h2 style=\"text-align: center\"><strong>{code}</strong></h2>\
         <p>Copy and paste this into the confirmation box, and you'll be on your way.</p>\
         <p>Note: This code will expire in {expiration}, and can only be used once. If you \
         didn't request this code, please reply to this email.</p>",
        params,
        true,
    );
    standard_body(&inner)
}

/// Legacy `postmark/standard-body`: the shared email frame.
fn standard_body(inner: &str) -> String {
    format!(
        "<div style='background:#f6f6f6;font-family:Helvetica,Arial,sans-serif;\
         line-height:1.6;font-size:18px'>\
         <div style='max-width:650px;margin:0 auto;background:white;padding:20px'>{inner}</div></div>"
    )
}

/// Legacy `team-member-invite-email` (dash/routes.clj:1274-1301), sent after
/// an app / org invite is recorded.
pub fn deliver_team_invite(
    state: &Arc<AppState>,
    invitee_email: &str,
    inviter_email: &str,
    kind: &str,
    title: &str,
) {
    deliver_invite(
        state,
        invitee_email,
        format!("[Instant] You've been invited to collaborate on {title}"),
        format!(
            "{} invited you to collaborate on their {kind} {}.",
            html_escape(inviter_email),
            html_escape(title)
        ),
    );
}

/// Legacy `transfer-app-invite-email` (superadmin/routes.clj:213-230), sent
/// after an app transfer (`creator`) invite is recorded.
pub fn deliver_transfer_invite(
    state: &Arc<AppState>,
    invitee_email: &str,
    inviter_email: &str,
    app_title: &str,
) {
    deliver_invite(
        state,
        invitee_email,
        format!("[Instant] You've been asked to take ownership of {app_title}"),
        format!(
            "{} invited you to become the new owner of {}.",
            html_escape(inviter_email),
            html_escape(app_title)
        ),
    );
}

/// The invite emails' shared shape: from the default sender, pointing the
/// invitee at the dashboard's invites tab (`INSTANT_DASHBOARD_URL`). Logged
/// when no provider is configured; like the magic codes it never fails the
/// request.
fn deliver_invite(state: &Arc<AppState>, to: &str, subject: String, message_html: String) {
    if matches!(state.email.provider, EmailProvider::Log) {
        tracing::info!("invite email for {to} (log-only mail): {subject}");
        return;
    }
    let invite_url = format!("{}/dash?s=invites", state.cfg.dashboard_origin);
    let inner = format!(
        "<p><strong>Hey there!</strong></p>\
         <p>{message_html}</p>\
         <p>Navigate to <a href=\"{}\">Instant</a> to accept the invite.</p>\
         <p>Note: this invite will expire in 3 days. If you don't know the user inviting you, \
         please reply to this email.</p>",
        html_escape(&invite_url),
    );
    let msg = RenderedEmail {
        sender_name: "Instant".to_string(),
        sender_email: state.email.default_sender_email.clone(),
        to: to.to_string(),
        subject,
        html: standard_body(&inner),
    };
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = send(&state, &msg).await {
            tracing::warn!("invite email to {} failed: {e}", msg.to);
        }
    });
}

async fn send(state: &AppState, msg: &RenderedEmail) -> Result<(), String> {
    match &state.email.provider {
        EmailProvider::Log => {
            tracing::info!("email (log provider) to {}: {}", msg.to, msg.subject);
            Ok(())
        }
        EmailProvider::Cloudflare {
            account_id,
            api_token,
            client,
        } => {
            let url = format!(
                "https://api.cloudflare.com/client/v4/accounts/{account_id}/email/sending/send"
            );
            let body = serde_json::json!({
                "from": {"address": msg.sender_email, "name": msg.sender_name},
                "to": {"address": msg.to},
                "reply_to": msg.sender_email,
                "subject": msg.subject,
                "html": msg.html,
            });
            let resp = crate::http::send(client.post(&url).bearer_auth(api_token).json(&body))
                .await
                .map_err(|e| format!("cloudflare request error: {e}"))?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(format!("cloudflare send failed ({status}): {text}"));
            }
            // Cloudflare wraps errors in a standard envelope; success:false
            // can in principle ride a 200, so check it too.
            let ok = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v.get("success").and_then(|s| s.as_bool()))
                .unwrap_or(true);
            if !ok {
                return Err(format!("cloudflare send failed: {text}"));
            }
            tracing::info!("magic-code email sent to {} via cloudflare", msg.to);
            Ok(())
        }
        EmailProvider::Postmark {
            server_token,
            client,
        } => send_postmark(client, server_token, msg).await,
        #[cfg(not(target_os = "emscripten"))]
        EmailProvider::Smtp { transport } => {
            let email = build_smtp_message(msg)?;
            transport
                .send(email)
                .await
                .map_err(|e| format!("smtp send failed: {e}"))?;
            tracing::info!("magic-code email sent to {} via smtp", msg.to);
            Ok(())
        }
    }
}

fn postmark_body(msg: &RenderedEmail) -> serde_json::Value {
    serde_json::json!({
        "From": format!("{} <{}>", msg.sender_name, msg.sender_email),
        "To": msg.to,
        "ReplyTo": msg.sender_email,
        "Subject": msg.subject,
        "MessageStream": "outbound",
        "HTMLBody": msg.html,
    })
}

async fn send_postmark(
    client: &reqwest::Client,
    server_token: &str,
    msg: &RenderedEmail,
) -> Result<(), String> {
    let resp = crate::http::send(
        client
            .post("https://api.postmarkapp.com/email")
            .header("X-Postmark-Server-Token", server_token)
            .json(&postmark_body(msg)),
    )
    .await
    .map_err(|e| format!("postmark request error: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("postmark send failed ({status}): {text}"));
    }
    tracing::info!("magic-code email sent to {} via postmark", msg.to);
    Ok(())
}

#[cfg(not(target_os = "emscripten"))]
fn build_smtp_message(msg: &RenderedEmail) -> Result<Message, String> {
    let sender: Address = msg
        .sender_email
        .parse()
        .map_err(|e| format!("invalid sender address {:?}: {e}", msg.sender_email))?;
    let to: Address = msg
        .to
        .parse()
        .map_err(|e| format!("invalid recipient address {:?}: {e}", msg.to))?;
    Message::builder()
        .from(Mailbox::new(Some(msg.sender_name.clone()), sender.clone()))
        .to(Mailbox::new(None, to))
        .reply_to(Mailbox::new(None, sender))
        .subject(msg.subject.clone())
        .header(ContentType::TEXT_HTML)
        .body(msg.html.clone())
        .map_err(|e| format!("build smtp message: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friendly_expiration_matches_legacy() {
        assert_eq!(friendly_expiration(1), "1 minute");
        assert_eq!(friendly_expiration(15), "15 minutes");
        assert_eq!(friendly_expiration(60), "1 hour");
        assert_eq!(friendly_expiration(90), "1 hour");
        assert_eq!(friendly_expiration(120), "2 hours");
        assert_eq!(friendly_expiration(1440), "24 hours");
    }

    #[test]
    fn template_replace_escapes_body_params() {
        let params = [("code", "123456"), ("app_title", "A <b>& B")];
        assert_eq!(
            template_replace("{code} for {app_title}", &params, false),
            "123456 for A <b>& B"
        );
        assert_eq!(
            template_replace("{code} for {app_title}", &params, true),
            "123456 for A &lt;b&gt;&amp; B"
        );
    }

    #[test]
    fn default_body_renders_all_params() {
        let params = [
            ("code", "123456"),
            ("app_title", "My App"),
            ("user_email", "a@b.com"),
            ("expiration", "24 hours"),
        ];
        let body = default_body(&params);
        assert!(body.contains("<strong>123456</strong>"));
        assert!(body.contains("You asked to join My App."));
        assert!(body.contains("expire in 24 hours"));
    }

    fn rendered() -> RenderedEmail {
        RenderedEmail {
            sender_name: "My App".into(),
            sender_email: "verify@example.com".into(),
            to: "user@example.com".into(),
            subject: "123456 is your verification code for My App".into(),
            html: "<div><strong>123456</strong></div>".into(),
        }
    }

    #[test]
    fn postmark_request_matches_legacy_shape() {
        let msg = rendered();
        let body = postmark_body(&msg);
        assert_eq!(body["From"], "My App <verify@example.com>");
        assert_eq!(body["To"], "user@example.com");
        assert_eq!(body["ReplyTo"], "verify@example.com");
        assert_eq!(
            body["Subject"],
            "123456 is your verification code for My App"
        );
        assert_eq!(body["MessageStream"], "outbound");
        assert_eq!(body["HTMLBody"], "<div><strong>123456</strong></div>");
    }

    #[test]
    fn smtp_message_carries_from_to_reply_to_and_html() {
        let msg = rendered();
        let email = build_smtp_message(&msg).expect("build message");
        let headers = email.headers();
        let from = headers.get_raw("From").expect("From");
        assert!(from.contains("My App"));
        assert!(from.contains("verify@example.com"));
        assert_eq!(headers.get_raw("To"), Some("user@example.com"));
        assert_eq!(headers.get_raw("Reply-To"), Some("verify@example.com"));
        assert_eq!(
            headers.get_raw("Subject"),
            Some("123456 is your verification code for My App")
        );
        assert!(headers
            .get_raw("Content-Type")
            .is_some_and(|v| v.starts_with("text/html")));
        let raw = String::from_utf8(email.formatted()).expect("utf-8 message");
        assert!(raw.contains("123456"));
    }

    #[test]
    fn smtp_tls_and_port_parsing() {
        assert_eq!(SmtpTls::parse(None).unwrap(), SmtpTls::Starttls);
        assert_eq!(
            SmtpTls::parse(Some(" STARTTLS ")).unwrap(),
            SmtpTls::Starttls
        );
        assert_eq!(SmtpTls::parse(Some("implicit")).unwrap(), SmtpTls::Implicit);
        assert_eq!(SmtpTls::parse(Some("ssl")).unwrap(), SmtpTls::Implicit);
        assert_eq!(SmtpTls::parse(Some("none")).unwrap(), SmtpTls::None);
        assert!(SmtpTls::parse(Some("bogus")).is_err());

        assert_eq!(smtp_port(None, SmtpTls::Starttls).unwrap(), 587);
        assert_eq!(smtp_port(None, SmtpTls::Implicit).unwrap(), 465);
        assert_eq!(smtp_port(None, SmtpTls::None).unwrap(), 25);
        assert_eq!(smtp_port(Some("2525"), SmtpTls::Starttls).unwrap(), 2525);
        assert!(smtp_port(Some("not-a-port"), SmtpTls::Starttls).is_err());
    }
}
