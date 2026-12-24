//! Email, through Resend. Without a key, emails are kept in the database instead and shown at `/outbox`, for local runs.
//! What is really sent isn't kept: it has people's private links, of which the registry otherwise has only hashes.

use anyhow::{bail, Context as _, Result};
use demo_common::{
    esc,
    mongodb::{
        bson::{doc, Document},
        Collection, Database,
    },
};
use serde_json::json;

const RESEND: &str = "https://api.resend.com/emails";

pub struct Mailer {
    from: String,
    key: Option<String>,
    outbox: Collection<Document>,
    http: reqwest::Client,
}

impl Mailer {
    /// `RESEND_API_KEY` and `EMAIL_FROM`.
    pub fn from_env(db: &Database) -> Self {
        let var = |name: &str| std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        Self {
            from: var("EMAIL_FROM").unwrap_or_else(|| "Consent Registry <onboarding@resend.dev>".into()),
            key: var("RESEND_API_KEY"),
            outbox: db.collection("consent_registry_outbox"),
            http: reqwest::Client::new(),
        }
    }

    pub fn is_real(&self) -> bool {
        self.key.is_some()
    }

    pub async fn send(&self, to: &str, subject: &str, body: &str, link: &str) -> Result<()> {
        let Some(key) = &self.key else {
            self.outbox.insert_one(doc! { "to": to, "subject": subject, "body": body, "link": link }).await?;
            return Ok(());
        };
        let html = format!(
            r#"<p>{}</p><p><a href="{link}">{link}</a></p><p style="color:#666">Utopia World is a fictional country for testing. This is not a real request.</p>"#,
            esc(body),
            link = esc(link)
        );
        let text = format!("{body}\n\n{link}\n\nUtopia World is a fictional country for testing. This is not a real request.\n");
        let email = json!({ "from": self.from, "to": [to], "subject": subject, "text": text, "html": html });
        let response = self.http.post(RESEND).bearer_auth(key).timeout(std::time::Duration::from_secs(20)).json(&email).send().await.context("Resend")?;
        if !response.status().is_success() {
            bail!("Resend: {} {}", response.status(), response.text().await.unwrap_or_default());
        }
        Ok(())
    }

    /// The emails that were not sent, newest first.
    pub async fn outbox(&self) -> Result<String> {
        let mut found = self.outbox.find(doc! {}).sort(doc! { "_id": -1 }).limit(50).await?;
        let mut out = String::new();
        while found.advance().await? {
            let mail = found.deserialize_current()?;
            let text = |name: &str| esc(mail.get_str(name).unwrap_or_default());
            out += &format!(
                r#"<article class="card"><strong>{}</strong><div class="muted">To {}</div><p>{}</p><a class="button" href="{}">Open link</a></article>"#,
                text("subject"),
                text("to"),
                text("body"),
                text("link")
            );
        }
        Ok(if out.is_empty() { r#"<p class="muted">No emails yet.</p>"#.into() } else { out })
    }
}
