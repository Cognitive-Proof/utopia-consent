//! CAWG Sign-off 1.0, draft revision 3, as the requester (did-com-o-tron's docs/protocols/cawg-signoff-1.0.md): a wallet that scanned one of
//! our invitations is asked for one thing, and what it answers is checked before anyone relies on it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use cawg_consent_test::{
    did_of_vm,
    identity::{card_identity, check_signer, CardIssuer, Signer},
    now, resolve_did_key, unsecured, verify_proofs,
};
use ed25519_dalek::{Signature, SigningKey, Verifier as _};
use owt_agent::{Agent, AgentEvent, Inbound, Outcome, Protocol};
use owt_didcomm::{
    did::same_did,
    message::{now_seconds, Attachment},
    Message,
};
use rand::RngCore;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::{
    proof::PROOF,
    standing::{self, Standing},
};

const PIURI: &str = "https://cawg.io/protocols/cawg-signoff/1.0";
const PROBLEMS: &str = "https://didcomm.org/report-problem/2.0";
const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";
const GOAL_CODE: &str = "cawg.signoff";
/// How long someone has to read a request and answer it, and to sign what they agreed to.
const ANSWER_TIME: Duration = Duration::from_secs(10 * 60);
const SIGN_TIME: Duration = Duration::from_secs(2 * 60);
/// What the whole exchange may take: one who answers at the last moment still has to sign.
const EXCHANGE_TIME: Duration = Duration::from_secs(15 * 60);
/// How far a wallet's clock may be off.
const CLOCK_SKEW: i64 = 60;

fn kind(name: &str) -> String {
    format!("{PIURI}/{name}")
}

/// Something wrong with an answer, with the protocol's code for it.
#[derive(Debug)]
pub struct Refusal {
    code: &'static str,
    why: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}
impl std::error::Error for Refusal {}

fn refuse(code: &'static str, why: impl std::fmt::Display) -> anyhow::Error {
    Refusal { code, why: why.to_string() }.into()
}

const CHALLENGE: &str = "e.p.msg.cawg-signoff.invalid-challenge";
const KEY_BINDING: &str = "e.p.msg.cawg-signoff.key-binding";
const UNTRUSTED: &str = "e.p.msg.cawg-signoff.untrusted-cert";
const TAMPERED: &str = "e.p.msg.cawg-signoff.consent-tampered";
const EXPIRED: &str = "e.p.msg.cawg-signoff.expired";
const MISMATCH: &str = "e.p.msg.cawg-signoff.payload-mismatch";
const STATUS_UNAVAILABLE: &str = "e.p.msg.cawg-signoff.status-unavailable";
const FAILED: &str = "e.p.msg.cawg-signoff.signing-failed";

/// The wallet ended the exchange: nothing to tell it.
#[derive(Debug)]
struct Ended(String);

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Ended {}

/// Gives the messages of each wallet to the conversation with it.
#[derive(Clone, Default)]
struct Inboxes(Arc<Mutex<HashMap<String, mpsc::UnboundedSender<Message>>>>);

#[async_trait]
impl Protocol for Inboxes {
    fn protocols(&self) -> &[&str] {
        &[PIURI, PROBLEMS]
    }
    async fn handle(&self, _: &Agent, inbound: &Inbound) -> owt_agent::Result<Outcome> {
        let inbox = self.0.lock().unwrap().get(&inbound.connection_id).cloned();
        Ok(Outcome::taken(inbox.is_some_and(|i| i.send(inbound.message.clone()).is_ok())))
    }
}

#[derive(Clone)]
pub struct Requester {
    agent: Agent,
    inboxes: Inboxes,
    /// SHA-256 of the CAWG root that signers' certificates must lead to, as the protocol writes it.
    root_sha256: String,
    root_pem: String,
    own: Option<OwnDid>,
}

/// Our did:web, which our requests are from, and the key in its document that proves it.
#[derive(Clone)]
pub struct OwnDid {
    pub did: String,
    pub kid: String,
    pub key: SigningKey,
}

/// An invitation nobody has taken yet.
pub struct Invited {
    requester: Requester,
    id: String,
    pub url: String,
    events: tokio::sync::broadcast::Receiver<AgentEvent>,
}

/// What to ask a wallet for.
#[derive(Default)]
pub struct Ask {
    /// `identify`, `cosign` or `direct`.
    pub mode: &'static str,
    pub purpose: String,
    /// The did:key that must answer.
    pub signer_key: Option<String>,
    /// Issuers of identity cards that may answer instead of a certificate, and the type of their cards.
    pub cards: Vec<CardIssuer>,
    pub card_type: String,
    pub asset: Option<Asset>,
    /// `cosign`: the consent credentials to sign.
    pub credentials: Vec<Value>,
    /// `direct`: the assertions that the file's signature will cover.
    pub assertions: Vec<Value>,
}

pub struct Asset {
    /// Media type of the upload. The thumbnail is always a JPEG.
    pub format: &'static str,
    /// Of the whole upload: base64url.
    pub sha256: String,
    /// What the consents name the file by: its C2PA hard binding, as in their `assetBinding`.
    pub binding: Value,
    pub thumbnail: Vec<u8>,
}

/// The finished file, as the wallet that signed it is told.
pub struct Finished {
    /// Its identity assertion (CBOR), for the wallet to compare with what it signed.
    pub identity: Vec<u8>,
    pub manifest_label: String,
    /// Of the whole signed file: base64url.
    pub sha256: String,
}

/// Who answered, and what they signed.
pub struct Answer {
    /// The did:key of their certificate or card.
    pub did: String,
    pub signer: Signer,
    /// Their certificate chain (DER, leaf first), if they used one.
    pub chain: Vec<Vec<u8>>,
    pub credentials: Vec<Value>,
}

impl Requester {
    /// Without `own` (no key yet) nothing can be asked: wallets refuse who doesn't show who they are.
    pub fn new(agent: Agent, root_pem: String, own: Option<OwnDid>) -> Result<Self> {
        let root = cawg_consent_test::pem_chain_to_der(&root_pem)?.remove(0);
        use sha2::Digest;
        let root_sha256 = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(root));
        let inboxes = Inboxes::default();
        agent.register(Arc::new(inboxes.clone()));
        Ok(Self { agent, inboxes, root_sha256, root_pem, own })
    }

    pub async fn invite(&self, goal: &str) -> Result<Invited> {
        if self.own.is_none() {
            bail!("this registry has no key to show wallets who it is: run scripts/make-cert.sh");
        }
        // Before the invitation, so that nobody can take it unheard
        let events = self.agent.subscribe();
        let invitation = self.agent.create_invitation(Some(goal), Some(GOAL_CODE), false).await?;
        Ok(Invited { requester: self.clone(), id: invitation.id, url: invitation.url, events })
    }
}

impl Invited {
    /// Waits for a wallet to take the invitation.
    pub async fn taken(mut self) -> Result<Conversation> {
        let agent = self.requester.agent.clone();
        loop {
            // Any event, or having missed some, is a reason to look
            if let Err(tokio::sync::broadcast::error::RecvError::Closed) = self.events.recv().await {
                bail!("the registry is stopping");
            }
            let found = agent.connections().await?.into_iter().find(|c| c.invitation_id.as_deref() == Some(&self.id));
            if let Some(connection) = found.filter(|c| agent.has_peer_socket(&c.id)) {
                let (tx, inbox) = mpsc::unbounded_channel();
                self.requester.inboxes.0.lock().unwrap().insert(connection.id.clone(), tx);
                return Ok(Conversation { requester: self.requester.clone(), connection_id: connection.id, invitation_id: self.id.clone(), thread: None, deadline: 0, answered: vec![], evidence: None, inbox });
            }
        }
    }

    /// The id to clean up by when nobody took it.
    pub fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Clone)]
enum Evidence {
    Chain(Vec<Vec<u8>>),
    Card(Value),
}

/// One exchange with one wallet.
pub struct Conversation {
    requester: Requester,
    connection_id: String,
    invitation_id: String,
    /// The id of our request, and when it expires: nothing here may last longer.
    thread: Option<String>,
    deadline: u64,
    /// The wallet's messages: id, digest, and our answer, to give it again when one comes again.
    answered: Vec<(String, String, Option<Message>)>,
    /// What the wallet's owner showed: a chain or a card. It must still stand when they sign.
    evidence: Option<(Evidence, Vec<CardIssuer>)>,
    inbox: mpsc::UnboundedReceiver<Message>,
}

impl Drop for Conversation {
    fn drop(&mut self) {
        self.requester.inboxes.0.lock().unwrap().remove(&self.connection_id);
    }
}

impl Conversation {
    /// Sends a message that answers the wallet's last one.
    async fn answer(&mut self, message: Message) -> Result<()> {
        if let Some((.., answer)) = self.answered.last_mut() {
            *answer = Some(message.clone());
        }
        self.send(message).await
    }

    /// Whether a message of the wallet comes for the first time. When one comes again, our answer goes out again.
    async fn is_new(&mut self, message: &Message) -> Result<bool> {
        let digest = crate::proof::digest(&serde_json::to_value(message)?)?;
        let Some((_, known, answer)) = self.answered.iter().find(|(id, ..)| *id == message.id) else {
            self.answered.push((message.id.clone(), digest, None));
            return Ok(true);
        };
        if let Some(answer) = answer.clone().filter(|_| *known == digest) {
            self.send(answer).await?;
        }
        Ok(false)
    }

    /// What every message needs: that it is from this wallet to us alone, its times, and only the parts it may have.
    async fn check_message(&self, message: &Message, fields: &[&str], attachments: &[&str]) -> Result<()> {
        let connection = self.requester.agent.connection(&self.connection_id).await?;
        let from_them = message.from.as_deref().is_some_and(|from| same_did(from, &connection.their_did));
        if !from_them || !matches!(message.to.as_deref(), Some([to]) if same_did(to, &connection.our_did)) {
            return Err(refuse(MISMATCH, "the message is for another connection"));
        }
        check_times(message, now_seconds(), self.deadline)?;
        let mut seen: Vec<&str> = vec![];
        let ids = message.attachments.iter().flatten().map(|a| a.id.as_deref().unwrap_or_default());
        for id in ids {
            if !attachments.contains(&id) || seen.contains(&id) {
                return Err(refuse(MISMATCH, format!("unexpected attachment `{id}`")));
            }
            seen.push(id);
        }
        let unknown = message.body.as_object().map(|b| b.keys().find(|k| !fields.contains(&k.as_str())));
        match unknown {
            Some(None) => Ok(()),
            Some(Some(field)) => Err(refuse(MISMATCH, format!("unexpected field `{field}`"))),
            None => Err(refuse(MISMATCH, "the message has no body")),
        }
    }

    /// Refuses a certificate or card that was revoked, or of which that can't be told.
    async fn check_standing(&self) -> Result<()> {
        let Some((evidence, issuers)) = &self.evidence else { return Ok(()) };
        let requester = &self.requester;
        let (what, standing) = match evidence {
            Evidence::Chain(chain) => ("certificate", standing::certificate(&requester.agent, chain, &requester.root_pem).await),
            Evidence::Card(card) => ("card", standing::card(&requester.agent, card, issuers).await),
        };
        match standing {
            Ok(Standing::Good) => Ok(()),
            Ok(Standing::Revoked) => Err(refuse(UNTRUSTED, format!("this {what} was revoked"))),
            Err(error) => {
                tracing::warn!("could not check a {what}: {error:#}");
                Err(refuse(STATUS_UNAVAILABLE, format!("the registry can't tell now whether this {what} was revoked; try again later")))
            }
        }
    }

    async fn send(&self, message: Message) -> Result<()> {
        self.requester.agent.send(&self.connection_id, message).await.map_err(|e| anyhow!("the wallet is not reachable: {e}"))
    }

    /// The wallet's next message of this exchange, if it isn't the end of it.
    async fn next(&mut self, wanted: &str, within: Duration) -> Result<Message> {
        let deadline = tokio::time::Instant::now() + within;
        let thread = self.thread.clone().unwrap_or_default();
        loop {
            let message = tokio::time::timeout_at(deadline, self.inbox.recv())
                .await
                .map_err(|_| anyhow!("the wallet did not answer in time"))?
                .ok_or_else(|| anyhow!("the connection to the wallet closed"))?;
            let ours = message.thid.as_deref() == Some(&thread) || message.pthid.as_deref() == Some(&thread);
            if !ours {
                continue;
            }
            if !self.is_new(&message).await? {
                continue;
            }
            if message.type_ == PROBLEM_REPORT {
                let comment: String = message.body_str("comment").unwrap_or("no reason given").chars().take(300).collect();
                return Err(Ended(format!("the wallet stopped: {comment}")).into());
            }
            if message.type_ == kind("decline") {
                return Err(Ended("declined in the wallet".into()).into());
            }
            if message.type_ == kind(wanted) && message.thid.as_deref() == Some(&thread) {
                return Ok(message);
            }
        }
    }

    /// Sends the request, and checks the consent that comes back.
    pub async fn ask(&mut self, ask: &Ask) -> Result<Answer> {
        let own = self.requester.own.clone().ok_or_else(|| anyhow!("no key to show who we are"))?;
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        let challenge = URL_SAFE_NO_PAD.encode(challenge);
        let mut body = json!({
            "mode": ask.mode,
            "purpose": ask.purpose,
            "requester_did": own.did,
            "challenge": challenge,
            "x509": { "accepted_roots": [self.requester.root_sha256], "alg": ["Ed25519"] },
        });
        if let Some(key) = &ask.signer_key {
            body["signer_key"] = json!(key);
        }
        if !ask.cards.is_empty() {
            body["cards"] = ask.cards.iter().map(|c| json!({ "issuer": c.did_document["id"], "type": ask.card_type })).collect();
        }
        if !ask.assertions.is_empty() {
            body["assertions"] = json!(ask.assertions);
        }
        self.deadline = now_seconds() + EXCHANGE_TIME.as_secs();
        let mut request = Message::new(kind("request"), Value::Null).pthid(self.invitation_id.clone()).expires_time(self.deadline);
        if let Some(asset) = &ask.asset {
            body["asset"] = json!({ "format": asset.format, "sha256": asset.sha256, "thumbnail": "#thumb" });
            if ask.mode == "cosign" {
                body["asset"]["binding"] = asset.binding.clone();
            }
            request = request.attach(Attachment::base64("thumb", &asset.thumbnail).media_type("image/jpeg"));
        }
        for (n, credential) in ask.credentials.iter().enumerate() {
            request = request.attach(Attachment::json(credential_attachment(n), credential.clone()).media_type("application/vc"));
        }
        request.body = body;
        let connection = self.requester.agent.connection(&self.connection_id).await?;
        request.from = Some(connection.our_did);
        request.to = Some(vec![connection.their_did]);
        request = crate::proof::attach_requester(request, &own.kid, &own.key)?;
        self.thread = Some(request.id.clone());
        self.send(request).await?;
        let consent = self.next("consent", ANSWER_TIME).await?;
        let mut attachments = vec![PROOF, "x5c"];
        if ask.mode == "identify" {
            attachments.push("card");
        }
        let numbered: Vec<String> = (0..ask.credentials.len()).map(credential_attachment).collect();
        attachments.extend(numbered.iter().map(String::as_str));
        self.check_message(&consent, &["challenge", "signer_key"], &attachments).await?;
        let (answer, evidence) = self.check(ask, &challenge, &consent)?;
        self.evidence = Some((evidence, ask.cards.clone()));
        self.check_standing().await?;
        Ok(answer)
    }

    fn check(&self, ask: &Ask, challenge: &str, consent: &Message) -> Result<(Answer, Evidence)> {
        if consent.body["challenge"] != challenge {
            return Err(refuse(CHALLENGE, "the challenge does not match the request"));
        }
        let did = consent.body_str("signer_key").unwrap_or_default().to_string();
        let signed_by = crate::proof::signer(consent).map_err(|e| refuse(KEY_BINDING, e))?;
        if signed_by != did {
            return Err(refuse(KEY_BINDING, format!("the message is signed by {signed_by}, not the signer_key {did}")));
        }
        if ask.signer_key.as_ref().is_some_and(|wanted| *wanted != did) {
            return Err(refuse(UNTRUSTED, "this must be signed with the same certificate or card as before"));
        }
        let json = |id: &str| consent.attachment(id).and_then(|a| a.data.get("json")).cloned();

        let gives = ask.credentials.first().is_some_and(|c| c.get("proof").is_some());
        let mut credentials = Vec::new();
        for (n, asked) in ask.credentials.iter().enumerate() {
            let returned = json(&credential_attachment(n)).ok_or_else(|| refuse(TAMPERED, "a consent credential was not returned"))?;
            check_signed(asked, &returned, &did).map_err(|e| refuse(TAMPERED, e))?;
            credentials.push(returned);
        }
        // Who gives consent says who they are in their proof. For anyone else the message says it.
        let identity = if gives {
            let own = |c: &Value| own_proof(c, &did).map(|p| p["signerIdentity"].clone()).unwrap_or_default();
            let identity = own(&credentials[0]);
            if credentials.iter().any(|c| own(c) != identity) {
                return Err(refuse(TAMPERED, "the credentials name different signers"));
            }
            identity
        } else if let Some(chain) = json("x5c") {
            if json("card").is_some() {
                return Err(refuse(MISMATCH, "the answer has a certificate and a card"));
            }
            json!({ "type": "x509", "x5c": chain })
        } else {
            json!({ "type": "credential", "credential": json("card") })
        };
        if gives && json("x5c").is_some_and(|chain| identity["x5c"] != chain) {
            return Err(refuse(KEY_BINDING, "the consent and the message name different certificates"));
        }
        if identity["type"] == "credential" {
            card_identity(&identity["credential"]).map_err(|e| refuse(UNTRUSTED, e))?;
        }
        let method = resolve_did_key(&did).map(|k| cawg_consent_test::did_key_vm(&k)).map_err(|e| refuse(KEY_BINDING, e))?;
        let signer = check_signer(&identity, &method, &now(), &self.requester.root_pem, &ask.cards).map_err(|e| refuse(UNTRUSTED, format!("{e:#}")))?;
        let chain = identity["x5c"].as_array().into_iter().flatten().map(|c| Ok(STANDARD.decode(c.as_str().unwrap_or_default())?)).collect::<Result<Vec<_>>>()?;
        let evidence = if chain.is_empty() { Evidence::Card(identity["credential"].clone()) } else { Evidence::Chain(chain.clone()) };
        Ok((Answer { did, signer, chain, credentials }, evidence))
    }

    /// Has the wallet sign the bytes of the file's identity assertion. `checked`: the bytes of each assertion that was
    /// announced with its content, by label.
    pub async fn sign(&mut self, to_be_signed: &[u8], checked: &[(String, Vec<u8>)], did: &str) -> Result<Vec<u8>> {
        // The file took a while to make
        self.check_standing().await?;
        let body = json!({ "alg": "Ed25519", "to_be_signed": URL_SAFE_NO_PAD.encode(to_be_signed) });
        let mut message = Message::new(kind("sign-request"), body).thid(self.thread.clone().unwrap_or_default()).expires_time((now_seconds() + SIGN_TIME.as_secs()).min(self.deadline));
        for (label, bytes) in checked {
            message = message.attach(Attachment::base64(label.clone(), bytes).media_type("application/x-jumbf-payload"));
        }
        self.answer(message).await?;
        let reply = self.next("signature", SIGN_TIME).await?;
        self.check_message(&reply, &["signature"], &[]).await?;
        let signature = URL_SAFE_NO_PAD.decode(reply.body_str("signature").unwrap_or_default()).map_err(|_| refuse(KEY_BINDING, "the signature is not unpadded base64url"))?;
        let parsed = Signature::from_slice(&signature).map_err(|_| refuse(KEY_BINDING, "the wallet returned a malformed signature"))?;
        resolve_did_key(did)?.verify(to_be_signed, &parsed).map_err(|_| refuse(KEY_BINDING, "the wallet's signature is not by its certificate's key"))?;
        Ok(signature)
    }

    /// Tells the wallet that all went well, and of the file it signed, if there is one.
    pub async fn ack(&mut self, file: Option<&Finished>) -> Result<()> {
        let mut message = Message::new(kind("ack"), json!({ "status": "signed" })).thid(self.thread.clone().unwrap_or_default()).expires_time(self.deadline);
        if let Some(file) = file {
            message.body = json!({ "status": "signed", "identity_label": "cawg.identity", "manifest_label": file.manifest_label, "asset_sha256": file.sha256 });
            message = message.attach(Attachment::base64("identity", &file.identity).media_type("application/cbor"));
        }
        self.answer(message).await
    }

    /// Tells the wallet why this failed, unless it was the wallet that stopped.
    pub async fn fail(&mut self, error: &anyhow::Error) {
        let Some(thread) = self.thread.clone().filter(|_| !error.is::<Ended>()) else { return };
        let code = error.downcast_ref::<Refusal>().map_or(FAILED, |r| r.code);
        let report = Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": error.to_string() })).pthid(thread).expires_time(self.deadline);
        if let Err(error) = self.answer(report).await {
            tracing::debug!(%error, "could not tell the wallet of a problem");
        }
    }
}

/// `deadline`: when the exchange ends.
fn check_times(message: &Message, now: u64, deadline: u64) -> Result<()> {
    let (Some(created), Some(expires)) = (message.created_time, message.expires_time) else {
        return Err(refuse(MISMATCH, "the message doesn't say when it was made and when it expires"));
    };
    if now >= expires {
        return Err(refuse(EXPIRED, "the message has expired"));
    }
    if created > now + CLOCK_SKEW as u64 || expires > deadline {
        return Err(refuse(MISMATCH, "the message is from the future, or expires after the request it answers"));
    }
    Ok(())
}

fn credential_attachment(n: usize) -> String {
    format!("credential-{n}")
}

fn proofs(credential: &Value) -> Vec<Value> {
    credential["proof"].as_array().cloned().unwrap_or_default()
}

fn own_proof(credential: &Value, did: &str) -> Option<Value> {
    proofs(credential).into_iter().rev().find(|p| p["verificationMethod"].as_str().is_some_and(|m| did_of_vm(m) == did))
}

/// `returned` must be `asked` with one more proof, made now by `did`.
fn check_signed(asked: &Value, returned: &Value, did: &str) -> Result<()> {
    if unsecured(asked)? != unsecured(returned)? {
        bail!("the wallet changed the consent");
    }
    let (before, after) = (proofs(asked), proofs(returned));
    if after.len() != before.len() + 1 || !before.iter().all(|p| after.contains(p)) {
        bail!("the wallet must add its own signature to the consent, and nothing else");
    }
    let results = verify_proofs(returned)?;
    if !results.iter().all(|p| p.valid) {
        bail!("a signature on the consent does not verify");
    }
    let new = after.iter().zip(&results).find(|(p, _)| !before.contains(p)).map(|(_, r)| r).ok_or_else(|| anyhow!("the consent has the same signature twice"))?;
    if did_of_vm(&new.verification_method) != did {
        bail!("the consent is signed by another key than the message");
    }
    let time = |t: &str| chrono::DateTime::parse_from_rfc3339(t).map(|t| t.timestamp()).map_err(|_| anyhow!("`{t}` is not a time"));
    let (made, asked_at) = (time(&new.created)?, time(asked["validFrom"].as_str().unwrap_or_default())?);
    let now = now_seconds() as i64;
    if made < asked_at || made > now + CLOCK_SKEW || made < now - ANSWER_TIME.as_secs() as i64 - CLOCK_SKEW {
        bail!("the consent is not signed now, by the wallet's clock");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cawg_consent_test::{add_proof, did_key};
    use ed25519_dalek::SigningKey;

    fn asked() -> Value {
        json!({ "@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:1", "issuer": "x", "validFrom": "2026-12-01T00:00:00Z", "credentialSubject": { "id": "https://r.example/p/1" } })
    }

    #[test]
    fn times() {
        let at = |created, expires| {
            let mut message = Message::new(kind("consent"), json!({})).expires_time(expires);
            message.created_time = Some(created);
            check_times(&message, 1_000, 2_000).is_ok()
        };
        assert!(at(1_060, 2_000) && at(900, 1_001));
        assert!(!at(1_061, 2_000) && !at(900, 1_000) && !at(900, 2_001));
    }

    #[test]
    fn what_a_wallet_may_change() {
        let (sender, dana) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let did = did_key(&dana.verifying_key());
        let mut asked = asked();
        add_proof(&mut asked, &sender, "2026-12-01T00:00:00Z").unwrap();
        let mut signed = asked.clone();
        add_proof(&mut signed, &dana, &now()).unwrap();
        check_signed(&asked, &signed, &did).unwrap();

        assert!(check_signed(&asked, &asked, &did).is_err(), "not signed");
        assert!(check_signed(&asked, &signed, &did_key(&sender.verifying_key())).is_err(), "by another key");
        let mut changed = signed.clone();
        changed["credentialSubject"]["id"] = json!("https://r.example/p/2");
        assert!(check_signed(&asked, &changed, &did).is_err());
        let mut alone = signed.clone();
        alone["proof"].as_array_mut().unwrap().remove(0);
        assert!(check_signed(&asked, &alone, &did).is_err(), "without the sender's proof");
        let mut twice = signed.clone();
        add_proof(&mut twice, &dana, &now()).unwrap();
        assert!(check_signed(&asked, &twice, &did).is_err());
        let mut old = asked.clone();
        add_proof(&mut old, &dana, "2026-12-01T00:00:01Z").unwrap();
        assert!(check_signed(&asked, &old, &did).is_err(), "signed long ago");
    }
}
