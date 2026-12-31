//! The proofs that CAWG Sign-off messages carry, draft revision 3 (did-com-o-tron's docs/protocols/cawg-didcomm-common-1.0.md):
//! a signature over a message's addressing, times, body and other attachments. A wallet's `consent` has one by the did:key of
//! its certificate or card, in `proof`, so that key is bound to this conversation. Our `request` has one by the key in our
//! did:web document, in `requester-proof`: it shows the wallet who asks.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use cawg_consent_test::{did_key_vm, did_of_vm, resolve_did_key};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _};
use owt_didcomm::{message::Attachment, Message};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const PROOF: &str = "proof";
const REQUESTER_PROOF: &str = "requester-proof";
const STATEMENT_TYPE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/proof";
const REVISION: u64 = 3;

/// The did:key that signed `message`.
pub fn signer(message: &Message) -> Result<String> {
    let proof = message.attachment(PROOF).ok_or_else(|| anyhow!("the message has no proof"))?;
    let (Some(claimed), Some(jws)) = (proof.data.get("json"), proof.data.get("jws").and_then(Value::as_str)) else {
        bail!("the proof needs `json` and `jws`");
    };
    if *claimed != statement(message, PROOF)? {
        bail!("the proof doesn't match this message");
    }
    let (header, signature) = jws.split_once("..").ok_or_else(|| anyhow!("the proof must be a JWS with a detached payload"))?;
    let read: Value = serde_json::from_slice(&B64URL.decode(header).context("JWS header")?).context("JWS header")?;
    if read["alg"] != "EdDSA" || read.get("crit").is_some() {
        bail!("the proof must be EdDSA, and ask for no more than that");
    }
    let kid = read["kid"].as_str().filter(|k| k.starts_with("did:key:")).ok_or_else(|| anyhow!("the proof's kid must be a did:key"))?;
    let key = resolve_did_key(did_of_vm(kid))?;
    if kid != did_key_vm(&key) {
        bail!("the proof's kid must be did:key:M#M");
    }
    let signature = Signature::from_slice(&B64URL.decode(signature).context("JWS signature")?).context("JWS signature")?;
    let input = format!("{header}.{}", B64URL.encode(jcs(claimed)?));
    key.verify(input.as_bytes(), &signature).map_err(|_| anyhow!("the proof's signature doesn't verify"))?;
    Ok(did_of_vm(kid).to_string())
}

/// Signs our request with `key`, which our did:web document lists as `kid` under `assertionMethod`. Everything else in the
/// message must be final, with its addresses and times as they are sent.
pub fn attach_requester(message: Message, kid: &str, key: &SigningKey) -> Result<Message> {
    if message.from.is_none() || message.to.is_none() || message.created_time.is_none() || message.expires_time.is_none() {
        bail!("the request has no addresses or times yet");
    }
    let statement = statement(&message, REQUESTER_PROOF)?;
    let header = B64URL.encode(jcs(&json!({ "alg": "EdDSA", "kid": kid }))?);
    let signature = key.sign(format!("{header}.{}", B64URL.encode(jcs(&statement)?)).as_bytes());
    let mut proof = Attachment::json(REQUESTER_PROOF, statement);
    proof.data["jws"] = json!(format!("{header}..{}", B64URL.encode(signature.to_bytes())));
    Ok(message.attach(proof))
}

/// What a proof signs: all of `message` but the proof, the attachment `proof_id`.
fn statement(message: &Message, proof_id: &str) -> Result<Value> {
    let mut attachments = Map::new();
    for a in message.attachments.iter().flatten() {
        let id = a.id.clone().ok_or_else(|| anyhow!("an attachment has no id"))?;
        // Else the proof would cover only one of them
        if id != proof_id && attachments.insert(id, json!(digest(&a.data)?)).is_some() {
            bail!("two attachments have one id");
        }
    }
    let mut about = json!({
        "id": message.id, "type": message.type_, "from": message.from, "to": message.to,
        "created_time": message.created_time, "expires_time": message.expires_time,
    });
    for (name, value) in [("thid", &message.thid), ("pthid", &message.pthid)] {
        if let Some(value) = value {
            about[name] = json!(value);
        }
    }
    Ok(json!({
        "type": STATEMENT_TYPE,
        "revision": REVISION,
        "message": about,
        "body_sha256": digest(&message.body)?,
        "attachments_sha256": attachments,
    }))
}

pub fn digest(v: &Value) -> Result<String> {
    Ok(B64URL.encode(Sha256::digest(jcs(v)?)))
}

fn jcs(v: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| anyhow!("JCS: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The protocol's own test vectors, which the wallet's repository has too.
    #[test]
    fn the_protocols_consents_verify() {
        for vector in [include_str!("../tests/vectors/cosign-participant.json"), include_str!("../tests/vectors/identify.json")] {
            let vector: Value = serde_json::from_str(vector).unwrap();
            let consent: Message = serde_json::from_value(vector["messages"][1].clone()).unwrap();
            assert_eq!(signer(&consent).unwrap(), consent.body_str("signer_key").unwrap());
            let mut later = consent.clone();
            later.expires_time = later.expires_time.map(|t| t + 1);
            assert!(signer(&later).is_err());
            let request: Message = serde_json::from_value(vector["messages"][0].clone()).unwrap();
            assert_eq!(request.attachment(REQUESTER_PROOF).unwrap().data["json"], statement(&request, REQUESTER_PROOF).unwrap());
        }
    }
}
