//! Whether what someone answers with still stands: their certificate, by its CA's revocation list, and their identity card, by
//! its issuer's status list. Both are read anew each time. What can't be told is refused.

use anyhow::{anyhow, bail, Context as _, Result};
use cawg_consent_test::{identity::CardIssuer, pem_chain_to_der};
use owt_agent::Agent;
use owt_vc::{jsonld::StaticLoader, status::Status};
use owt_verifier::{credential_status, CredentialStatus};
use serde_json::Value;
use x509_parser::{
    certificate::X509Certificate,
    extensions::{DistributionPointName, GeneralName, ParsedExtension},
    prelude::FromDer,
    revocation_list::CertificateRevocationList,
};

const MAX_CRL_BYTES: usize = 4 * 1024 * 1024;
const DAY: i64 = 24 * 60 * 60;

/// What a revocation list says of a certificate or card.
#[derive(Debug, PartialEq, Eq)]
pub enum Standing {
    Good,
    Revoked,
}

/// A certificate chain (DER, leaf first) that was verified to lead to `root_pem`. The leaf must name its CA's revocation
/// list; an intermediate's is read if it names one.
pub async fn certificate(agent: &Agent, chain: &[Vec<u8>], root_pem: &str) -> Result<Standing> {
    let root = pem_chain_to_der(root_pem)?.remove(0);
    let mut chain = chain.to_vec();
    if chain.last() != Some(&root) {
        chain.push(root);
    }
    for (n, pair) in chain.windows(2).enumerate() {
        let Some(url) = crl_url(&pair[0])? else {
            if n == 0 {
                bail!("the certificate doesn't say where its revocation list is");
            }
            continue;
        };
        // Lists are on http too, but this only reads those on https (or on this machine, for tests)
        let crl = agent.web().get(&url.replacen("http://", "https://", 1), "application/pkix-crl", MAX_CRL_BYTES).await;
        let crl = crl.map_err(|e| anyhow!("the revocation list at {url} could not be read: {e}"))?;
        if listed(&pair[0], &pair[1], &crl, chrono::Utc::now().timestamp())? {
            return Ok(Standing::Revoked);
        }
    }
    Ok(Standing::Good)
}

fn parsed(der: &[u8]) -> Result<X509Certificate<'_>> {
    Ok(X509Certificate::from_der(der).map_err(|e| anyhow!("certificate: {e}"))?.1)
}

fn crl_url(der: &[u8]) -> Result<Option<String>> {
    let certificate = parsed(der)?;
    let points = certificate.extensions().iter().find_map(|e| match e.parsed_extension() {
        ParsedExtension::CRLDistributionPoints(points) => Some(points),
        _ => None,
    });
    let names = points.into_iter().flat_map(|p| p.points.iter()).filter_map(|p| match &p.distribution_point {
        Some(DistributionPointName::FullName(names)) => Some(names),
        _ => None,
    });
    Ok(names.flatten().find_map(|n| match n {
        GeneralName::URI(url) => Some(url.to_string()),
        _ => None,
    }))
}

/// Whether the issuer's list has the certificate. An error if it isn't the issuer's own complete and current list.
fn listed(certificate: &[u8], issuer: &[u8], crl: &[u8], now: i64) -> Result<bool> {
    let (certificate, issuer) = (parsed(certificate)?, parsed(issuer)?);
    let (rest, crl) = CertificateRevocationList::from_der(crl).map_err(|e| anyhow!("the revocation list: {e}"))?;
    if !rest.is_empty() || crl.issuer() != issuer.subject() || crl.verify_signature(issuer.public_key()).is_err() {
        bail!("the revocation list is not signed by the certificate's CA");
    }
    if issuer.key_usage().context("the CA's key usage")?.is_some_and(|u| !u.value.crl_sign()) {
        bail!("the CA may not sign revocation lists");
    }
    // Its scope is limited (issuing distribution point), or it lists only changes: this reads neither
    let unknown = crl.extensions().iter().find(|e| e.critical);
    if let Some(extension) = unknown {
        bail!("the revocation list has a critical extension {}", extension.oid);
    }
    let made = crl.last_update().timestamp();
    if made > now + 60 || now - made >= DAY || crl.next_update().is_none_or(|t| t.timestamp() <= now) {
        bail!("the revocation list is not current");
    }
    let found = crl.iter_revoked_certificates().any(|r| r.raw_serial() == certificate.raw_serial() || r.user_certificate == certificate.tbs_certificate.serial);
    Ok(found)
}

/// An identity card whose proof was verified as one of `issuers`.
pub async fn card(agent: &Agent, card: &Value, issuers: &[CardIssuer]) -> Result<Standing> {
    let mut contexts = StaticLoader::bundled();
    for (url, context) in issuers.iter().filter(|i| i.did_document["id"] == card["issuer"]).flat_map(|i| &i.contexts) {
        contexts.insert(url.clone(), context.clone());
    }
    match credential_status(agent, contexts, card).await {
        CredentialStatus::Checked { status: Status::Valid } | CredentialStatus::NotRevocable => Ok(Standing::Good),
        CredentialStatus::Checked { .. } => Ok(Standing::Revoked),
        CredentialStatus::Unknown { reason } => bail!("the card's status could not be read: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber, PKCS_ED25519};

    fn ca(name: &str) -> (Vec<u8>, Issuer<'static, KeyPair>) {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        (params.self_signed(&key).unwrap().der().to_vec(), Issuer::new(params, key))
    }

    #[test]
    fn revocation_lists() {
        let ((root, issuer), (_, other)) = (ca("CA"), ca("CA"));
        let mut params = CertificateParams::default();
        params.serial_number = Some(SerialNumber::from(0x90u64));
        params.crl_distribution_points = vec![CrlDistributionPoint { uris: vec!["https://ca.example/crl".into()] }];
        let leaf = params.signed_by(&KeyPair::generate_for(&PKCS_ED25519).unwrap(), &issuer).unwrap().der().to_vec();
        assert_eq!(crl_url(&leaf).unwrap().as_deref(), Some("https://ca.example/crl"));
        assert_eq!(crl_url(&root).unwrap(), None);

        let now = chrono::Utc::now().timestamp();
        let list = |serials: &[u64], made: i64, ends: i64, by: &Issuer<'static, KeyPair>| {
            let at = |t| time::OffsetDateTime::from_unix_timestamp(t).unwrap();
            let revoked_certs = serials.iter().map(|s| RevokedCertParams { serial_number: SerialNumber::from(*s), revocation_time: at(made), reason_code: None, invalidity_date: None });
            let params = CertificateRevocationListParams {
                this_update: at(made),
                next_update: at(ends),
                crl_number: SerialNumber::from(1u64),
                issuing_distribution_point: None,
                revoked_certs: revoked_certs.collect(),
                key_identifier_method: KeyIdMethod::Sha256,
            };
            params.signed_by(by).unwrap().der().to_vec()
        };
        let check = |crl: Vec<u8>| listed(&leaf, &root, &crl, now);
        assert!(!check(list(&[], now, now + DAY, &issuer)).unwrap());
        assert!(!check(list(&[7], now, now + DAY, &issuer)).unwrap());
        assert!(check(list(&[7, 0x90], now, now + DAY, &issuer)).unwrap());
        assert!(check(list(&[], now, now + DAY, &other)).is_err(), "by another CA");
        assert!(check(list(&[], now - DAY, now + DAY, &issuer)).is_err(), "a day old");
        assert!(check(list(&[], now - 100, now, &issuer)).is_err(), "over");
        assert!(check(list(&[], now + 100, now + DAY, &issuer)).is_err(), "from the future");
        assert!(check(b"no list".to_vec()).is_err());
    }
}
