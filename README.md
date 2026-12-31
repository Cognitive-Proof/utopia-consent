# Utopia Consent

A consent registry for [Utopia World](https://utopia-world.dev), a fictional country for testing credential services. Someone uploads a photo and asks the people in it for their consent. Each person signs with their own wallet. The finished photo carries every consent as a W3C credential inside its Content Credentials, and the registry keeps a public record of which consents still stand.

It isn't online yet. Don't use real people's details: everything here is for testing.

## How it works

1. The sender signs in by QR code with the CAWG certificate in their wallet, chooses a contract, uploads a JPG or PNG and names people by email.
2. The sender's wallet signs one consent credential per person. Each person gets a private link.
3. They sign or decline there. They can withdraw later at the same link, except from a Creative Commons license.
4. The sender confirms that each name is who they asked, or asks again with a new link.
5. The sender's wallet signs the file's `cawg.identity` assertion. It covers `cawg.consent` (every confirmed consent) and `cawg.registry` (a link to the public record).

| Contract | Who consents |
|---|---|
| I consent to be in this media. | each person asked, to the sender; at least one |
| I consent to license this media under Creative Commons. | the sender, and any other rights holders |
| I consent for this media to be on the website. | the sender, and any people asked |

| They sign with | What goes into the file | Checked by |
|---|---|---|
| A CAWG certificate | their signature and certificate chain, with their email if the certificate has one | anyone |
| A W3C identity card | their signature and the card, showing the name only | anyone who trusts the card's issuer |
| A mobile document (mDoc) | the registry's signature, and no name | the registry, whose word it is |

The record at `/m/<id>` names nobody. It is a page, or JSON signed by the registry for `Accept: application/json`.

Wallets are asked over DIDComm with [CAWG Sign-off](https://github.com/Cognitive-Proof/did-com-o-tron/blob/main/docs/protocols/cawg-signoff-1.0.md), draft revision 3 (modes `identify`, `cosign` and `direct`), and for a mobile document over OpenID4VP with `transaction_data`.

Each time someone answers, and again just before a file is signed, the registry reads their CA's revocation list or their card issuer's status list. If it says revoked, or can't be read, the answer is refused.

## Run it

It builds against two checkouts beside this one. [consent-a-tron](https://github.com/Cognitive-Proof/consent-a-tron) has the consent format, its verifier and the contracts; [Open Wallet Tauri](https://github.com/Cognitive-Proof/didcomm-tauri-wallet) has the DIDComm and OpenID4VP code.

```bash
git clone https://github.com/Cognitive-Proof/utopia-consent
git clone https://github.com/Cognitive-Proof/consent-a-tron
git clone https://github.com/Cognitive-Proof/didcomm-tauri-wallet Open_Wallet_Tauri
```

Make the test keys once. `make-pki.sh` replaces any keys that are there; `make-cert.sh` adds the registry's own.

```bash
consent-a-tron/scripts/make-pki.sh && utopia-consent/scripts/make-cert.sh
```

Then, with MongoDB running, start it in this folder. It answers on <http://localhost:4006>.

```bash
cargo run
```

Settings are environment variables, or lines in `.env` here:

| Variable | For |
|---|---|
| `CONSENT_REGISTRY_URL` | its public address |
| `CONSENT_REGISTRY_RECORDS_URL` | the address that files point to: `https`, on the same host, or wallets refuse the consents |
| `CARD_ISSUERS`, `CARD_TYPE` | whose identity cards are accepted; Utopia's Citizen Card if not set |
| `MDOC_ISSUER_CA`, `MDOC_TYPE`, `MDOC_NAMESPACE` | the mobile documents accepted; without `MDOC_ISSUER_CA`, none |
| `MONGODB_URI`, `MONGODB_DB` | the database |
| `RESEND_API_KEY`, `EMAIL_FROM` | to send email. Without a key, emails are only shown at `/outbox`, and the registry won't start at an `https` address |
| `PKI_CAWG_ROOT_PEM`, `PKI_C2PA_ROOT_PEM`, `PKI_CLAIM_SIGNER_KEY`, `PKI_CLAIM_SIGNER_CHAIN_PEM`, `PKI_CONSENT_REGISTRY_KEY`, `PKI_CONSENT_REGISTRY_CHAIN_PEM` | keys and certificates, in place of the files in `pki` |
| `PUBLISHED_KEYS` | every public key the registry has had, and the next one, as a JWKS: its DID document lists them all, so what an old key signed still verifies. `PKI_CONSENT_REGISTRY_KEY` must be one of them. Without it, only that key is listed |
| `GCS_BUCKET` | where photos are kept; without it, a local folder |
| `APP_ROOT` | the folder with `contracts`, `schemas`, `contexts` and `pki`; the consent-a-tron checkout if not set |

## Limits

A visitor can press 60 buttons in ten minutes, by the address at the end of `X-Forwarded-For`; without that header, as in a local run, there is no limit. A sender can make 30 requests and send 60 emails a day.

## Host it

The scripts for Utopia World are in the utopia-world repository, `deploy/consent`. The registry publishes the key it signs with at `/.well-known/did.json`, so that a certificate authority can check it.

## Test it

`scripts/test.sh` runs the registry with real wallets, the [ca-example-cawg](https://github.com/Cognitive-Proof/ca-example-cawg) certificate authority and Utopia's card issuer. It needs Docker, Node and those checkouts beside this one. It sends no email and uses a database of its own. Plain `cargo test` skips these tests.

## Not there yet

- **Certificates:** today's contain an email address, which becomes public in the file.
- **Mobile documents:** their issuer must allow the registry's two transaction types (consent and withdrawal). The registry keeps the result of its check, not the document's signed answer.
- **Revoked certificates and cards:** they can't be used for anything, so whoever loses theirs can't withdraw a consent they gave with it.
- **One instance:** sign-ins, QR codes and the count of what each visitor does are in memory.
- **Deleting:** a request and its photo can't be deleted yet.
- **JPG and PNG only.**

## License

Apache License 2.0. See [LICENSE](LICENSE).
