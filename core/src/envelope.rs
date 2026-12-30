use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, ensure, Result};
use ed25519_dalek::{Signature, Signer};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};
use zeroize::Zeroizing;

use crate::{
    now_ms,
    tokens::{b64, decode_fixed, digest, random_bytes, KemRng},
    Identity, PeerKey,
};

pub const KINDS: [&str; 7] = ["send", "ask", "reply", "list", "roster", "receipt", "hello"];
pub const RULE_KINDS: [&str; 4] = ["send", "ask", "reply", "list"];
pub const MAX_AGE_MS: i64 = 48 * 3600 * 1000 + 300_000;

const MESSAGE_DOMAIN: &[u8] = b"letagents-msg\n";
const ENVELOPE_DOMAIN: &[u8] = b"letagents:envelope\0";
const HKDF_INFO: &[u8] = b"letagents:envelope-key";
const ENVELOPE_VERSION: u8 = 1;
const HEADER_LEN: usize = 1;
const EPHEMERAL_END: usize = HEADER_LEN + 32;
const KEM_END: usize = EPHEMERAL_END + 1088;
const PREFIX_LEN: usize = KEM_END + 12;
const TAG_LEN: usize = 16;
const PAD_TO: usize = 1024;

/// Signed, encrypted message content.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Inner {
    pub from: String,
    pub to: String,
    pub ts: i64,
    pub id: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drop_ok: Option<String>,
    pub body: String,
}

#[derive(Serialize)]
struct PlainRef<'a> {
    inner: &'a str,
    sig: &'a str,
}

#[derive(Deserialize)]
struct Plain {
    inner: Zeroizing<String>,
    sig: String,
}

fn derive_key(
    shared: &SharedSecret,
    kem_shared: &[u8],
    ephemeral: &PublicKey,
    receiving: &PublicKey,
    kem_ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(shared.was_contributory(), "invalid envelope key agreement");
    let salt = [
        ephemeral.as_bytes().as_slice(),
        receiving.as_bytes(),
        &digest(&[kem_ct]),
    ]
    .concat();
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(shared.as_bytes());
    ikm[32..].copy_from_slice(kem_shared);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), ikm.as_ref())
        .expand(HKDF_INFO, key.as_mut())
        .expect("valid derived key length");
    Ok(key)
}

fn aad(prefix: &[u8], mailbox_id: &str) -> Vec<u8> {
    [ENVELOPE_DOMAIN, prefix, mailbox_id.as_bytes()].concat()
}

fn signed_message(prefix: &[u8], inner_json: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([MESSAGE_DOMAIN, prefix, inner_json.as_bytes()].concat())
}

fn validate_inner(inner: &Inner, mailbox_id: &str) -> Result<()> {
    ensure!(
        inner.to == mailbox_id,
        "message addressed to a different mailbox"
    );
    ensure!(KINDS.contains(&inner.kind.as_str()), "unknown message kind");
    Ok(())
}

/// Sign and seal a envelope for the recipient's public identity.
pub fn seal(me: &Identity, to: &PeerKey, inner: &Inner) -> Result<Vec<u8>> {
    let mailbox_id = to.mailbox_id();
    validate_inner(inner, &mailbox_id)?;
    ensure!(
        PeerKey::parse(&inner.from)?.same_keys(me.peer()),
        "message sender does not match signing identity"
    );

    let ephemeral = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_pub = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&to.rcv);
    let (kem_ct, kem_shared) = to.kem.encapsulate_with_rng(&mut KemRng);
    let kem_shared = Zeroizing::new(kem_shared);
    let key = derive_key(
        &shared,
        kem_shared.as_ref(),
        &ephemeral_pub,
        &to.rcv,
        &kem_ct,
    )?;

    let mut nonce = [0; 12];
    random_bytes(&mut nonce);
    let mut envelope = Vec::with_capacity(PREFIX_LEN);
    envelope.push(ENVELOPE_VERSION);
    envelope.extend(ephemeral_pub.as_bytes());
    envelope.extend(&kem_ct[..]);
    envelope.extend(nonce);

    let inner_json = Zeroizing::new(serde_json::to_string(inner)?);
    let signature = me.signing.sign(&signed_message(&envelope, &inner_json));
    let mut plain = Zeroizing::new(Vec::new());
    serde_json::to_writer(
        &mut *plain,
        &PlainRef {
            inner: &inner_json,
            sig: &b64(&signature.to_bytes()),
        },
    )?;
    let padded_len = plain.len().next_multiple_of(PAD_TO);
    plain.resize(padded_len, b' ');
    let ciphertext = Aes256Gcm::new_from_slice(key.as_ref())?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &plain,
                aad: &aad(&envelope, &mailbox_id),
            },
        )
        .map_err(|_| anyhow!("could not encrypt envelope"))?;
    envelope.extend(ciphertext);
    Ok(envelope)
}

/// Check a sealed envelope's public header and minimum length without opening it.
pub fn validate_envelope_header(envelope: &[u8]) -> Result<()> {
    ensure!(envelope.len() >= PREFIX_LEN + TAG_LEN, "truncated envelope");
    ensure!(
        envelope[0] == ENVELOPE_VERSION,
        "unsupported envelope format"
    );
    Ok(())
}

/// Decrypt a envelope and verify the sender's identity and message freshness.
pub fn open(me: &Identity, envelope: &[u8]) -> Result<(Inner, PeerKey)> {
    validate_envelope_header(envelope)?;
    let prefix = &envelope[..PREFIX_LEN];
    let ephemeral_bytes: [u8; 32] = prefix[HEADER_LEN..EPHEMERAL_END].try_into()?;
    let ephemeral = PublicKey::from(ephemeral_bytes);
    let kem_ct = &prefix[EPHEMERAL_END..KEM_END];
    let nonce: [u8; 12] = prefix[KEM_END..].try_into()?;
    let shared = me.receiving.diffie_hellman(&ephemeral);
    let kem_shared = Zeroizing::new(
        me.kem
            .decapsulate_slice(kem_ct)
            .map_err(|_| anyhow!("invalid envelope"))?,
    );
    let key = derive_key(
        &shared,
        kem_shared.as_ref(),
        &ephemeral,
        &me.peer().rcv,
        kem_ct,
    )?;
    let mailbox_id = me.mailbox_id();
    let plaintext = Zeroizing::new(
        Aes256Gcm::new_from_slice(key.as_ref())?
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &envelope[PREFIX_LEN..],
                    aad: &aad(prefix, &mailbox_id),
                },
            )
            .map_err(|_| anyhow!("could not decrypt envelope"))?,
    );
    let plain: Plain = serde_json::from_slice(plaintext.trim_ascii_end())?;
    let inner: Inner = serde_json::from_str(&plain.inner)?;
    let sender = PeerKey::parse(&inner.from)?;
    let mut sig = [0; 64];
    decode_fixed(&plain.sig, &mut sig)?;
    sender
        .sig
        .verify_strict(
            &signed_message(prefix, &plain.inner),
            &Signature::from_bytes(&sig),
        )
        .map_err(|_| anyhow!("invalid message signature"))?;
    validate_inner(&inner, &mailbox_id)?;
    ensure!(
        now_ms().abs_diff(inner.ts) <= MAX_AGE_MS as u64,
        "stale message"
    );
    Ok((inner, sender))
}
