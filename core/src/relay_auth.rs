use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, VerifyingKey};

use crate::{
    identity::mailbox_id_from_proof,
    tokens::{b64, decode_fixed, digest, secure_eq},
    Identity,
};

const DOMAIN: &[u8] = b"letagents:relay-auth:v2\0";
const AUTH_WINDOW_MS: u64 = 120_000;

/// Wire values for authenticating an owner's mailbox request.
#[derive(Clone, Debug)]
pub struct RelayAuthHeaders {
    pub timestamp: i64,
    pub nonce: String,
    pub signature: String,
    /// Base64url of the signing public key followed by the auxiliary key commitment.
    pub key_proof: String,
    /// Base64url of the body hash already covered by the signature.
    pub body_hash: String,
}

impl RelayAuthHeaders {
    pub const TIMESTAMP_HEADER: &str = "x-la-ts";
    pub const NONCE_HEADER: &str = "x-la-nonce";
    pub const SIGNATURE_HEADER: &str = "x-la-sig";
    pub const KEY_PROOF_HEADER: &str = "x-la-proof";

    pub const BODY_HASH_HEADER: &'static str = "x-la-body-hash";

    pub fn into_pairs(self) -> [(&'static str, String); 5] {
        [
            (Self::TIMESTAMP_HEADER, self.timestamp.to_string()),
            (Self::NONCE_HEADER, self.nonce),
            (Self::SIGNATURE_HEADER, self.signature),
            (Self::KEY_PROOF_HEADER, self.key_proof),
            (Self::BODY_HASH_HEADER, self.body_hash),
        ]
    }

    /// Check the original bytes against the hash from a verified request.
    pub fn matches_body(&self, body: &[u8]) -> bool {
        secure_eq(self.body_hash.as_bytes(), b64(&digest(&[body])).as_bytes())
    }
}

fn transcript(
    mailbox_id: &str,
    method: &str,
    host: &str,
    path: &str,
    ts: i64,
    nonce: &str,
    body_hash: &[u8; 32],
) -> Vec<u8> {
    let mut message = DOMAIN.to_vec();
    for field in [mailbox_id, method, host, path, nonce] {
        message.extend((field.len() as u64).to_le_bytes());
        message.extend(field.as_bytes());
    }
    message.extend(ts.to_le_bytes());
    message.extend(body_hash);
    message
}

/// Sign a mailbox request. Use the exact request target (path and any query) and a fresh
/// base64url nonce from `random_token::<16>()`.
pub fn sign_relay_request(
    me: &Identity,
    method: &str,
    host: &str,
    path: &str,
    ts: i64,
    nonce: &str,
    body: &[u8],
) -> RelayAuthHeaders {
    let mut proof = [0; 64];
    proof[..32].copy_from_slice(me.peer().sig.as_bytes());
    proof[32..].copy_from_slice(&me.peer().mailbox_aux_hash());
    let body_hash = digest(&[body]);
    let signature = me.signing.sign(&transcript(
        &me.mailbox_id(),
        method,
        host,
        path,
        ts,
        nonce,
        &body_hash,
    ));
    RelayAuthHeaders {
        timestamp: ts,
        nonce: nonce.into(),
        signature: b64(&signature.to_bytes()),
        key_proof: b64(&proof),
        body_hash: b64(&body_hash),
    }
}

/// Verify freshness, mailbox binding and request authenticity. The relay enforces replay policy.
pub fn verify_relay_request(
    mailbox_id: &str,
    method: &str,
    host: &str,
    path: &str,
    body: &[u8],
    auth: &RelayAuthHeaders,
    now_ms: i64,
) -> Result<()> {
    verify_request(
        mailbox_id,
        method,
        host,
        path,
        &digest(&[body]),
        auth,
        now_ms,
    )
}

/// Authenticate the signed body hash before streaming the body. Verify the retrieved bytes
/// with `RelayAuthHeaders::matches_body` before accepting the request.
pub fn verify_relay_request_body_hash(
    mailbox_id: &str,
    method: &str,
    host: &str,
    path: &str,
    auth: &RelayAuthHeaders,
    now_ms: i64,
) -> Result<()> {
    let mut body_hash = [0; 32];
    decode_fixed(&auth.body_hash, &mut body_hash).context("invalid relay body hash")?;
    verify_request(mailbox_id, method, host, path, &body_hash, auth, now_ms)
}

fn verify_request(
    mailbox_id: &str,
    method: &str,
    host: &str,
    path: &str,
    body_hash: &[u8; 32],
    auth: &RelayAuthHeaders,
    now_ms: i64,
) -> Result<()> {
    ensure!(
        now_ms.abs_diff(auth.timestamp) <= AUTH_WINDOW_MS,
        "stale relay request"
    );
    decode_fixed(&auth.nonce, &mut [0; 16]).context("invalid relay nonce")?;
    let mut proof = [0; 64];
    decode_fixed(&auth.key_proof, &mut proof).context("invalid relay key proof")?;
    let (sig, aux_hash) = proof.split_at(32);
    let sig = sig.try_into()?;
    ensure!(
        mailbox_id == mailbox_id_from_proof(sig, aux_hash.try_into()?),
        "relay key proof does not match mailbox"
    );
    let mut signature = [0; 64];
    decode_fixed(&auth.signature, &mut signature).context("invalid relay signature encoding")?;
    VerifyingKey::from_bytes(sig)?
        .verify_strict(
            &transcript(
                mailbox_id,
                method,
                host,
                path,
                auth.timestamp,
                &auth.nonce,
                body_hash,
            ),
            &Signature::from_bytes(&signature),
        )
        .context("invalid relay signature")
}
