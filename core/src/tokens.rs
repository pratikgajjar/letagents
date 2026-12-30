use anyhow::{ensure, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine,
};
use data_encoding::HEXLOWER;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, Rng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn decode_fixed(value: &str, bytes: &mut [u8]) -> Result<()> {
    let len = URL_SAFE_NO_PAD.decode_slice(value, bytes)?;
    ensure!(len == bytes.len(), "expected {} bytes", bytes.len());
    Ok(())
}

pub(crate) fn random_bytes<const N: usize>(bytes: &mut [u8; N]) {
    OsRng.fill_bytes(bytes);
}

/// Adapt the same OS entropy source to the newer rand_core used by ML-KEM.
pub(crate) struct KemRng;

impl rand_core::TryRng for KemRng {
    type Error = rand_core::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        OsRng.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for KemRng {}

pub(crate) fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

pub fn decode_base64url(value: &str) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(value)?)
}

pub fn encode_base64url(bytes: impl AsRef<[u8]>) -> String {
    b64(bytes.as_ref())
}

pub fn encode_base64(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

/// CSP source expression for an inline script, including the surrounding single quotes.
pub fn csp_script_hash(js: &[u8]) -> String {
    format!("'sha256-{}'", encode_base64(digest(&[js])))
}

pub fn random_token<const N: usize>() -> String {
    let mut bytes = Zeroizing::new([0u8; N]);
    random_bytes(&mut bytes);
    b64(bytes.as_ref())
}

pub fn random_hex<const N: usize>() -> String {
    let mut bytes = Zeroizing::new([0u8; N]);
    random_bytes(&mut bytes);
    HEXLOWER.encode(bytes.as_ref())
}

/// A fresh UUID for use as a message or request ID.
pub fn random_uuid() -> String {
    let mut bytes = [0; 16];
    random_bytes(&mut bytes);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

/// Uniform sample from [0, 1) for retry jitter.
pub fn random_fraction() -> f64 {
    OsRng.gen_range(0.0..1.0)
}

pub fn new_drop_code() -> String {
    random_token::<16>()
}

pub fn hash_drop_code(code: &str) -> Option<String> {
    let mut bytes = Zeroizing::new([0u8; 16]);
    decode_fixed(code, bytes.as_mut()).ok()?;
    Some(b64(&digest(&[bytes.as_ref()])))
}

pub fn hash_invite_code(code: &str) -> String {
    b64(&digest(&[code.trim().as_bytes()]))
}

pub fn stable_session_id(label: &str) -> String {
    let bytes = digest(&[b"letagents-proxy:", label.as_bytes()]);
    let h = HEXLOWER.encode(&bytes[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

pub fn webhook_subscription_id(principal: &str, url: &str, name: &str, args: &str) -> String {
    let hash = digest(&[
        principal.as_bytes(),
        b"\n",
        url.as_bytes(),
        b"\n",
        name.as_bytes(),
        b"\n",
        args.as_bytes(),
    ]);
    format!("sub_{}", HEXLOWER.encode(&hash[..8]))
}

pub fn secure_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// A Standard Webhooks signing secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookSecret(Zeroizing<Vec<u8>>);

impl WebhookSecret {
    pub fn parse(value: &str) -> Option<Self> {
        let encoded = value.strip_prefix("whsec_")?;
        // Maximum encoded length for a 64-byte secret.
        if encoded.len() > 88 {
            return None;
        }
        let mut bytes = Zeroizing::new([0u8; 64]);
        let len = STANDARD
            .decode_slice(encoded, bytes.as_mut())
            .or_else(|_| STANDARD_NO_PAD.decode_slice(encoded, bytes.as_mut()))
            .ok()?;
        (24..=64)
            .contains(&len)
            .then(|| Self(Zeroizing::new(bytes[..len].to_vec())))
    }

    pub fn sign(&self, id: &str, ts: i64, body: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(format!("{id}.{ts}.{body}").as_bytes());
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_webhooks_signature_vector() {
        // Test vector from the Standard Webhooks spec / Svix libraries.
        let secret = WebhookSecret::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
        assert_eq!(
            secret.sign(
                "msg_p5jXN8AQM9LWM0D4loKWxJek",
                1614265330,
                r#"{"test": 2432232314}"#
            ),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
    }
}
