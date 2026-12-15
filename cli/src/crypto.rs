//! Keys, addresses and sealed envelopes. Everything here runs on the device; see PROTOCOL.md.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{array::Array, MlKem768};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

/// Message kinds. `send`/`ask`/`reply` carry agent text; `list`/`roster` share which agents are online;
/// `receipt` reports delivery or refusal; `hello` requests contact.
pub const KINDS: [&str; 7] = ["send", "ask", "reply", "list", "roster", "receipt", "hello"];
/// Kinds a contact rule can allow.
pub const RULE_KINDS: [&str; 4] = ["send", "ask", "reply", "list"];
const MSG_DOMAIN: &[u8] = b"letagents-msg-v1\n";
const HKDF_INFO: &[u8] = b"letagents-v1 aes-256-gcm";
/// LA2 (PROTOCOL.md, Envelope): X25519 and ML-KEM-768 together, so it holds while either one does.
const MSG_DOMAIN_V2: &[u8] = b"letagents-msg-v2\n";
const HKDF_INFO_V2: &[u8] = b"letagents-v2 x25519+ml-kem-768 aes-256-gcm";
/// ML-KEM-768 sizes (FIPS 203): encapsulation key and ciphertext.
pub const KEM_KEY_LEN: usize = 1184;
const KEM_CT_LEN: usize = 1088;
type KemDk = ml_kem::DecapsulationKey<MlKem768>;
type KemEk = ml_kem::EncapsulationKey<MlKem768>;
pub const MAX_AGE_MS: i64 = 48 * 3600 * 1000 + 300_000;

pub fn b64(b: &[u8]) -> String {
    B64.encode(b)
}
pub fn unb64<const N: usize>(s: &str) -> Result<[u8; N]> {
    B64.decode(s)?.try_into().map_err(|_| anyhow!("expected {N} bytes"))
}
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

/// This device's secrets. Stored at ~/.letagents/identity.json with mode 0600; the ML-KEM seed in kem.json
/// (store::identity), so an older daemon that rewrites identity.json never drops it.
#[derive(Serialize, Deserialize, Clone)]
pub struct Identity {
    pub name: String,
    sig: String,
    rcv: String,
    pub drop: String,
    /// ML-KEM-768 seed (64 random bytes). Never derived from the other keys: a quantum computer that breaks
    /// X25519 or Ed25519 would get it too.
    #[serde(skip)]
    pub kem: Option<[u8; 64]>,
}

/// A new random ML-KEM-768 seed.
pub fn new_kem_seed() -> [u8; 64] {
    let mut seed = [0u8; 64];
    OsRng.fill_bytes(&mut seed);
    seed
}

/// A valid ML-KEM-768 encapsulation key (base64url), as a contact sends it.
pub fn kem_key(b64_key: &str) -> Option<KemEk> {
    let raw = B64.decode(b64_key).ok().filter(|r| r.len() == KEM_KEY_LEN)?;
    KemEk::new(&Array::try_from(raw.as_slice()).ok()?).ok()
}

/// Someone's public address: `la1.<sig pub>.<box pub>[.<drop>]`.
#[derive(Clone, PartialEq, Eq)]
pub struct Peer {
    pub sig: [u8; 32],
    pub rcv: [u8; 32],
    pub drop: Option<[u8; 16]>,
}

impl Identity {
    pub fn generate(name: &str) -> Self {
        let mut drop = [0u8; 16];
        OsRng.fill_bytes(&mut drop);
        Identity {
            name: name.into(),
            sig: b64(&SigningKey::generate(&mut OsRng).to_bytes()),
            rcv: b64(&StaticSecret::random_from_rng(OsRng).to_bytes()),
            drop: b64(&drop),
            kem: Some(new_kem_seed()),
        }
    }
    pub fn signing(&self) -> SigningKey {
        SigningKey::from_bytes(&unb64::<32>(&self.sig).expect("identity sig key"))
    }
    fn receiving(&self) -> StaticSecret {
        StaticSecret::from(unb64::<32>(&self.rcv).expect("identity box key"))
    }
    pub fn peer(&self) -> Peer {
        Peer {
            sig: self.signing().verifying_key().to_bytes(),
            rcv: XPublic::from(&self.receiving()).to_bytes(),
            drop: Some(unb64::<16>(&self.drop).expect("identity drop")),
        }
    }
    pub fn id(&self) -> String {
        b64(&self.peer().sig)
    }
    pub fn drop_hash(&self) -> String {
        b64(&sha256(&[&unb64::<16>(&self.drop).unwrap()]))
    }
    /// The same keys with a new shared drop code (see drops.rs: the shared code is replaced after a removal).
    pub fn with_new_drop(&self) -> Identity {
        let mut drop = [0u8; 16];
        OsRng.fill_bytes(&mut drop);
        Identity { drop: b64(&drop), ..self.clone() }
    }
    pub fn sign(&self, msg: &[u8]) -> String {
        b64(&self.signing().sign(msg).to_bytes())
    }
    fn kem_dk(&self) -> Option<KemDk> {
        self.kem.map(|s| KemDk::from_seed(Array::from(s)))
    }
    /// Our ML-KEM-768 encapsulation key (base64url), sent to contacts in `kem` until they confirm it.
    pub fn kem_public(&self) -> Option<String> {
        self.kem_dk().map(|dk| b64(&dk.encapsulation_key().to_bytes()))
    }
}

impl Peer {
    pub fn parse(addr: &str) -> Result<Self> {
        let p: Vec<&str> = addr.trim().split('.').collect();
        if p.first() != Some(&"la1") || !(p.len() == 3 || p.len() == 4) {
            bail!("not a letagents address (la1.<sig>.<box>[.<drop>])");
        }
        Ok(Peer {
            sig: unb64(p[1]).context("address sig key")?,
            rcv: unb64(p[2]).context("address box key")?,
            drop: if p.len() == 4 { Some(unb64(p[3]).context("address drop")?) } else { None },
        })
    }
    pub fn address(&self, with_drop: bool) -> String {
        let mut a = format!("la1.{}.{}", b64(&self.sig), b64(&self.rcv));
        if let (true, Some(d)) = (with_drop, self.drop) {
            a.push('.');
            a.push_str(&b64(&d));
        }
        a
    }
    pub fn id(&self) -> String {
        b64(&self.sig)
    }
    /// Short fingerprint humans compare over a channel they already trust.
    pub fn safety_number(&self) -> String {
        let h = sha256(&[&self.sig, &self.rcv]);
        let s = data_encoding::BASE32_NOPAD.encode(&h[..20]);
        s.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
    }
    pub fn same_keys(&self, o: &Peer) -> bool {
        self.sig == o.sig && self.rcv == o.rcv
    }
}

/// The signed, encrypted content of a message.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Inner {
    pub v: u8,
    pub from: String,
    pub to: String,
    pub ts: i64,
    pub id: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Sending agent on the sender's machine (vouched for by the sender's device key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_agent: Option<String>,
    /// Target agent on the recipient's machine.
    #[serde(default, alias = "session", skip_serializing_if = "Option::is_none")]
    pub to_agent: Option<String>,
    /// hello only: the one-time invite code from the recipient's invite (accepts the contact at once)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    /// The drop code the sender gave the recipient: write to me with this (drops.rs). Sent until confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop: Option<String>,
    /// base64url(SHA-256(the drop code the sender writes to the recipient with)): confirms a code it got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_ok: Option<String>,
    /// The sender's ML-KEM-768 encapsulation key (pq.rs): seal LA2 to me with it. Sent until confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
    /// base64url(SHA-256(the ML-KEM key the sender seals to the recipient with)): confirms a key it got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ok: Option<String>,
    pub body: String,
}

#[derive(Serialize, Deserialize)]
struct Plain {
    inner: String,
    sig: String,
}

fn derive_key(shared: &[u8; 32], eph: &[u8; 32], rcv: &[u8; 32]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph);
    salt[32..].copy_from_slice(rcv);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), shared).expand(HKDF_INFO, &mut key).expect("hkdf length");
    key
}
fn aad(rcpt_id: &str) -> Vec<u8> {
    [b"letagents-v1".as_slice(), rcpt_id.as_bytes()].concat()
}

fn derive_key_v2(x: &[u8; 32], k: &[u8], eph: &[u8; 32], rcv: &[u8; 32], kem_ct: &[u8]) -> [u8; 32] {
    let salt = [eph.as_slice(), rcv, &sha256(&[kem_ct])].concat();
    let ikm = [x.as_slice(), k].concat();
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(HKDF_INFO_V2, &mut key).expect("hkdf length");
    key
}
fn aad_v2(rcpt_id: &str) -> Vec<u8> {
    [b"letagents-v2".as_slice(), rcpt_id.as_bytes()].concat()
}

/// Sign `inner` with our key, then encrypt it to `to` with a fresh one-time X25519 key: LA1, or LA2 when we
/// have the contact's ML-KEM-768 key (`kem`, learned from its own signed messages; see pq.rs).
pub fn seal(me: &Identity, to: &Peer, kem: Option<&str>, inner: &Inner) -> Result<Vec<u8>> {
    let eph = StaticSecret::random_from_rng(OsRng);
    let eph_pub = XPublic::from(&eph).to_bytes();
    let ek = match kem {
        Some(k) => Some(kem_key(k).context("bad ML-KEM key for this contact")?),
        None => None,
    };
    let (kem_ct, kem_shared) = match &ek {
        Some(ek) => {
            let (ct, k) = ek.encapsulate();
            (Some(ct.to_vec()), Some(k.to_vec()))
        }
        None => (None, None),
    };
    let inner_json = serde_json::to_string(inner)?;
    let signed = match &kem_ct {
        Some(ct) => [MSG_DOMAIN_V2, &eph_pub, &sha256(&[ct]), b"\n", inner_json.as_bytes()].concat(),
        None => [MSG_DOMAIN, &eph_pub, b"\n", inner_json.as_bytes()].concat(),
    };
    let plain = serde_json::to_vec(&Plain { inner: inner_json, sig: me.sign(&signed) })?;
    let mut padded = plain;
    let pad = (1024 - padded.len() % 1024) % 1024;
    padded.extend(std::iter::repeat_n(b' ', pad));

    let shared = eph.diffie_hellman(&XPublic::from(to.rcv));
    let (key, aad, head) = match (&kem_ct, &kem_shared) {
        (Some(ct), Some(k)) => (derive_key_v2(shared.as_bytes(), k, &eph_pub, &to.rcv, ct), aad_v2(&to.id()), [b"LA2".as_slice(), &eph_pub, ct].concat()),
        _ => (derive_key(shared.as_bytes(), &eph_pub, &to.rcv), aad(&to.id()), [b"LA1".as_slice(), &eph_pub].concat()),
    };
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = Aes256Gcm::new_from_slice(&key)?
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &padded, aad: &aad })
        .map_err(|_| anyhow!("encrypt failed"))?;
    Ok([head.as_slice(), &nonce, &ct].concat())
}

/// Decrypt an envelope addressed to us and verify the sender's signature.
pub fn open(me: &Identity, env: &[u8]) -> Result<(Inner, Peer)> {
    let v2 = env.starts_with(b"LA2");
    if !(v2 || env.starts_with(b"LA1")) || env.len() < 63 + if v2 { KEM_CT_LEN } else { 0 } {
        bail!("bad envelope");
    }
    let eph_pub: [u8; 32] = env[3..35].try_into()?;
    let kem_ct = if v2 { &env[35..35 + KEM_CT_LEN] } else { &env[35..35] };
    let body = &env[35 + kem_ct.len()..];
    let nonce = &body[..12];
    let my = me.peer();
    let shared = me.receiving().diffie_hellman(&XPublic::from(eph_pub));
    let (key, aad) = if v2 {
        let dk = me.kem_dk().context("bad envelope (LA2 without an ML-KEM key)")?;
        let k = dk.decapsulate_slice(kem_ct).map_err(|_| anyhow!("bad envelope"))?;
        (derive_key_v2(shared.as_bytes(), &k, &eph_pub, &my.rcv, kem_ct), aad_v2(&my.id()))
    } else {
        (derive_key(shared.as_bytes(), &eph_pub, &my.rcv), aad(&my.id()))
    };
    let padded = Aes256Gcm::new_from_slice(&key)?
        .decrypt(Nonce::from_slice(nonce), Payload { msg: &body[12..], aad: &aad })
        .map_err(|_| anyhow!("cannot decrypt (tampered, or not for us)"))?;
    let plain: Plain = serde_json::from_slice(padded.trim_ascii_end())?;
    let inner: Inner = serde_json::from_str(&plain.inner)?;
    let sender = Peer::parse(&inner.from)?;
    let signed = if v2 {
        [MSG_DOMAIN_V2, &eph_pub, &sha256(&[kem_ct]), b"\n", plain.inner.as_bytes()].concat()
    } else {
        [MSG_DOMAIN, &eph_pub, b"\n", plain.inner.as_bytes()].concat()
    };
    VerifyingKey::from_bytes(&sender.sig)?
        .verify_strict(&signed, &Signature::from_bytes(&unb64::<64>(&plain.sig)?))
        .map_err(|_| anyhow!("bad signature"))?;
    if inner.v != 1 || inner.to != my.id() {
        bail!("not addressed to us");
    }
    if !KINDS.contains(&inner.kind.as_str()) {
        bail!("unknown kind");
    }
    if (now_ms() - inner.ts).abs() > MAX_AGE_MS {
        bail!("stale message");
    }
    Ok((inner, sender))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(from: &Identity, to: &Identity, body: &str) -> Inner {
        Inner {
            v: 1,
            from: from.peer().address(false),
            to: to.id(),
            ts: now_ms(),
            id: uuid::Uuid::new_v4().to_string(),
            kind: "send".into(),
            reply_to: None,
            from_agent: None,
            body: body.into(),
            ..Default::default()
        }
    }

    #[test]
    fn seal_open_tamper_and_misroute() {
        let (a, b, c) = (Identity::generate("a"), Identity::generate("b"), Identity::generate("c"));
        let env = seal(&a, &b.peer(), None, &msg(&a, &b, "hi")).unwrap();
        assert_eq!(env.len() % 1024, 3 + 32 + 12 + 16);
        let (inner, sender) = open(&b, &env).unwrap();
        assert_eq!(inner.body, "hi");
        assert!(sender.same_keys(&a.peer()));
        let mut bad = env.clone();
        bad[100] ^= 1;
        assert!(open(&b, &bad).is_err());
        assert!(open(&c, &env).is_err());
    }

    #[test]
    fn la2_seal_open_tamper_misroute_and_no_key() {
        let (a, b, c) = (Identity::generate("a"), Identity::generate("b"), Identity::generate("c"));
        let bk = b.kem_public().unwrap();
        assert!(kem_key(&bk).is_some());
        assert!(kem_key(&bk[..bk.len() - 4]).is_none());
        let env = seal(&a, &b.peer(), Some(&bk), &msg(&a, &b, "hi")).unwrap();
        assert_eq!(&env[..3], b"LA2");
        assert_eq!(env.len() % 1024, (3 + 32 + KEM_CT_LEN + 12 + 16) % 1024);
        let (inner, sender) = open(&b, &env).unwrap();
        assert_eq!(inner.body, "hi");
        assert!(sender.same_keys(&a.peer()));
        // Any changed byte fails: the X25519 key, the ML-KEM ciphertext, the nonce or the body.
        for i in [5, 40, 35 + KEM_CT_LEN + 2, env.len() - 3] {
            let mut bad = env.clone();
            bad[i] ^= 1;
            assert!(open(&b, &bad).is_err(), "byte {i}");
        }
        assert!(open(&c, &env).is_err());
        // Sealed to b's X25519 key but c's ML-KEM key: neither b nor c opens it.
        let mixed = seal(&a, &b.peer(), Some(&c.kem_public().unwrap()), &msg(&a, &b, "hi")).unwrap();
        assert!(open(&b, &mixed).is_err() && open(&c, &mixed).is_err());
        // A device without an ML-KEM key (an identity not yet upgraded) refuses LA2 and still reads LA1.
        let mut old = b.clone();
        old.kem = None;
        assert!(open(&old, &env).is_err());
        assert!(open(&old, &seal(&a, &b.peer(), None, &msg(&a, &b, "v1")).unwrap()).is_ok());
    }
}
