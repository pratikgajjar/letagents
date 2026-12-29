use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use ml_kem::{
    kem::{Key, KeyExport},
    MlKem768, Seed,
};
use rand::{rngs::OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    tokens::{b64, decode_fixed, digest, random_bytes, secure_eq},
    VERSION,
};

pub(crate) type KemPrivate = ml_kem::DecapsulationKey<MlKem768>;
type KemPublic = ml_kem::EncapsulationKey<MlKem768>;

/// A device's private identity and corresponding public address.
#[derive(ZeroizeOnDrop)]
pub struct Identity {
    #[zeroize(skip)]
    pub name: String,
    pub(crate) signing: SigningKey,
    pub(crate) receiving: StaticSecret,
    pub(crate) kem: KemPrivate,
    peer: PeerKey,
}

/// A device's public keys and an optional drop code.
#[derive(Clone, ZeroizeOnDrop)]
pub struct PeerKey {
    #[zeroize(skip)]
    pub(crate) sig: VerifyingKey,
    #[zeroize(skip)]
    pub(crate) rcv: PublicKey,
    #[zeroize(skip)]
    pub(crate) kem: KemPublic,
    drop: Option<Zeroizing<[u8; 16]>>,
}

impl Identity {
    pub fn generate(name: &str) -> Self {
        let mut seed = Zeroizing::new(Seed::default());
        OsRng.fill_bytes(seed.as_mut());
        Self::from_keys(
            name.into(),
            SigningKey::generate(&mut OsRng),
            StaticSecret::random_from_rng(OsRng),
            KemPrivate::from_seed(*seed),
            fresh_drop(),
        )
    }

    fn from_keys(
        name: String,
        signing: SigningKey,
        receiving: StaticSecret,
        kem: KemPrivate,
        drop: Zeroizing<[u8; 16]>,
    ) -> Self {
        let peer = PeerKey {
            sig: signing.verifying_key(),
            rcv: PublicKey::from(&receiving),
            kem: kem.encapsulation_key().clone(),
            drop: Some(drop),
        };
        Self {
            name,
            signing,
            receiving,
            kem,
            peer,
        }
    }

    pub fn peer(&self) -> &PeerKey {
        &self.peer
    }

    pub fn mailbox_id(&self) -> String {
        self.peer.mailbox_id()
    }

    pub fn drop_hash(&self) -> String {
        self.peer
            .drop_hash()
            .expect("identity always has a drop code")
    }

    /// Rotate the shared code while preserving the identity and mailbox ID.
    pub fn rotate_drop(&mut self) {
        self.peer.drop = Some(fresh_drop());
    }

    /// Load a serialized v2 identity. The caller owns and must protect the input buffer.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let file: IdentityFile = serde_json::from_slice(bytes).context("invalid identity file")?;
        ensure!(
            file.v == VERSION,
            "unsupported identity version (Protocol v2 requires a new identity)"
        );
        let mut sig = Zeroizing::new([0; 32]);
        let mut rcv = Zeroizing::new([0; 32]);
        let mut kem = Zeroizing::new([0; 64]);
        decode_fixed(&file.sig, sig.as_mut()).context("invalid signing key")?;
        decode_fixed(&file.rcv, rcv.as_mut()).context("invalid receiving key")?;
        decode_fixed(&file.kem_seed, kem.as_mut()).context("invalid encapsulation seed")?;
        Ok(Self::from_keys(
            file.name,
            SigningKey::from_bytes(&sig),
            StaticSecret::from(*rcv),
            KemPrivate::from_seed(Seed::from(*kem)),
            parse_drop(&file.drop)?,
        ))
    }

    /// Serialize a v2 identity, including its private keys.
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>> {
        let rcv = Zeroizing::new(self.receiving.to_bytes());
        let kem = Zeroizing::new(
            self.kem
                .to_seed()
                .expect("identity key is initialized from a seed"),
        );
        let file = IdentityFile {
            v: VERSION,
            name: self.name.clone(),
            sig: Zeroizing::new(b64(self.signing.as_bytes())),
            rcv: Zeroizing::new(b64(rcv.as_ref())),
            kem_seed: Zeroizing::new(b64(kem.as_ref())),
            drop: Zeroizing::new(
                self.peer
                    .drop_code()
                    .expect("identity always has a drop code"),
            ),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(512 + 6 * self.name.len()));
        serde_json::to_writer_pretty(&mut *bytes, &file)?;
        Ok(bytes)
    }

    #[cfg(all(feature = "fs", unix))]
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let bytes = Zeroizing::new(
            std::fs::read(path).with_context(|| format!("read {}", path.display()))?,
        );
        Self::from_json(&bytes).with_context(|| format!("parse {}", path.display()))
    }

    #[cfg(all(feature = "fs", unix))]
    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        use std::io::Write;

        let bytes = self.to_json()?;
        let dir = crate::state_file::replace(path, &bytes)
            .with_context(|| format!("save {}", path.display()))?;
        // The new file is already visible after rename.
        if let Err(e) = dir.sync_all() {
            let _ = writeln!(
                std::io::stderr().lock(),
                "warning: could not sync directory after replacing {}: {e}",
                path.display()
            );
        }
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct IdentityFile {
    #[serde(default)]
    v: u8,
    name: String,
    sig: Zeroizing<String>,
    rcv: Zeroizing<String>,
    #[serde(default)]
    kem_seed: Zeroizing<String>,
    drop: Zeroizing<String>,
}

fn fresh_drop() -> Zeroizing<[u8; 16]> {
    let mut bytes = Zeroizing::new([0; 16]);
    random_bytes(&mut bytes);
    bytes
}

fn parse_drop(code: &str) -> Result<Zeroizing<[u8; 16]>> {
    let mut bytes = Zeroizing::new([0; 16]);
    decode_fixed(code, bytes.as_mut()).context("invalid drop code")?;
    Ok(bytes)
}

fn validate_invite(code: &str) -> Result<()> {
    let mut bytes = Zeroizing::new([0; 16]);
    decode_fixed(code, bytes.as_mut()).context("invalid invite code")
}

impl PeerKey {
    pub fn parse(address: &str) -> Result<Self> {
        let (peer, invite) = Self::parse_invite(address)?;
        ensure!(
            invite.is_none(),
            "expected an address without an invite code"
        );
        Ok(peer)
    }

    /// Parse a bare address or a full invite, returning the invite code separately.
    pub fn parse_invite(address: &str) -> Result<(Self, Option<String>)> {
        let mut parts = address.trim().split('.');
        match parts.next() {
            Some("la2") => {}
            Some("la1") => bail!(
                "Protocol v2 does not support la1 addresses; ask for a new la2 address or invite"
            ),
            _ => bail!("expected a letagents la2 address or invite"),
        }
        let sig = parts.next().context("address is missing the signing key")?;
        let rcv = parts
            .next()
            .context("address is missing the receiving key")?;
        let kem = parts
            .next()
            .context("address is missing the encapsulation key")?;
        let drop = parts.next().map(parse_drop).transpose()?;
        let invite = parts.next();
        ensure!(parts.next().is_none(), "unexpected address fields");
        if let Some(code) = invite {
            validate_invite(code)?;
        }

        let mut sig_bytes = [0; 32];
        let mut rcv_bytes = [0; 32];
        let mut kem_bytes = Key::<KemPublic>::default();
        decode_fixed(sig, &mut sig_bytes).context("invalid address signing key")?;
        decode_fixed(rcv, &mut rcv_bytes).context("invalid address receiving key")?;
        decode_fixed(kem, &mut kem_bytes).context("invalid address encapsulation key")?;
        let sig = VerifyingKey::from_bytes(&sig_bytes).context("invalid address signing key")?;
        ensure!(!sig.is_weak(), "weak address signing key");
        let kem = KemPublic::new(&kem_bytes)
            .map_err(|_| anyhow::anyhow!("invalid address encapsulation key"))?;
        Ok((
            Self {
                sig,
                rcv: PublicKey::from(rcv_bytes),
                kem,
                drop,
            },
            invite.map(str::to_owned),
        ))
    }

    pub fn address(&self, with_drop: bool) -> String {
        let mut address = format!(
            "la2.{}.{}.{}",
            b64(self.sig.as_bytes()),
            b64(self.rcv.as_bytes()),
            b64(&self.kem.to_bytes())
        );
        if with_drop {
            if let Some(drop) = &self.drop {
                address.push('.');
                address.push_str(&Zeroizing::new(b64(drop.as_ref())));
            }
        }
        address
    }

    pub fn invite(&self, code: &str) -> Result<String> {
        ensure!(self.drop.is_some(), "an invite requires a drop code");
        validate_invite(code)?;
        let address = Zeroizing::new(self.address(true));
        Ok(format!("{address}.{code}", address = address.as_str()))
    }

    pub fn drop_code(&self) -> Option<String> {
        self.drop.as_ref().map(|drop| b64(drop.as_ref()))
    }

    pub fn drop_hash(&self) -> Option<String> {
        self.drop
            .as_ref()
            .map(|drop| b64(&digest(&[drop.as_ref()])))
    }

    /// Replace the peer's drop code. Returns whether the code changed.
    pub fn set_drop_code(&mut self, code: &str) -> Result<bool> {
        let drop = parse_drop(code)?;
        if self
            .drop
            .as_ref()
            .is_some_and(|current| secure_eq(current.as_ref(), drop.as_ref()))
        {
            return Ok(false);
        }
        self.drop = Some(drop);
        Ok(true)
    }

    pub(crate) fn mailbox_aux_hash(&self) -> [u8; 32] {
        digest(&[
            b"letagents:mailbox-aux:v2\0",
            self.rcv.as_bytes(),
            &self.kem.to_bytes(),
        ])
    }

    pub fn mailbox_id(&self) -> String {
        mailbox_id_from_proof(self.sig.as_bytes(), &self.mailbox_aux_hash())
    }

    pub fn safety_number(&self) -> String {
        let hash = digest(&[
            b"letagents:safety:v2\0",
            self.sig.as_bytes(),
            self.rcv.as_bytes(),
            &self.kem.to_bytes(),
        ]);
        let text = data_encoding::BASE32_NOPAD.encode(&hash[..20]);
        (0..text.len())
            .step_by(4)
            .map(|i| &text[i..i + 4])
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Whether these addresses use the same signing key.
    pub fn same_signer(&self, other: &Self) -> bool {
        self.sig == other.sig
    }

    /// Whether these addresses identify the same device, ignoring drop codes.
    pub fn same_keys(&self, other: &Self) -> bool {
        self.same_signer(other) && self.rcv == other.rcv && self.kem == other.kem
    }
}

pub(crate) fn mailbox_id_from_proof(sig: &[u8; 32], aux_hash: &[u8; 32]) -> String {
    let hash = digest(&[b"letagents:mailbox:v2\0", sig, aux_hash]);
    format!("v2_{}", b64(&hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_key_types_zeroize_and_identity_keeps_its_json_format() {
        fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
        zeroizes_on_drop::<Identity>();
        zeroizes_on_drop::<SigningKey>();
        zeroizes_on_drop::<KemPrivate>();
        zeroizes_on_drop::<aes::Aes256>();

        // These types zeroize on drop without implementing the marker trait.
        fn zeroizes<T: zeroize::Zeroize>() {}
        zeroizes::<StaticSecret>();
        zeroizes::<x25519_dalek::SharedSecret>();

        let identity = Identity::generate("test");
        let json = identity.to_json().unwrap();
        let loaded = Identity::from_json(&json).unwrap();
        assert_eq!(loaded.mailbox_id(), identity.mailbox_id());
        assert_eq!(*loaded.to_json().unwrap(), *json);
    }
}
