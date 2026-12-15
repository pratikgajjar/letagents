//! Post-quantum sealing per contact (LA2, PROTOCOL.md). Each side sends its ML-KEM-768 key (`kem`) in its signed
//! messages until the contact confirms it (`kem_ok`), and seals LA2 to a contact once it has that contact's key.
//! A contact on an older version never sends a key, so it keeps getting LA1, which it can read.

use crate::crypto::{b64, kem_key, sha256, Identity, Inner, Peer};
use crate::store::{self, Contact};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};

/// SHA-256 of an ML-KEM key (base64url in, base64url out).
fn key_hash(k: &str) -> Option<String> {
    B64.decode(k).ok().map(|raw| b64(&sha256(&[&raw])))
}

/// Add the ML-KEM fields to a message for contact `c`: `kem_ok` (we seal to it with this key) and, until it
/// confirms ours, `kem` (seal to us with this one).
pub fn stamp(me: &Identity, inner: &mut Inner, c: &Contact) {
    inner.kem_ok = c.kem.as_deref().and_then(key_hash);
    let ours = me.kem_public();
    if ours.as_deref().and_then(key_hash) != c.kem_ok {
        inner.kem = ours;
    }
}

/// Apply the ML-KEM fields of a verified message from a known contact, to that contact's own entry only.
/// Returns true when its key is new to us.
pub fn learn(sender: &Peer, inner: &Inner) -> bool {
    if inner.kem.is_none() && inner.kem_ok.is_none() {
        return false;
    }
    let mut new_key = false;
    store::update_contacts(|all| {
        let Some(c) = all.values_mut().find(|c| Peer::parse(&c.address).is_ok_and(|p| p.same_keys(sender))) else { return false };
        let mut changed = false;
        if let Some(k) = inner.kem.as_ref().filter(|k| kem_key(k).is_some()) {
            if c.kem.as_ref() != Some(k) {
                c.kem = Some(k.clone());
                new_key = true;
                changed = true;
            }
        }
        if inner.kem_ok.is_some() && c.kem_ok != inner.kem_ok {
            c.kem_ok = inner.kem_ok.clone();
            changed = true;
        }
        changed
    });
    new_key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{now_ms, open, seal};

    fn msg(from: &Identity, to: &Identity, c: &Contact) -> Inner {
        let mut m = Inner { v: 1, from: from.peer().address(false), to: to.id(), ts: now_ms(), id: uuid::Uuid::new_v4().to_string(), kind: "send".into(), ..Default::default() };
        stamp(from, &mut m, c);
        m
    }

    /// Two contacts on this version: the first message is LA1 and carries the key; once each has the other's
    /// key it seals LA2, and once each confirmed, no message carries a key any more.
    #[test]
    fn keys_are_exchanged_confirmed_and_then_left_out() {
        let (a, b) = (Identity::generate("a"), Identity::generate("b"));
        let (mut a_has_b, mut b_has_a) = (Contact::default(), Contact::default());
        let send = |from: &Identity, to: &Identity, from_has: &Contact, to_has: &mut Contact| {
            let m = msg(from, to, from_has);
            let env = seal(from, &to.peer(), from_has.kem.as_deref(), &m).unwrap();
            let (inner, _) = open(to, &env).unwrap();
            if let Some(k) = inner.kem.clone().filter(|k| kem_key(k).is_some()) {
                to_has.kem = Some(k);
            }
            if inner.kem_ok.is_some() {
                to_has.kem_ok = inner.kem_ok.clone();
            }
            (String::from_utf8_lossy(&env[..3]).to_string(), inner.kem.is_some())
        };
        assert_eq!(send(&a, &b, &a_has_b, &mut b_has_a), ("LA1".into(), true));
        assert_eq!(send(&b, &a, &b_has_a, &mut a_has_b), ("LA2".into(), true));
        assert_eq!(send(&a, &b, &a_has_b, &mut b_has_a), ("LA2".into(), false));
        assert_eq!(send(&b, &a, &b_has_a, &mut a_has_b), ("LA2".into(), false));
        // a's key changed (kem.json lost): its next message carries the new key again.
        let mut a2 = a.clone();
        a2.kem = Some(crate::crypto::new_kem_seed());
        assert!(msg(&a2, &b, &a_has_b).kem.is_some());
    }
}
