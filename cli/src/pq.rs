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
pub fn learn(sender: &Peer, inner: &Inner) -> anyhow::Result<bool> {
    let mut new_key = false;
    store::update_contacts(|all| {
        let Some(c) = all
            .values_mut()
            .find(|c| Peer::parse(&c.address).is_ok_and(|p| p.same_keys(sender)))
        else {
            return Ok(false);
        };
        let (changed, new) = apply(c, inner);
        new_key = new;
        Ok(changed)
    })?;
    Ok(new_key)
}

/// The fields of one message, applied to its sender's entry: (changed, new key).
/// - `kem`: its key; we seal LA2 to it from now on.
/// - `kem_ok` as sent, absent included: a contact that lost our key (removed and added again, or an older
///   binary rewrote its contacts.json) says so, and our key goes out again.
/// - Neither field: the sender has no LA2 (it went back to an older version, or its older daemon still runs),
///   so we forget its key and seal LA1, which it can open. A sender with LA2 always sends one of the two.
/// - A message older than the one that last changed these is ignored, so a delayed one cannot undo a newer one.
fn apply(c: &mut Contact, inner: &Inner) -> (bool, bool) {
    if inner.ts < c.kem_ts {
        return (false, false);
    }
    let before = (c.kem.clone(), c.kem_ok.clone());
    match inner.kem.as_ref().filter(|k| kem_key(k).is_some()) {
        Some(k) => c.kem = Some(k.clone()),
        None if inner.kem_ok.is_none() => c.kem = None,
        None => {}
    }
    c.kem_ok = inner.kem_ok.clone();
    let changed = (&c.kem, &c.kem_ok) != (&before.0, &before.1);
    if changed {
        // Our clock at most: a contact whose clock ran ahead and was then set right is not frozen out.
        c.kem_ts = inner.ts.min(crate::crypto::now_ms());
    }
    (changed, changed && c.kem.is_some() && c.kem != before.0)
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

    /// One message from `from` to `to`, sealed and opened, with the fields applied to each side's entry for
    /// the other (as stamp and learn do). Returns the envelope version.
    fn exchange(from: &Identity, from_has: &Contact, to: &Identity, to_has: &mut Contact) -> String {
        let mut m = Inner { v: 1, from: from.peer().address(false), to: to.id(), ts: now_ms(), id: uuid::Uuid::new_v4().to_string(), kind: "send".into(), ..Default::default() };
        stamp(from, &mut m, from_has);
        let env = seal(from, &to.peer(), from_has.kem.as_deref(), &m).unwrap();
        let (inner, _) = open(to, &env).unwrap();
        apply(to_has, &inner);
        String::from_utf8_lossy(&env[..3]).into()
    }

    fn converged(a: &Identity, b: &Identity) -> (Contact, Contact) {
        let (mut a_has_b, mut b_has_a) = (Contact::default(), Contact::default());
        for _ in 0..3 {
            exchange(a, &a_has_b, b, &mut b_has_a);
            exchange(b, &b_has_a, a, &mut a_has_b);
        }
        assert_eq!(exchange(a, &a_has_b, b, &mut b_has_a), "LA2");
        (a_has_b, b_has_a)
    }

    /// b loses a's key (removed and added again, or an older binary rewrote contacts.json): its next message
    /// says so (no kem_ok), a sends its key again, and b -> a is LA2 again.
    #[test]
    fn a_lost_key_comes_back() {
        let (a, b) = (Identity::generate("a"), Identity::generate("b"));
        let (mut a_has_b, _) = converged(&a, &b);
        let mut b_has_a = Contact::default();
        assert_eq!(exchange(&b, &b_has_a, &a, &mut a_has_b), "LA1");
        assert_eq!(exchange(&a, &a_has_b, &b, &mut b_has_a), "LA2");
        assert_eq!(exchange(&b, &b_has_a, &a, &mut a_has_b), "LA2");
    }

    /// b goes back to a version without LA2: its messages carry neither field, so a forgets b's key and
    /// seals LA1, which b opens. A delayed message from before b's key reached a changes nothing.
    #[test]
    fn a_contact_without_la2_gets_la1_again() {
        let (a, b) = (Identity::generate("a"), Identity::generate("b"));
        let early = Inner { v: 1, from: b.peer().address(false), to: a.id(), ts: now_ms() - 60_000, id: "early".into(), kind: "send".into(), ..Default::default() };
        let (mut a_has_b, _) = converged(&a, &b);
        assert_eq!(apply(&mut a_has_b, &early), (false, false));
        assert!(a_has_b.kem.is_some());
        let mut old_b = b.clone();
        old_b.kem = None;
        let plain = Inner { v: 1, from: b.peer().address(false), to: a.id(), ts: now_ms(), id: "old".into(), kind: "send".into(), ..Default::default() };
        let (inner, _) = open(&a, &seal(&old_b, &a.peer(), None, &plain).unwrap()).unwrap();
        apply(&mut a_has_b, &inner);
        let mut m = Inner { v: 1, from: a.peer().address(false), to: b.id(), ts: now_ms(), id: "x".into(), kind: "send".into(), ..Default::default() };
        stamp(&a, &mut m, &a_has_b);
        assert!(open(&old_b, &seal(&a, &b.peer(), a_has_b.kem.as_deref(), &m).unwrap()).is_ok());
    }

    /// A contact whose clock ran an hour ahead, then was set right: its next changes still apply.
    #[test]
    fn a_clock_that_ran_ahead_does_not_freeze_the_fields() {
        let (a, b) = (Identity::generate("a"), Identity::generate("b"));
        let mut a_has_b = Contact::default();
        let ahead = Inner { v: 1, from: b.peer().address(false), to: a.id(), ts: now_ms() + 3_600_000, id: "ahead".into(), kind: "send".into(), kem: b.kem_public(), ..Default::default() };
        assert!(apply(&mut a_has_b, &ahead).0);
        let fixed = Inner { ts: now_ms(), id: "fixed".into(), kem: None, kem_ok: None, ..ahead };
        assert!(apply(&mut a_has_b, &fixed).0);
        assert!(a_has_b.kem.is_none());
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
