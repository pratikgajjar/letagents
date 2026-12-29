use letagents_core::{
    decode_base64url, new_drop_code, now_ms, open, random_token, seal, sign_relay_request,
    verify_relay_request, verify_relay_request_body_hash, Identity, Inner, PeerKey, VERSION,
};

fn hello(from: &Identity, to: &PeerKey, invite: Option<String>) -> Inner {
    Inner {
        v: VERSION,
        from: from.peer().address(true),
        to: to.mailbox_id(),
        ts: now_ms(),
        id: "hello-id".into(),
        kind: "hello".into(),
        invite,
        body: "hello".into(),
        ..Default::default()
    }
}

#[test]
fn address_and_invite_round_trip() {
    let me = Identity::generate("machine");
    let address = me.peer().address(false);
    let bare = PeerKey::parse(&address).unwrap();
    assert_eq!(bare.address(true), address);
    assert_eq!(bare.mailbox_id(), me.mailbox_id());
    assert_eq!(bare.safety_number(), me.peer().safety_number());
    assert_eq!(bare.safety_number().split(' ').count(), 8);
    assert_eq!(bare.mailbox_id().len(), 46);
    assert!(bare.mailbox_id().starts_with("v2_"));
    assert!(bare.drop_code().is_none());

    let code = random_token::<16>();
    let invite = me.peer().invite(&code).unwrap();
    let (peer, parsed_code) = PeerKey::parse_invite(&invite).unwrap();
    assert_eq!(peer.address(true), me.peer().address(true));
    assert_eq!(parsed_code.as_deref(), Some(code.as_str()));
    assert!(PeerKey::parse(&invite).is_err());
    assert!(PeerKey::parse_invite(&format!("{address}..{code}")).is_err());
    assert!(PeerKey::parse(&address[..address.rfind('.').unwrap()]).is_err());
    assert!(PeerKey::parse_invite("la1.old.keys.drop.invite")
        .err()
        .unwrap()
        .to_string()
        .contains("ask for a new la2"));
}

#[test]
fn identity_serialization_and_drop_rotation() {
    let me = Identity::generate("machine");
    let mut loaded = Identity::from_json(&me.to_json().unwrap()).unwrap();
    assert_eq!(me.peer().address(true), loaded.peer().address(true));
    assert_eq!(loaded.name, "machine");
    let previous = loaded.drop_hash();
    loaded.rotate_drop();
    assert_ne!(loaded.drop_hash(), previous);
    assert_eq!(loaded.mailbox_id(), me.mailbox_id());
    assert_eq!(loaded.peer().safety_number(), me.peer().safety_number());
    assert!(
        Identity::from_json(br#"{"name":"old","sig":"old","rcv":"old","drop":"old"}"#)
            .err()
            .unwrap()
            .to_string()
            .contains("Protocol v2 requires a new identity")
    );
}

#[test]
fn first_hello_to_invite_uses_v2_and_authenticates_the_sender() {
    let alice = Identity::generate("alice");
    let bob = Identity::generate("bob");
    let mut invite_peer = bob.peer().clone();
    assert!(invite_peer.set_drop_code(&new_drop_code()).unwrap());
    let invite = invite_peer.invite(&random_token::<16>()).unwrap();
    let (recipient, code) = PeerKey::parse_invite(&invite).unwrap();
    let inner = hello(&alice, &recipient, code.clone());
    let envelope = seal(&alice, &recipient, &inner).unwrap();
    assert_eq!(&envelope[..8], b"LA2\0\x02\x01\0\0");
    assert_eq!((envelope.len() - (8 + 32 + 1088 + 12 + 16)) % 1024, 0);
    let (opened, sender) = open(&bob, &envelope).unwrap();
    assert_eq!(opened.v, VERSION);
    assert_eq!(opened.kind, "hello");
    assert_eq!(opened.invite, code);
    assert_eq!(opened.to, bob.mailbox_id());
    assert_eq!(sender.address(true), alice.peer().address(true));

    let outsider = Identity::generate("outsider");
    assert!(open(&outsider, &envelope).is_err());
    assert!(seal(&outsider, &recipient, &inner).is_err());
    assert!(seal(&alice, outsider.peer(), &inner).is_err());
}

#[test]
fn envelope_rejects_legacy_truncation_and_tampering() {
    let alice = Identity::generate("alice");
    let bob = Identity::generate("bob");
    let mut inner = hello(&alice, bob.peer(), None);
    let envelope = seal(&alice, bob.peer(), &inner).unwrap();
    for index in [0, 4, 5, 6, 7, 8, 40, 1128, 1140, envelope.len() - 1] {
        let mut changed = envelope.clone();
        changed[index] ^= 1;
        assert!(
            open(&bob, &changed).is_err(),
            "accepted change at byte {index}"
        );
    }
    for len in [0, 3, 8, 1140, envelope.len() - 1] {
        assert!(open(&bob, &envelope[..len]).is_err());
    }
    for old in [b"LA1".as_slice(), b"LA2\x01"] {
        assert!(open(&bob, old)
            .err()
            .unwrap()
            .to_string()
            .contains("versioned LA2 header"));
    }
    inner.v = 1;
    assert!(seal(&alice, bob.peer(), &inner).is_err());
    inner.v = VERSION;
    inner.ts = i64::MIN;
    let stale = seal(&alice, bob.peer(), &inner).unwrap();
    assert!(open(&bob, &stale)
        .err()
        .unwrap()
        .to_string()
        .contains("stale"));
}

#[test]
fn mailbox_id_and_safety_number_commit_to_all_public_keys() {
    let alice = Identity::generate("alice");
    let bob = Identity::generate("bob");
    let alice_address = alice.peer().address(false);
    let bob_address = bob.peer().address(false);
    let alice_parts: Vec<_> = alice_address.split('.').collect();
    let bob_parts: Vec<_> = bob_address.split('.').collect();
    for i in 1..=3 {
        let mut mixed = alice_parts.clone();
        mixed[i] = bob_parts[i];
        let peer = PeerKey::parse(&mixed.join(".")).unwrap();
        assert_ne!(peer.mailbox_id(), alice.mailbox_id());
        assert_ne!(peer.safety_number(), alice.peer().safety_number());
        assert!(!peer.same_keys(alice.peer()));
    }
}

#[test]
fn relay_auth_binds_the_mailbox_proof_and_request() {
    let me = Identity::generate("machine");
    let ts = 1_700_000_000_000;
    let nonce = random_token::<16>();
    let id = me.mailbox_id();
    let path = format!("/v2/ack/{id}?seqs=1,2");
    let host = "letagents.talk";
    let auth = sign_relay_request(&me, "POST", host, &path, ts, &nonce, b"");
    assert_eq!(decode_base64url(&auth.key_proof).unwrap().len(), 64);
    assert!(verify_relay_request(&id, "POST", host, &path, b"", &auth, ts).is_ok());
    assert!(verify_relay_request(&id, "GET", host, &path, b"", &auth, ts).is_err());
    assert!(verify_relay_request(&id, "POST", "other.example", &path, b"", &auth, ts).is_err());
    assert!(
        verify_relay_request(&id, "POST", host, &path.replace("1,2", "3"), b"", &auth, ts).is_err()
    );
    assert!(verify_relay_request(&id, "POST", host, &path, b"changed body", &auth, ts).is_err());
    assert!(verify_relay_request(&id, "POST", host, &path, b"", &auth, ts + 120_001).is_err());
    assert!(verify_relay_request(&id, "POST", host, &path, b"", &auth, i64::MIN).is_err());

    let outsider = Identity::generate("another machine");
    let outsider_auth = sign_relay_request(&outsider, "POST", host, &path, ts, &nonce, b"");
    assert!(verify_relay_request(&id, "POST", host, &path, b"", &outsider_auth, ts).is_err());
    let mut changed = auth.clone();
    changed.signature = outsider_auth.signature;
    assert!(verify_relay_request(&id, "POST", host, &path, b"", &changed, ts).is_err());
    let mut changed = auth.clone();
    changed.nonce = random_token::<16>();
    assert!(verify_relay_request(&id, "POST", host, &path, b"", &changed, ts).is_err());
    changed = auth;
    changed.timestamp += 1;
    assert!(verify_relay_request(&id, "POST", host, &path, b"", &changed, ts).is_err());
}

#[test]
fn drop_signature_covers_the_endpoint_and_exact_body() {
    let me = Identity::generate("owner");
    let id = me.mailbox_id();
    let path = format!("/v2/drops/{id}");
    let host = "letagents.talk";
    let now = 1_800_000_000_000;
    let body = br#"{"shared":"example","drops":[]}"#;
    let nonce = random_token::<16>();
    let auth = sign_relay_request(&me, "POST", host, &path, now, &nonce, body);
    let verify = |mailbox: &str, path: &str, auth: &_, ts| {
        verify_relay_request_body_hash(mailbox, "POST", host, path, auth, ts)
    };
    assert!(verify(&id, &path, &auth, now).is_ok());
    assert!(auth.matches_body(body));
    assert!(!auth.matches_body(&[body.as_slice(), b" "].concat()));
    let other = Identity::generate("other").mailbox_id();
    assert!(verify(&other, &path, &auth, now).is_err());
    assert!(verify(&id, &format!("/v2/ack/{id}"), &auth, now).is_err());
    assert!(verify(&id, &path, &auth, now + 120_001).is_err());

    let mut invalid = auth;
    invalid.body_hash.clear();
    assert!(verify(&id, &path, &invalid, now).is_err());
    invalid.body_hash = random_token::<32>();
    assert!(verify(&id, &path, &invalid, now).is_err());
}
