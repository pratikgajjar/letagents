//! ABI: la_call takes a UTF-8 JSON request and an optional byte payload.
//! It returns (length << 32) | pointer. The first response byte identifies
//! JSON (0), raw bytes (1), or a UTF-8 error (2). Free all buffers with la_free.

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};

use anyhow::Result;
use letagents_core::{
    hash_drop_code, hash_invite_code, new_drop_code, open, random_hex, random_token, random_uuid,
    seal, sign_relay_request, Identity, Inner, PeerKey, MAX_AGE_MS, RULE_KINDS, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

#[link(wasm_import_module = "letagents")]
extern "C" {
    fn random_fill(ptr: *mut u8, len: usize);
}

fn host_entropy(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    // The host fills this entire buffer synchronously or throws.
    unsafe { random_fill(bytes.as_mut_ptr(), bytes.len()) };
    Ok(())
}

getrandom::register_custom_getrandom!(host_entropy);

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Config,
    Generate {
        name: String,
    },
    Load {
        identity: Zeroizing<String>,
    },
    Rotate {
        identity: Zeroizing<String>,
    },
    ParsePeer {
        address: String,
    },
    SameSigner {
        a: String,
        b: String,
    },
    WithDrop {
        address: String,
        drop: String,
    },
    Invite {
        address: String,
        code: String,
    },
    Seal {
        identity: Zeroizing<String>,
        address: String,
        inner: Inner,
    },
    Open {
        identity: Zeroizing<String>,
    },
    Sign {
        identity: Zeroizing<String>,
        method: String,
        host: String,
        path: String,
        ts: i64,
    },
    HashDrop {
        code: String,
    },
    HashInvite {
        code: String,
    },
    NewDrop,
    #[serde(rename = "request_id")]
    PendingId,
    MessageId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PeerView {
    address: String,
    full_address: String,
    id: String,
    drop: Option<String>,
    drop_hash: Option<String>,
    safety: String,
}

impl From<&PeerKey> for PeerView {
    fn from(peer: &PeerKey) -> Self {
        Self {
            address: peer.address(false),
            full_address: peer.address(true),
            id: peer.mailbox_id(),
            drop: peer.drop_code(),
            drop_hash: peer.drop_hash(),
            safety: peer.safety_number(),
        }
    }
}

#[derive(Serialize)]
struct IdentityView<'a> {
    #[serde(flatten)]
    peer: PeerView,
    name: &'a str,
    identity: &'a str,
}

fn identity_response(me: &Identity, identity: Option<&str>) -> Result<Vec<u8>> {
    let saved;
    let identity = match identity {
        Some(identity) => identity,
        None => {
            saved = me.to_json()?;
            std::str::from_utf8(&saved)?
        }
    };
    json_response(&IdentityView {
        peer: me.peer().into(),
        name: &me.name,
        identity,
    })
}

fn json_response(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut result = vec![0];
    serde_json::to_writer(&mut result, value)?;
    Ok(result)
}

fn call(request: Request, bytes: &[u8]) -> Result<Vec<u8>> {
    let value = match request {
        Request::Config => {
            json!({ "version": VERSION, "ruleKinds": RULE_KINDS, "maxAge": MAX_AGE_MS })
        }
        Request::Generate { name } => return identity_response(&Identity::generate(&name), None),
        Request::Load { identity } => {
            let me = Identity::from_json(identity.as_bytes())?;
            return identity_response(&me, Some(&identity));
        }
        Request::Rotate { identity } => {
            let mut me = Identity::from_json(identity.as_bytes())?;
            me.rotate_drop();
            return identity_response(&me, None);
        }
        Request::ParsePeer { address } => {
            let (peer, invite) = PeerKey::parse_invite(&address)?;
            json!({ "peer": PeerView::from(&peer), "invite": invite })
        }
        Request::SameSigner { a, b } => {
            json!(PeerKey::parse(&a)?.same_signer(&PeerKey::parse(&b)?))
        }
        Request::WithDrop { address, drop } => {
            let mut peer = PeerKey::parse(&address)?;
            peer.set_drop_code(&drop)?;
            json!(peer.address(true))
        }
        Request::Invite { address, code } => json!(PeerKey::parse(&address)?.invite(&code)?),
        Request::Seal {
            identity,
            address,
            inner,
        } => {
            let me = Identity::from_json(identity.as_bytes())?;
            let envelope = seal(&me, &PeerKey::parse(&address)?, &inner)?;
            let mut result = Vec::with_capacity(1 + envelope.len());
            result.push(1);
            result.extend(envelope);
            return Ok(result);
        }
        Request::Open { identity } => {
            let me = Identity::from_json(identity.as_bytes())?;
            let (inner, sender) = open(&me, bytes)?;
            json!({ "inner": inner, "sender": PeerView::from(&sender) })
        }
        Request::Sign {
            identity,
            method,
            host,
            path,
            ts,
        } => {
            let me = Identity::from_json(identity.as_bytes())?;
            let nonce = random_token::<16>();
            let headers = sign_relay_request(&me, &method, &host, &path, ts, &nonce, bytes);
            json!(std::collections::BTreeMap::from(headers.into_pairs()))
        }
        Request::HashDrop { code } => json!(hash_drop_code(&code)),
        Request::HashInvite { code } => json!(hash_invite_code(&code)),
        Request::NewDrop => json!(new_drop_code()),
        Request::PendingId => json!(random_hex::<4>()),
        Request::MessageId => json!(random_uuid()),
    };
    json_response(&value)
}

#[no_mangle]
extern "C" fn la_alloc(len: usize) -> *mut u8 {
    let layout = buffer_layout(len);
    // The returned memory stays live until the host calls la_free.
    let ptr = unsafe { alloc_zeroed(layout) };
    if ptr.is_null() {
        handle_alloc_error(layout);
    }
    ptr
}

fn buffer_layout(len: usize) -> Layout {
    Layout::from_size_align(len.max(1), 8)
        .expect("ABI buffer size")
        .pad_to_align()
}

#[no_mangle]
unsafe extern "C" fn la_free(ptr: *mut u8, len: usize) {
    // The host passes exactly the address and size of a live ABI buffer.
    std::slice::from_raw_parts_mut(ptr, len).zeroize();
    dealloc(ptr, buffer_layout(len));
}

#[no_mangle]
unsafe extern "C" fn la_call(
    request: *const u8,
    request_len: usize,
    bytes: *const u8,
    bytes_len: usize,
) -> u64 {
    // Both buffers belong to the host until this call returns.
    let request = std::slice::from_raw_parts(request, request_len);
    let bytes = std::slice::from_raw_parts(bytes, bytes_len);
    let mut response = serde_json::from_slice(request)
        .map_err(Into::into)
        .and_then(|request| call(request, bytes))
        .unwrap_or_else(|error| {
            let mut response = vec![2];
            response.extend(format!("{error:#}").bytes());
            response
        });
    let len = response.len();
    let ptr = la_alloc(len);
    ptr.copy_from_nonoverlapping(response.as_ptr(), len);
    response.zeroize();
    ((len as u64) << 32) | ptr as u64
}
