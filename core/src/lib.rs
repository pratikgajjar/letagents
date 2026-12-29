//! Shared implementation of the letagents v2 wire format.

mod envelope;
mod identity;
mod relay_auth;
mod tokens;

#[cfg(all(feature = "fs", unix))]
pub mod state_file;

pub use envelope::{open, seal, validate_envelope_header, Inner, KINDS, MAX_AGE_MS, RULE_KINDS};
pub use identity::{Identity, PeerKey};
pub use relay_auth::{
    sign_relay_request, verify_relay_request, verify_relay_request_body_hash, RelayAuthHeaders,
};
pub use tokens::{
    csp_script_hash, decode_base64url, encode_base64, encode_base64url, hash_drop_code,
    hash_invite_code, new_drop_code, random_fraction, random_hex, random_token, random_uuid,
    secure_eq, stable_session_id, webhook_subscription_id, WebhookSecret,
};

pub const VERSION: u8 = 2;

/// Unix time in milliseconds.
pub fn now_ms() -> i64 {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown", feature = "worker-js"))]
    {
        js_sys::Date::now() as i64
    }
    #[cfg(all(
        target_arch = "wasm32",
        target_os = "unknown",
        not(feature = "worker-js")
    ))]
    {
        #[link(wasm_import_module = "letagents")]
        extern "C" {
            fn unix_time_ms() -> f64;
        }
        // The host supplies a synchronous Unix clock.
        unsafe { unix_time_ms() as i64 }
    }
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => elapsed.as_millis() as i64,
            Err(error) => -(error.duration().as_millis() as i64),
        }
    }
}
