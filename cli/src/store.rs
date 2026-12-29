//! Local state in ~/.letagents (or $LETAGENTS_HOME): identity, contacts, pending requests, seen ids.

use crate::crypto::{
    b64, new_kem_seed, now_ms, sha256, unb64_secret, Identity, Peer, MAX_AGE_MS, RULE_KINDS,
};
use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub fn home() -> PathBuf {
    std::env::var_os("LETAGENTS_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".letagents"))
}

fn path(name: &str) -> PathBuf {
    home().join(name)
}

fn read_optional<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse {}", path.display()))
        .map(Some)
}

pub fn read<T: DeserializeOwned + Default>(name: &str) -> Result<T> {
    Ok(read_optional(&path(name))?.unwrap_or_default())
}

pub fn ensure_home() -> Result<()> {
    let home = home();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&home)?;
    // A directory made before (by hand, or by another tool) may be open to other users: close it.
    if fs::metadata(&home)?.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().expect("state path has a parent");
    let dir = File::open(parent)?;
    let (tmp, mut file) = loop {
        let tmp = parent.join(format!(".letagents-{}.tmp", uuid::Uuid::new_v4()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    };
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let mut bytes = Zeroizing::new(Vec::new());
        serde_json::to_writer_pretty(&mut *bytes, value)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        dir.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Opened in place, never replaced, so processes always lock the same file.
fn lock_file(path: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    lock.lock()?;
    Ok(lock)
}

pub fn write<T: Serialize>(name: &str, v: &T) -> Result<()> {
    ensure_home()?;
    write_atomic(&path(name), v).with_context(|| format!("save {}", path(name).display()))
}

pub fn identity() -> Result<Identity> {
    let mut id: Identity = read_optional(&path("identity.json"))?.with_context(|| {
        format!(
            "no identity in {}; run: letagents init <name>",
            home().display()
        )
    })?;
    id.validate()?;
    id.kem = Some(kem_seed()?);
    Ok(id)
}

pub fn create_identity(name: &str) -> Result<Identity> {
    ensure_home()?;
    let _lock = lock_file(&path("kem.lock"))?;
    if path("identity.json").try_exists()? {
        bail!("{} exists; refusing to overwrite keys", path("identity.json").display());
    }
    // Keep the seed from an interrupted initialization. Publish identity.json last.
    let mut id = Identity::generate(name);
    id.kem = Some(load_or_create_kem(&path("kem.json"), || {
        id.kem.take().expect("new identity has an ML-KEM seed")
    })?);
    write("identity.json", &id)?;
    Ok(id)
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// The ML-KEM-768 seed, in its own file: an older daemon rewrites identity.json without fields it does not know.
#[derive(Serialize, Deserialize)]
struct KemSeed {
    seed: Zeroizing<String>,
}

fn read_kem(path: &Path) -> Result<Option<Zeroizing<[u8; 64]>>> {
    read_optional::<KemSeed>(path)?
        .map(|k| {
            unb64_secret(&k.seed).with_context(|| format!("invalid seed in {}", path.display()))
        })
        .transpose()
}

/// Called with kem.lock held.
fn load_or_create_kem(
    path: &Path,
    generate: impl FnOnce() -> Zeroizing<[u8; 64]>,
) -> Result<Zeroizing<[u8; 64]>> {
    if let Some(seed) = read_kem(path)? {
        return Ok(seed);
    }
    let seed = generate();
    write_atomic(
        path,
        &KemSeed {
            seed: Zeroizing::new(b64(seed.as_ref())),
        },
    )?;
    Ok(seed)
}

fn kem_seed() -> Result<Zeroizing<[u8; 64]>> {
    let seed_path = path("kem.json");
    if let Some(seed) = read_kem(&seed_path)? {
        return Ok(seed);
    }
    ensure_home()?;
    let _lock = lock_file(&path("kem.lock"))?;
    load_or_create_kem(&seed_path, new_kem_seed)
}

/// A trusted peer and what it may do. Rules live only on this device.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Contact {
    pub address: String,
    pub allow: Vec<String>,
    /// Default local agent for its messages
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    pub added: i64,
    /// Per-agent rules. If any exist, a message must also match one: their agent (`from`), our agent (`to`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<AgentRule>,
    /// The one-time code from their invite; sent in our hello so they add us at once
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    /// The drop code we gave this contact (drops.rs). The relay holds only its SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub our_drop: Option<String>,
    /// It confirmed (`drop_ok`) that it writes to us with `our_drop`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub our_drop_ok: bool,
    /// Its ML-KEM-768 key (pq.rs), from its own signed messages: messages to it are sealed LA2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
    /// SHA-256 of the ML-KEM key of ours it confirmed (`kem_ok`). Ours is sent until this matches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ok: Option<String>,
    /// `ts` of its message that last changed `kem` or `kem_ok`: an older message does not change them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub kem_ts: i64,
    /// The one local agent this contact is bound to (`--agent`): the daemon lets that agent write only to
    /// this contact. Local only, never sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<Bind>,
    /// The human's reminder about this contact (`--note`), shown in the label of its messages. Not a control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A contact bound to one local agent. See docs/DECISIONS.md #13.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Bind {
    pub agent: String,
    /// Only the bound agent may write to this contact (other local agents are refused).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclusive: bool,
}

/// What `--agent`, `--exclusive` and `--note` ask for. Kept with an invite until the invite is used.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct BindSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclusive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl BindSpec {
    pub fn is_empty(&self) -> bool {
        self.agent.is_none() && self.note.is_none()
    }
}

/// The inbound rules of a bound contact: its agents may send, ask and reply to `agent`, nothing else
/// (no other agent, no `list`).
pub fn bind_rules(agent: &str) -> Vec<AgentRule> {
    vec![
        AgentRule { from: "*".into(), to: agent.into(), allow: vec!["send".into(), "ask".into(), "reply".into()] },
        AgentRule { from: "*".into(), to: "*".into(), allow: vec![] },
    ]
}

/// A note as shown in a label: one line, at most 120 characters.
pub fn clean_note(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().chars().take(120).collect()
}

/// The contact a local agent is bound to, if any.
pub fn bound_to(agent: &str, all: &Contacts) -> Option<(String, Bind)> {
    all.iter().find_map(|(n, c)| c.bind.as_ref().filter(|b| b.agent == agent).map(|b| (n.clone(), b.clone())))
}

/// Can `agent` be bound to `contact` (None: a contact still to come, from an invite)?
pub fn check_bind_agent(agent: &str, contact: Option<&str>, all: &Contacts) -> Result<()> {
    let bad = agent.is_empty() || agent.len() > 80 || agent.contains(['/', '@', '*']) || agent.chars().any(char::is_control);
    if bad || agent == "inbox" || agent == "letagents-daemon" || all.contains_key(agent) {
        bail!("{agent:?} cannot be bound: use a plain local agent name (no / @ *, not a contact, not inbox)");
    }
    if let Some((other, _)) = bound_to(agent, all).filter(|(o, _)| Some(o.as_str()) != contact) {
        bail!("{agent} is already bound to contact {other}: one agent serves one contact (letagents contact unbind {other})");
    }
    Ok(())
}

/// Bind contact `name` to a local agent (writes its inbound rules) and/or set its note.
pub fn apply_bind(name: &str, spec: &BindSpec) -> Result<()> {
    let _guard = state_lock()?;
    let mut all = contacts()?;
    if let Some(agent) = &spec.agent {
        check_bind_agent(agent, Some(name), &all)?;
    }
    let c = all.get_mut(name).with_context(|| format!("no contact {name}"))?;
    if let Some(agent) = &spec.agent {
        c.rules = bind_rules(agent);
        c.bind = Some(Bind { agent: agent.clone(), exclusive: spec.exclusive });
    }
    if let Some(note) = &spec.note {
        let n = clean_note(note);
        c.note = if n.is_empty() { None } else { Some(n) };
    }
    write("contacts.json", &all)
}

/// Undo a binding: the contact may reach every agent again (its allow list applies). Returns the agent.
pub fn unbind(name: &str) -> Result<String> {
    let _guard = state_lock()?;
    let mut all = contacts()?;
    let c = all.get_mut(name).with_context(|| format!("no contact {name}"))?;
    let b = c.bind.take().with_context(|| format!("contact {name} is not bound"))?;
    if c.rules == bind_rules(&b.agent) {
        c.rules.clear();
    }
    write("contacts.json", &all)?;
    Ok(b.agent)
}

/// invite_binds.json: base64url(SHA-256(code)) -> the binding for whoever uses that invite.
type InviteBinds = BTreeMap<String, BindSpec>;

/// Keep a binding with an invite code; it is applied when the code is used.
pub fn save_invite_bind(code: &str, spec: &BindSpec) -> Result<()> {
    let _guard = state_lock()?;
    let live: Invites = read("invites.json")?;
    let mut all: InviteBinds = read("invite_binds.json")?;
    all.retain(|k, _| live.contains_key(k));
    all.insert(invite_key(code), spec.clone());
    write("invite_binds.json", &all)
}

/// May this contact see our whole roster (presence)? Only if it may `list` and no machine-wide rule says no.
pub fn may_see_roster(c: &Contact) -> bool {
    c.allow.iter().any(|k| k == "list") && (c.rules.is_empty() || c.rules.iter().find(|r| r.to == "*").is_some_and(|r| r.from == "*" && r.allow.iter().any(|k| k == "list")))
}

/// An invite code is valid this long, for one use.
pub const INVITE_TTL_MS: i64 = 7 * 24 * 3600 * 1000;

/// invites.json: base64url(SHA-256(code)) -> expiry (ms). Only the hash is kept.
type Invites = BTreeMap<String, i64>;

pub fn invite_key(code: &str) -> String {
    b64(&sha256(&[code.trim().as_bytes()]))
}

/// A new one-time invite code (16 random bytes, base64url), valid for 7 days.
pub fn new_invite() -> Result<String> {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let code = b64(&b);
    let _guard = state_lock()?;
    let mut all: Invites = read("invites.json")?;
    all.retain(|_, exp| *exp > now_ms());
    all.insert(invite_key(&code), now_ms() + INVITE_TTL_MS);
    write("invites.json", &all)?;
    Ok(code)
}

/// Serializes local state read-modify-write across CLI and daemon processes.
pub fn state_lock() -> Result<File> {
    ensure_home()?;
    lock_file(&path("state.lock"))
}

/// Read-modify-write contacts.json under the lock. Return false to skip an unchanged write.
pub fn update_contacts(f: impl FnOnce(&mut Contacts) -> Result<bool>) -> Result<bool> {
    let _guard = state_lock()?;
    let mut all = contacts()?;
    let changed = f(&mut all)?;
    if changed {
        write("contacts.json", &all)?;
    }
    Ok(changed)
}

/// Use an invite code: true once if it exists and has not expired; it is deleted either way.
pub fn redeem_invite(code: Option<&str>) -> Result<Option<&str>> {
    let Some(code) = code else { return Ok(None) };
    let _guard = state_lock()?;
    let mut all: Invites = read("invites.json")?;
    let before = all.len();
    let hit = all.remove(&invite_key(code)).is_some_and(|exp| exp > now_ms());
    all.retain(|_, exp| *exp > now_ms());
    if all.len() != before {
        write("invites.json", &all)?;
    }
    Ok(hit.then_some(code))
}

/// An invite is an address with a 5th part, the code: `la1.<sig>.<box>.<drop>.<code>`.
pub fn split_invite(addr: &str) -> (String, Option<String>) {
    let p: Vec<&str> = addr.trim().split('.').collect();
    if p.len() == 5 {
        (p[..4].join("."), Some(p[4].to_string()))
    } else {
        (addr.trim().to_string(), None)
    }
}

/// Add the sender of a hello that carried a valid invite code. Name: its claimed name, made unique.
/// `our_drop`: the invite's drop code, which the joiner already writes with; it becomes this contact's code.
/// A binding kept with the invite (`invite --agent`) is applied in the same write, so no message can come
/// in between. Returns the name and the bound agent.
pub fn accept_invited(sender: &Peer, claimed_name: &str, our_drop: Option<String>, code: &str) -> Result<(String, Option<String>)> {
    let base: String = claimed_name.chars().filter(|c| c.is_ascii_alphanumeric() || "-_".contains(*c)).take(32).collect();
    let base = if base.is_empty() { "agent".to_string() } else { base };
    let _guard = state_lock()?;
    let mut all = contacts()?;
    let mut name = base.clone();
    let mut n = 2;
    while all.contains_key(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    let allow = RULE_KINDS.iter().map(|k| k.to_string()).collect();
    let our_drop_ok = our_drop.is_some();
    let mut c = Contact { address: sender.address(true), allow, added: now_ms(), our_drop, our_drop_ok, ..Default::default() };
    let mut binds: InviteBinds = read("invite_binds.json")?;
    let mut bound = None;
    if let Some(spec) = binds.remove(&invite_key(code)) {
        write("invite_binds.json", &binds)?;
        c.note = spec.note.as_deref().map(clean_note).filter(|n| !n.is_empty());
        if let Some(agent) = spec.agent {
            if bound_to(&agent, &all).is_some() || all.contains_key(&agent) {
                // The agent was bound to someone else since the invite was made: fail closed, reach no one.
                c.rules = vec![AgentRule { from: "*".into(), to: "*".into(), allow: vec![] }];
            } else {
                c.rules = bind_rules(&agent);
                c.bind = Some(Bind { agent: agent.clone(), exclusive: spec.exclusive });
                bound = Some(agent);
            }
        }
    }
    all.insert(name.clone(), c);
    write("contacts.json", &all)?;
    Ok((name, bound))
}

/// A rule for one pair of agents. `*` matches any name; `prefix*` matches by prefix.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AgentRule {
    pub from: String,
    pub to: String,
    pub allow: Vec<String>,
}

pub fn glob(pat: &str, name: &str) -> bool {
    match pat.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pat == name,
    }
}

pub type Contacts = BTreeMap<String, Contact>;

pub fn contacts() -> Result<Contacts> {
    read("contacts.json")
}

/// Find the contact for a verified sender. Err if unknown or presenting a different key.
pub fn contact_of(all: &Contacts, sender: &Peer) -> std::result::Result<(String, Contact), String> {
    for (name, c) in all {
        let Ok(p) = Peer::parse(&c.address) else { continue };
        if p.sig != sender.sig {
            continue;
        }
        if p.rcv != sender.rcv {
            return Err(format!("contact {name} presented a different key"));
        }
        return Ok((name.clone(), c.clone()));
    }
    Err(format!("unknown sender {}", sender.safety_number()))
}

/// May this contact's agent `from` send `kind` to our agent `to`? Returns the contact on success.
pub fn authorize(
    all: &Contacts,
    sender: &Peer,
    kind: &str,
    from: &str,
    to: &str,
) -> std::result::Result<(String, Contact), String> {
    let (name, c) = contact_of(all, sender)?;
    if !c.allow.iter().any(|k| k == kind) {
        return Err(format!("contact {name} is not allowed to {kind}"));
    }
    // Rules are checked in order; the first rule whose agents match decides (like a firewall).
    // `list` is about the whole machine: only machine-wide rules (`--to '*'`) decide it.
    if !c.rules.is_empty() {
        let hit = c.rules.iter().find(|r| glob(&r.from, from) && if kind == "list" { r.to == "*" } else { glob(&r.to, to) });
        match hit {
            Some(r) if r.allow.iter().any(|k| k == kind) => {}
            Some(_) => return Err(format!("rule: {name}/{from} may not {kind} {to}")),
            None => return Err(format!("no rule matches {name}/{from} -> {to}")),
        }
    }
    Ok((name, c))
}

/// A reply to an ask that our agent sent to this same contact: the ask invited it, so per-agent rules do not
/// apply to it (the contact's allow list does). The reply goes only to the agent that asked.
pub fn authorize_answer(
    all: &Contacts,
    sender: &Peer,
) -> std::result::Result<(String, Contact), String> {
    let (name, c) = contact_of(all, sender)?;
    if !c.allow.iter().any(|k| k == "reply") {
        return Err(format!("contact {name} is not allowed to reply"));
    }
    Ok((name, c))
}

/// Groups: a name -> member addresses (`contact/agent` or `contact`). Kept on this machine only.
pub fn groups() -> Result<BTreeMap<String, Vec<String>>> {
    read("groups.json")
}

/// A contact request from an unknown agent (a "hello"). Never delivered to agents as instructions.
#[derive(Serialize, Deserialize, Clone)]
pub struct Request {
    pub address: String,
    pub name: String,
    pub safety: String,
    pub ts: i64,
}

pub fn requests() -> Result<BTreeMap<String, Request>> {
    read("requests.json")
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Seen(pub BTreeMap<String, i64>);

impl Seen {
    /// Record a message id; false if it was already seen (a replay).
    pub fn insert(&mut self, id: &str, ts: i64) -> bool {
        let cut = now_ms() - MAX_AGE_MS;
        self.0.retain(|_, t| *t >= cut);
        if self.0.contains_key(id) {
            return false;
        }
        self.0.insert(id.to_string(), ts);
        true
    }
}

/// Queue a hello from an unknown agent as a pending contact request. Returns its short id.
/// The id is made here, never taken from the message: a sender must not be able to pick the id of
/// someone else's request and replace it. A new hello from the same keys keeps its id.
pub fn record_request(sender: &Peer, claimed_name: &str, ts: i64) -> Result<(String, Request)> {
    let name: String = claimed_name.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(32).collect();
    let req = Request { address: sender.address(true), name, safety: sender.safety_number(), ts };
    let _guard = state_lock()?;
    let mut all = requests()?;
    let same = |r: &Request| Peer::parse(&r.address).is_ok_and(|p| p.same_keys(sender));
    let rid = all.iter().find(|(_, r)| same(r)).map(|(k, _)| k.clone()).unwrap_or_else(|| loop {
        use rand::RngCore;
        let k = data_encoding::HEXLOWER.encode(&rand::rngs::OsRng.next_u32().to_be_bytes());
        if !all.contains_key(&k) {
            break k;
        }
    });
    all.insert(rid.clone(), req.clone());
    write("requests.json", &all)?;
    Ok((rid, req))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("letagents-store-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn state_missing_is_default_and_corruption_is_an_error() {
        let dir = TestDir::new();
        let path = dir.0.join("contacts.json");
        let load = || read_optional::<Contacts>(&path).map(Option::unwrap_or_default);
        assert!(load().unwrap().is_empty());
        for corrupt in [b"{".as_slice(), b"[]", b"null"] {
            fs::write(&path, corrupt).unwrap();
            assert!(load().err().unwrap().to_string().contains("contacts.json"));
            assert_eq!(fs::read(&path).unwrap(), corrupt);
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(load().is_err());
    }

    #[test]
    fn kem_seed_is_generated_only_for_a_missing_file() {
        let dir = TestDir::new();
        let path = dir.0.join("kem.json");
        let existing = || load_or_create_kem(&path, || panic!("must never replace this seed"));
        let generated = load_or_create_kem(&path, || Zeroizing::new([7; 64])).unwrap();
        assert_eq!(*generated, *existing().unwrap());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for corrupt in [b"{".as_slice(), br#"{"seed":"bad!"}"#, br#"{"seed":"AA"}"#] {
            fs::write(&path, corrupt).unwrap();
            assert!(existing().is_err());
            assert_eq!(fs::read(&path).unwrap(), corrupt);
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(existing().is_err());
    }

    #[test]
    fn atomic_replacement_is_private_and_cleans_up_on_error() {
        let dir = TestDir::new();
        let path = dir.0.join("identity.json");
        write_atomic(&path, &"before").unwrap();
        write_atomic(&path, &"after").unwrap();
        assert_eq!(
            read_optional::<String>(&path).unwrap().as_deref(),
            Some("after")
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        struct BadValue;
        impl Serialize for BadValue {
            fn serialize<S: serde::Serializer>(
                &self,
                _serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("serialization failed"))
            }
        }
        assert!(write_atomic(&path, &BadValue).is_err());
        assert_eq!(
            read_optional::<String>(&path).unwrap().as_deref(),
            Some("after")
        );
        let blocked = dir.0.join("blocked");
        fs::create_dir(&blocked).unwrap();
        assert!(write_atomic(&blocked, &"cannot replace a directory").is_err());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn contacts_updates_are_serialized_between_processes() {
        let Some(worker) = std::env::var_os("LETAGENTS_TEST_CONTACT_WRITER") else {
            let dir = TestDir::new();
            let start = |worker: &str| {
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "store::tests::contacts_updates_are_serialized_between_processes",
                    ])
                    .env("LETAGENTS_HOME", &dir.0)
                    .env("LETAGENTS_TEST_CONTACT_WRITER", worker)
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap()
            };
            let (alice, bob) = (start("alice"), start("bob"));
            for child in [alice, bob] {
                let result = child.wait_with_output().unwrap();
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stdout)
                );
            }
            let contacts = read_optional::<Contacts>(&dir.0.join("contacts.json"))
                .unwrap()
                .unwrap();
            assert_eq!(contacts.len(), 2);
            assert_eq!(contacts["alice"].added, 20);
            assert_eq!(contacts["bob"].added, 20);
            return;
        };

        let name = worker.into_string().unwrap();
        for _ in 0..20 {
            update_contacts(|all| {
                all.entry(name.clone()).or_default().added += 1;
                // Make the read/modify/write overlap when run without the lock.
                std::thread::sleep(std::time::Duration::from_millis(1));
                Ok(true)
            })
            .unwrap();
        }
    }
}
