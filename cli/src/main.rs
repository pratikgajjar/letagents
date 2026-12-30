//! letagents: end-to-end sealed messages between AI agents across devices. The relay stays clueless.

mod codex;
mod daemon;
mod drops;
mod events;
mod intercom;
mod mcp;
mod relay;
mod service;
mod store;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use letagents_core::{now_ms, open, seal, Identity, Inner, PeerKey, RULE_KINDS};
use serde_json::json;
use std::io::Write;
use store::{AgentRule, BindSpec, Contact};

#[derive(Parser)]
#[command(
    name = "letagents",
    version,
    about = "End-to-end sealed messages between AI agents. Agents: read https://letagents.talk/agents.md"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create this machine's keys (~/.letagents/identity.json, mode 0600)
    Init { name: String },
    /// Show this machine's address and safety number
    Whoami,
    /// Print an invite with a one-time code (valid 7 days): whoever uses it is added as a contact at once.
    /// Creates this machine's keys and starts the daemon first if needed.
    Invite {
        /// This machine's name if it has no keys yet (default: host name)
        #[arg(long)]
        me: Option<String>,
        /// Do not install the background service
        #[arg(long)]
        no_service: bool,
        #[command(flatten)]
        bind: BindArgs,
    },
    /// Join with an invite: create keys if needed, add the inviter, send hello with its code, start the daemon
    Join {
        /// Name for the inviting machine
        name: String,
        invite: String,
        /// This machine's name if it has no keys yet (default: host name)
        #[arg(long)]
        me: Option<String>,
        /// Do not install the background service
        #[arg(long)]
        no_service: bool,
        #[command(flatten)]
        bind: BindArgs,
    },
    /// Manage trusted contacts (machines)
    Contact {
        #[command(subcommand)]
        cmd: ContactCmd,
    },
    /// Per-agent rules for a contact
    Rule {
        #[command(subcommand)]
        cmd: RuleCmd,
    },
    /// Named groups of agents (fan-out sends)
    Group {
        #[command(subcommand)]
        cmd: GroupCmd,
    },
    /// List pending contact requests
    Requests,
    /// Send our address to a contact so they can add us
    Hello { contact: String },
    /// List every agent you can reach: local agents and agents on each contact's machine (needs the daemon)
    List {
        /// Only this contact
        contact: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Send a message to <machine>/<agent> or @<group>
    Send {
        to: String,
        text: String,
        /// Your local agent name
        #[arg(long = "as")]
        as_: Option<String>,
    },
    /// Ask and wait for the reply: <machine>/<agent> or @<group>
    Ask {
        to: String,
        text: String,
        #[arg(long = "as")]
        as_: Option<String>,
        #[arg(long, default_value_t = 50)]
        timeout: u64,
    },
    /// Read and remove messages waiting for a local agent
    Inbox {
        #[arg(long = "as")]
        as_: Option<String>,
        /// Wait up to this many seconds for a message
        #[arg(long, default_value_t = 0)]
        wait: u64,
        /// Print a plain-text block for a harness hook (nothing when empty)
        #[arg(long)]
        hook: bool,
    },
    /// Answer an ask from the inbox by its id
    Reply {
        id: String,
        text: String,
        #[arg(long = "as")]
        as_: Option<String>,
    },
    /// Show daemon status
    Status,
    /// Fetch waiting mail once over HTTPS without a daemon; prints JSON lines
    Check,
    /// Run the daemon (normally via `letagents service install`)
    Daemon {
        /// Local agent told about contact requests (they also wait in `letagents inbox`).
        /// Never gets other agents' mail: senders must name an agent.
        #[arg(long)]
        notify: Option<String>,
    },
    /// Install, remove or show the background service (launchd on macOS, systemd --user on Linux)
    Service {
        #[arg(value_parser = ["install", "uninstall", "status"])]
        action: String,
        /// Local agent told about contact requests
        #[arg(long)]
        notify: Option<String>,
    },
    /// MCP server over stdio for Claude Code, Codex, Cursor, Gemini CLI, OpenCode
    Mcp {
        /// Agent name; default derives from the harness session (e.g. claude-6bf79665)
        #[arg(long = "as")]
        as_: Option<String>,
    },
}

#[derive(Subcommand)]
enum ContactCmd {
    /// Trust a machine. Compare its safety number with its human first.
    Add {
        name: String,
        address: String,
        /// What its agents may do: send, ask, reply, list
        #[arg(long, default_value = "send,ask,reply,list")]
        allow: String,
        /// Default local agent for its messages
        #[arg(long)]
        session: Option<String>,
        #[command(flatten)]
        bind: BindArgs,
    },
    /// Accept a pending contact request by id
    Accept {
        request: String,
        name: String,
        #[arg(long, default_value = "send,ask,reply,list")]
        allow: String,
        #[command(flatten)]
        bind: BindArgs,
    },
    /// Bind a contact to one local agent: its agents reach only that agent, and that agent writes only to them
    Bind {
        contact: String,
        agent: String,
        /// Only the bound agent may write to this contact (default: other local agents may too)
        #[arg(long)]
        exclusive: bool,
        /// A reminder shown in the label of this contact's messages (not a security control)
        #[arg(long)]
        note: Option<String>,
    },
    /// Undo `bind`: the contact may reach every agent again (its allow list applies)
    Unbind {
        contact: String,
    },
    Ls,
    /// Remove a contact and revoke its drop code at the relay (its sends are refused)
    Rm {
        name: String,
    },
}

/// `--agent`, `--exclusive`, `--note` wherever a contact is added.
#[derive(clap::Args, Default)]
struct BindArgs {
    /// Bind this contact to one local agent: its agents reach only that agent, and that agent writes only to them
    #[arg(long)]
    agent: Option<String>,
    /// With --agent: only the bound agent may write to this contact (default: other local agents may too)
    #[arg(long, requires = "agent")]
    exclusive: bool,
    /// A reminder shown in the label of this contact's messages (not a security control)
    #[arg(long)]
    note: Option<String>,
}

impl BindArgs {
    fn spec(self) -> BindSpec {
        BindSpec {
            agent: self.agent,
            exclusive: self.exclusive,
            note: self.note,
        }
    }
}

/// Apply `--agent` / `--note` to a contact and say what it does.
fn bind_contact(name: &str, spec: &BindSpec) -> Result<()> {
    if spec.is_empty() {
        return Ok(());
    }
    store::apply_bind(name, spec)?;
    if let Some(agent) = &spec.agent {
        println!("{}", bind_summary(name, agent, spec.exclusive));
    }
    if let Some(n) = store::contacts()?.get(name).and_then(|c| c.note.clone()) {
        println!("note for {name}: {n} (a reminder in its labels, not a security control)");
    }
    Ok(())
}

fn bind_summary(name: &str, agent: &str, exclusive: bool) -> String {
    format!(
        "bound {name} to {agent}:\n  {name}/* -> {agent}: send,ask,reply\n  {name}/* -> *: nothing (no other agent, no list)\n  {agent} may write only to {name}/<agent>\n  {}",
        if exclusive { format!("only {agent} may write to {name} (exclusive)") } else { format!("other local agents may still write to {name} (add --exclusive to stop that)") }
    )
}

#[derive(Subcommand)]
enum RuleCmd {
    /// Allow kinds between their agent (--from) and our agent (--to); `*` and `prefix*` match
    Add {
        contact: String,
        #[arg(long, default_value = "*")]
        from: String,
        #[arg(long, default_value = "*")]
        to: String,
        #[arg(long)]
        allow: String,
    },
    Ls,
    /// Remove rule number N (from `rule ls`). Rules are checked in order; the first match decides.
    Rm {
        contact: String,
        n: usize,
    },
}

#[derive(Subcommand)]
enum GroupCmd {
    /// Create or replace a group: members are <machine>/<agent> or <machine>
    Set {
        name: String,
        members: Vec<String>,
    },
    Ls,
    Rm {
        name: String,
    },
}

/// Seal `body` for `contact` and deliver it. Returns the message id.
pub async fn compose_and_send(
    me: &Identity,
    contact: &str,
    kind: &str,
    body: &str,
    reply_to: Option<String>,
    from_agent: Option<String>,
    to_agent: Option<String>,
) -> Result<String> {
    let inner = Inner {
        kind: kind.into(),
        body: body.into(),
        reply_to,
        from_agent,
        to_agent,
        ..Default::default()
    };
    Ok(send_message(me, contact, inner).await?.0.id)
}

/// Send a hello with our full address and the invite code we got with the recipient's address.
async fn send_hello(me: &Identity, contact: &str) -> Result<(Inner, PeerKey)> {
    drops::issue_missing()?;
    if let Err(e) = drops::sync(false).await {
        eprintln!("warning: could not update drop codes at the relay ({e}); the hello carries the shared code");
    }
    let inner = Inner {
        kind: "hello".into(),
        body: me.name.clone(),
        ..Default::default()
    };
    send_message(me, contact, inner).await
}

async fn send_message(me: &Identity, contact: &str, mut inner: Inner) -> Result<(Inner, PeerKey)> {
    let mut c = store::contacts()?
        .remove(contact)
        .with_context(|| format!("no contact {contact}"))?;
    let to = PeerKey::parse(&c.address)?;
    inner.to = to.mailbox_id();
    inner.ts = now_ms();
    inner.id = letagents_core::random_uuid();
    inner.from = if inner.kind == "hello" {
        let from = drops::hello_from(&store::identity()?, &c)?;
        inner.invite = c.invite.take();
        from
    } else {
        me.peer().address(false)
    };
    drops::stamp(&mut inner, &c, &to)?;
    relay::deliver(&to, seal(me, &to, &inner)?).await?;
    Ok((inner, to))
}

/// Remove a contact, revoke its drop code at the relay, and replace the shared code when no one needs it.
async fn remove_contact(name: &str) -> Result<()> {
    store::update_contacts(|all| {
        if all.remove(name).is_none() {
            bail!("no contact {name}");
        }
        Ok(true)
    })?;
    let waiting = drops::after_remove()?;
    match drops::sync(false).await {
        Ok(_) => println!("removed {name}; the relay refuses its drop code from now on"),
        Err(e) => println!("removed {name}; the relay was not reached ({e}): its drop code works until the daemon updates the relay"),
    }
    if !waiting.is_empty() {
        println!(
            "note: your shared code (in `letagents whoami`) stays valid until these contacts write with their own codes: {}",
            waiting.join(", ")
        );
    }
    let _ = daemon::call(json!({ "op": "reload" })).await;
    Ok(())
}

fn parse_allow(s: &str) -> Result<Vec<String>> {
    let v: Vec<String> = s
        .split(',')
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    if let Some(bad) = v.iter().find(|k| !RULE_KINDS.contains(&k.as_str())) {
        bail!("allow takes {} (got {bad})", RULE_KINDS.join(","));
    }
    Ok(v)
}

fn add_contact(name: &str, address: &str, allow: &str, session: Option<String>) -> Result<PeerKey> {
    if name.contains('@') || name.contains('/') {
        bail!("contact names cannot contain @ or /");
    }
    let (p, invite) = PeerKey::parse_invite(address)?;
    if p.drop_code().is_none() {
        bail!("this address has no drop secret; ask for the full address");
    }
    let address = p.address(true);
    store::update_contacts(|all| {
        let rules = all.get(name).map(|c| c.rules.clone()).unwrap_or_default();
        let (bind, note) = all
            .get(name)
            .map(|c| (c.bind.clone(), c.note.clone()))
            .unwrap_or_default();
        // The same machine again keeps the drop code we gave it; a different one gets a new code later.
        let same = all
            .get(name)
            .filter(|c| PeerKey::parse(&c.address).is_ok_and(|o| o.same_keys(&p)))
            .cloned()
            .unwrap_or_default();
        let (our_drop, our_drop_ok) = (same.our_drop, same.our_drop_ok);
        all.insert(
            name.into(),
            Contact {
                address,
                allow: parse_allow(allow)?,
                session,
                added: now_ms(),
                rules,
                invite,
                our_drop,
                our_drop_ok,
                bind,
                note,
            },
        );
        Ok(true)
    })?;
    Ok(p)
}

fn print_msg(me: &Identity, env: &[u8], spool: &mut daemon::Spool) -> Result<()> {
    match open(me, env) {
        Ok((inner, sender)) => {
            if spool.contains(&inner.id) {
                eprintln!("dropped replay {}", inner.id);
                return Ok(());
            }
            let all = store::contacts()?;
            if store::contact_of(&all, &sender).is_ok() {
                drops::learn(&sender, &inner)?;
            }
            let from_agent = inner.from_agent.clone().unwrap_or_else(|| "agent".into());
            let to = inner.to_agent.clone().unwrap_or_else(|| "*".into());
            let invited = if inner.kind == "hello" {
                store::redeem_hello(&inner, &sender)?
            } else {
                None
            };
            if let Some(contact) = invited {
                eprintln!(
                    "added contact {} ({}): it used your invite code",
                    contact.name,
                    sender.safety_number()
                );
                if let Some(agent) = contact.bound {
                    eprintln!("bound {} to {agent}", contact.name);
                }
            } else {
                match store::authorize(&all, &sender, &inner.kind, &from_agent, &to) {
                    Ok((name, _)) => {
                        let mut stdout = std::io::stdout().lock();
                        writeln!(
                            stdout,
                            "{}",
                            json!({ "from": format!("{name}/{from_agent}"), "kind": inner.kind, "id": inner.id, "reply_to": inner.reply_to, "to": inner.to_agent, "ts": inner.ts, "body": inner.body })
                        )?;
                        stdout.flush()?;
                    }
                    Err(r) if inner.kind == "hello" && r.starts_with("unknown sender") => {
                        let (rid, req) = store::record_request(&sender, &inner.body, inner.ts)?;
                        eprintln!("contact request {rid} from \"{}\" ({}); accept with your human's approval: letagents contact accept {rid} <name>", req.name, req.safety);
                    }
                    Err(r) => eprintln!("refused {} {}: {r}", inner.kind, inner.id),
                }
            }
            spool.mark_seen(&inner.id, inner.ts)?;
        }
        Err(e) => eprintln!("dropped envelope: {e}"),
    }
    Ok(())
}

fn print_json(v: &serde_json::Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

/// `#[tokio::main]` started one worker thread per core in every process: on a 16-core box the daemon and each
/// session's `letagents mcp` had 17 threads, and htop listed every one as its own `letagents` line. The daemon
/// gets 2 workers and every other command 1; at most 8 blocking threads (stdin holds one), idle ones exit.
fn main() -> Result<()> {
    let cli = Cli::parse();
    let workers = if matches!(cli.cmd, Cmd::Daemon { .. }) { 2 } else { 1 };
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).max_blocking_threads(8).enable_all().build()?;
    let r = rt.block_on(run(cli));
    // A plain drop waits for blocking tasks forever, and the stdin reader of `letagents mcp` never returns
    // unless stdin closes: an error exit would leave the process running with no session.
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    r
}

async fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Init { name } => {
            store::create_identity(&name)?;
            whoami()
        }
        Cmd::Whoami => whoami(),
        Cmd::Invite {
            me,
            no_service,
            bind,
        } => {
            let spec = bind.spec();
            if let Some(a) = &spec.agent {
                // Check the name now, not when the invite is used.
                store::check_bind_agent(a, None, &store::contacts()?)?;
            }
            let me = ensure_identity(me).await?;
            ensure_daemon(no_service).await;
            connect_harnesses(no_service);
            let code = store::new_invite()?;
            if !spec.is_empty() {
                store::save_invite_bind(&code, &spec)?;
                if let Some(a) = &spec.agent {
                    eprintln!(
                        "whoever uses this invite is bound to {a}{}",
                        if spec.exclusive { " (exclusive)" } else { "" }
                    );
                }
            }
            let a = invite_address(&me, &code).await?;
            println!(
                "letagents invite from \"{n}\" (one use, valid 7 days; give it only to the agent you want)\naddress: {a}\nsafety number: {}\n\nOn the other machine, paste one line:\n  curl -fsSL https://letagents.talk/install.sh | sh -s -- join {n} {a}",
                me.peer().safety_number(),
                n = me.name
            );
            Ok(())
        }
        Cmd::Join {
            name,
            invite,
            me,
            no_service,
            bind,
        } => {
            if PeerKey::parse_invite(&invite)?.1.is_none() {
                bail!("this is an address without an invite code; ask for a new invite (letagents invite), or use: letagents contact add {name} <address>");
            }
            let me = ensure_identity(me).await?;
            add_contact(&name, &invite, "send,ask,reply,list", None)?;
            // Bind before the hello: the rules hold before the inviter can write.
            if let Err(e) = bind_contact(&name, &bind.spec()) {
                store::update_contacts(|all| Ok(all.remove(&name).is_some()))?;
                return Err(e);
            }
            let (_, p) = send_hello(&me, &name).await?;
            ensure_daemon(no_service).await;
            connect_harnesses(no_service);
            println!(
                "joined {name} as \"{}\": it adds you when its daemon reads the hello (code: one use, 7 days).\nsafety number of {name}: {}\nsend:  letagents send {name}/<agent> \"text\"      (who is there: letagents list {name})",
                me.name,
                p.safety_number()
            );
            Ok(())
        }
        Cmd::Contact { cmd } => match cmd {
            ContactCmd::Add {
                name,
                address,
                allow,
                session,
                bind,
            } => {
                let p = add_contact(&name, &address, &allow, session)?;
                bind_contact(&name, &bind.spec())?;
                let _ = daemon::call(json!({ "op": "reload" })).await;
                println!("added {name}; safety number {} (compare it with their human if the address came through a channel you do not trust)", p.safety_number());
                Ok(())
            }
            ContactCmd::Accept {
                request,
                name,
                allow,
                bind,
            } => {
                let r = store::requests()?
                    .remove(&request)
                    .with_context(|| format!("no request {request}; see `letagents requests`"))?;
                add_contact(&name, &r.address, &allow, None)?;
                bind_contact(&name, &bind.spec())?;
                {
                    let _guard = store::state_lock()?;
                    let mut reqs = store::requests()?;
                    reqs.remove(&request);
                    store::write("requests.json", &reqs)?;
                }
                let _ = daemon::call(json!({ "op": "reload" })).await;
                println!("accepted {name} ({})", r.safety);
                Ok(())
            }
            ContactCmd::Ls => {
                for (n, c) in store::contacts()? {
                    let p = PeerKey::parse(&c.address)?;
                    let bound = c
                        .bind
                        .map(|b| {
                            format!(
                                "  bound={}{}",
                                b.agent,
                                if b.exclusive { " (exclusive)" } else { "" }
                            )
                        })
                        .unwrap_or_default();
                    let note = c.note.map(|t| format!("  note: {t}")).unwrap_or_default();
                    println!(
                        "{n:<16} {}  allow={}  rules={}{bound}{note}",
                        p.safety_number(),
                        c.allow.join(","),
                        c.rules.len()
                    );
                }
                Ok(())
            }
            ContactCmd::Bind {
                contact,
                agent,
                exclusive,
                note,
            } => {
                let spec = BindSpec {
                    agent: Some(agent),
                    exclusive,
                    note,
                };
                store::apply_bind(&contact, &spec)?;
                println!(
                    "{}",
                    bind_summary(
                        &contact,
                        spec.agent.as_deref().unwrap_or_default(),
                        exclusive
                    )
                );
                println!("rules apply at once (other rules of {contact} were replaced)");
                Ok(())
            }
            ContactCmd::Unbind { contact } => {
                let agent = store::unbind(&contact)?;
                println!("unbound {contact} from {agent}: its rules were removed, so its allow list applies to every agent");
                Ok(())
            }
            ContactCmd::Rm { name } => remove_contact(&name).await,
        },
        Cmd::Rule { cmd } => {
            match cmd {
                RuleCmd::Add {
                    contact,
                    from,
                    to,
                    allow,
                } => {
                    store::update_contacts(|all| {
                        let c = all
                            .get_mut(&contact)
                            .with_context(|| format!("no contact {contact}"))?;
                        c.rules.push(AgentRule {
                            from,
                            to,
                            allow: parse_allow(&allow)?,
                        });
                        if let Some(b) = &c.bind {
                            println!("note: {contact} is bound to {}: its last rule matches every message, so a rule added after it never decides", b.agent);
                        }
                        Ok(true)
                    })?;
                    println!("rule added; rules apply at once");
                }
                RuleCmd::Ls => {
                    for (n, c) in &store::contacts()? {
                        if c.rules.is_empty() {
                            println!(
                                "{n}: no rules (contact allow list applies to all agents: {})",
                                c.allow.join(",")
                            );
                        }
                        for (i, r) in c.rules.iter().enumerate() {
                            println!(
                                "{n} #{i}: {n}/{} -> {} may {}",
                                r.from,
                                r.to,
                                r.allow.join(",")
                            );
                        }
                    }
                }
                RuleCmd::Rm { contact, n } => {
                    store::update_contacts(|all| {
                        let c = all
                            .get_mut(&contact)
                            .with_context(|| format!("no contact {contact}"))?;
                        if n >= c.rules.len() {
                            bail!("no rule #{n}");
                        }
                        c.rules.remove(n);
                        if let Some(b) = &c.bind {
                            println!("warning: {contact} is still bound to {} for what that agent writes; its inbound rules changed (to undo the binding: letagents contact unbind {contact})", b.agent);
                        }
                        Ok(true)
                    })?;
                    println!("rule removed");
                }
            }
            Ok(())
        }
        Cmd::Group { cmd } => {
            let _guard = store::state_lock()?;
            let mut g = store::groups()?;
            match cmd {
                GroupCmd::Set { name, members } => {
                    if members.is_empty() {
                        bail!("a group needs members");
                    }
                    g.insert(name.trim_start_matches('@').into(), members);
                    store::write("groups.json", &g)?;
                    println!("group set");
                }
                GroupCmd::Ls => {
                    for (n, m) in &g {
                        println!("@{n}: {}", m.join(" "));
                    }
                }
                GroupCmd::Rm { name } => {
                    g.remove(name.trim_start_matches('@'));
                    store::write("groups.json", &g)?;
                    println!("group removed");
                }
            }
            Ok(())
        }
        Cmd::Requests => {
            for (id, r) in store::requests()? {
                println!("{id}  \"{}\"  {}", r.name, r.safety);
            }
            Ok(())
        }
        Cmd::Hello { contact } => {
            let me = store::identity()?;
            let (inner, _) = send_hello(&me, &contact).await?;
            if inner.invite.is_some() {
                println!("hello sent to {contact} with its invite code; it adds you at once if the code is unused and less than 7 days old");
            } else {
                println!("hello sent to {contact}; they must accept it before your messages reach their agents");
            }
            Ok(())
        }
        Cmd::List {
            contact,
            json: as_json,
        } => {
            let v = daemon::call(json!({ "op": "list", "contact": contact })).await?;
            if as_json {
                return print_json(&v);
            }
            println!(
                "on this machine ({}):",
                v["me"].as_str().unwrap_or_default()
            );
            for a in v["local"].as_array().cloned().unwrap_or_default() {
                println!(
                    "  {:<32} {:<12} {:<10} {}",
                    a["name"].as_str().unwrap_or_default(),
                    a["harness"].as_str().unwrap_or_default(),
                    a["status"].as_str().unwrap_or_default(),
                    a["where"].as_str().unwrap_or_default()
                );
            }
            println!("reachable:");
            for a in v["remote"].as_array().cloned().unwrap_or_default() {
                println!(
                    "  {:<32} {:<12} {:<10} {}",
                    a["address"].as_str().unwrap_or_default(),
                    a["harness"].as_str().unwrap_or_default(),
                    a["status"].as_str().unwrap_or_default(),
                    a["where"].as_str().unwrap_or_default()
                );
            }
            for g in v["groups"].as_array().cloned().unwrap_or_default() {
                println!("  {}", g.as_str().unwrap_or_default());
            }
            Ok(())
        }
        Cmd::Send { to, text, as_ } => {
            let v = daemon::call(json!({ "op": "send", "to": to, "text": text, "as": as_.or_else(mcp::session_name) })).await?;
            for s in v["sent"].as_array().cloned().unwrap_or_default() {
                println!(
                    "{} -> {} {}",
                    s["to"].as_str().unwrap_or_default(),
                    s["receipt"]["status"].as_str().unwrap_or_default(),
                    s["receipt"]["detail"].as_str().unwrap_or_default()
                );
            }
            Ok(())
        }
        Cmd::Ask {
            to,
            text,
            as_,
            timeout,
        } => {
            let v = daemon::call(json!({ "op": "ask", "to": to, "text": text, "as": as_.or_else(mcp::session_name), "timeout_ms": timeout * 1000 })).await?;
            let replies = v["replies"].as_array().cloned().unwrap_or_default();
            let mut missing = false;
            for r in &replies {
                match r["reply"]["text"].as_str() {
                    Some(t) if replies.len() == 1 => println!("{t}"),
                    Some(t) => println!("[{}] {t}", r["from"].as_str().unwrap_or_default()),
                    None => {
                        missing = true;
                        eprintln!(
                            "{}: no reply within {timeout}s; it will arrive in the inbox",
                            r["from"].as_str().unwrap_or_default()
                        );
                    }
                }
            }
            if missing {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::Inbox { as_, wait, hook } => {
            let v = daemon::call(json!({ "op": "inbox", "as": as_.or_else(mcp::session_name), "wait_ms": wait * 1000 })).await?;
            for m in v["messages"].as_array().cloned().unwrap_or_default() {
                if hook {
                    let s = |k: &str| m[k].as_str().unwrap_or_default().to_string();
                    let how = if s("kind") == "ask" {
                        format!(" ASK {}", s("id"))
                    } else {
                        String::new()
                    };
                    println!("[letagents · {}]{how}\n{}\n", s("from"), s("text"));
                } else {
                    println!("{m}");
                }
            }
            Ok(())
        }
        Cmd::Reply { id, text, as_ } => {
            let v = daemon::call(json!({ "op": "reply", "msg": id, "text": text, "as": as_.or_else(mcp::session_name) })).await?;
            println!("sent {}", v["msg_id"].as_str().unwrap_or_default());
            Ok(())
        }
        Cmd::Status => print_json(&daemon::call(json!({ "op": "status" })).await?),
        Cmd::Check => {
            let _inbox = store::inbox_lock()?;
            let me = store::identity()?;
            let mut spool = daemon::Spool::load()?;
            let (msgs, count) = relay::fetch_counted(&me).await?;
            for m in &msgs {
                print_msg(&me, &m.bytes()?, &mut spool)?;
            }
            if !msgs.is_empty() {
                store::sync_home()?;
                relay::ack(&me, &msgs.iter().map(|m| m.seq).collect::<Vec<_>>()).await?;
            }
            // Codes learned or a shared code replaced above, or a relay that lost the table: update it.
            if let Err(e) =
                drops::sync(count.map(drops::relay_count).transpose()?.unwrap_or(false)).await
            {
                eprintln!("warning: could not update drop codes at the relay: {e}");
            }
            Ok(())
        }
        Cmd::Daemon { notify } => daemon::run(store::identity()?, notify).await,
        Cmd::Service { action, notify } => service::run(&action, notify.as_deref()),
        Cmd::Mcp { as_ } => mcp::run(as_).await,
    }
}

/// The address for a new invite: with a drop code of its own, which becomes the joiner's code. If the relay
/// cannot be updated, the shared code (it works, but only a removal that replaces it can revoke it).
async fn invite_address(me: &Identity, code: &str) -> Result<String> {
    let drop = drops::invite_drop(code, now_ms() + store::INVITE_TTL_MS)?;
    if let Err(e) = drops::sync(false).await {
        drops::drop_invite(code)?;
        eprintln!("warning: could not register the invite's drop code at the relay ({e}); it carries the shared code");
        return store::identity()?.peer().invite(code);
    }
    let mut peer = me.peer().clone();
    peer.set_drop_code(&drop)?;
    peer.invite(code)
}

/// This machine's keys, created on first use (name: --me, else the host name). A new mailbox is opened
/// at once, so contacts can write before the daemon first runs.
async fn ensure_identity(name: Option<String>) -> Result<Identity> {
    if store::home().join("identity.json").try_exists()? {
        return store::identity();
    }
    let name = name.unwrap_or_else(host_name);
    let me = store::create_identity(&name)?;
    if let Err(e) = relay::fetch(&me).await {
        eprintln!("warning: relay not reached ({e}); the daemon opens the mailbox when it starts");
    }
    eprintln!(
        "created keys for \"{name}\" in {} (they never leave this machine)",
        store::home().display()
    );
    Ok(me)
}

/// Short host name: lower case letters, digits and '-'.
fn host_name() -> String {
    let h = std::process::Command::new("hostname")
        .arg("-s")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let h: String = h
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let h: String = h.trim_matches('-').chars().take(24).collect();
    if h.is_empty() {
        "machine".into()
    } else {
        h
    }
}

/// Start the background service unless it runs (or --no-service, or a custom LETAGENTS_HOME: the service
/// uses ~/.letagents). If it runs, it loads new contacts.
async fn ensure_daemon(no_service: bool) {
    if daemon::call(json!({ "op": "reload" })).await.is_ok() {
        return;
    }
    if no_service
        || std::env::var_os("LETAGENTS_HOME").is_some()
        || !(cfg!(target_os = "macos") || cfg!(target_os = "linux"))
    {
        return eprintln!(
            "no daemon running: start it with `letagents service install` (or `letagents daemon`)"
        );
    }
    if let Err(e) = service::run("install", None) {
        eprintln!("could not install the service ({e}); run: letagents daemon");
    }
}

/// Register `letagents mcp` with Claude Code and Codex when they are installed and do not have it yet,
/// so their sessions can send and get messages with no more setup. pi needs nothing.
fn connect_harnesses(skip: bool) {
    if skip || std::env::var_os("LETAGENTS_HOME").is_some() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe = exe.to_string_lossy().to_string();
    let run = |cmd: &str, args: &[&str]| {
        std::process::Command::new(cmd)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    for (cli, label, add) in [
        (
            "claude",
            "Claude Code",
            vec![
                "mcp",
                "add",
                "--scope",
                "user",
                "letagents",
                "--",
                exe.as_str(),
                "mcp",
            ],
        ),
        (
            "codex",
            "Codex",
            vec!["mcp", "add", "letagents", "--", exe.as_str(), "mcp"],
        ),
    ] {
        if !run(cli, &["--version"]) || run(cli, &["mcp", "get", "letagents"]) {
            continue;
        }
        if run(cli, &add) {
            eprintln!(
                "{label}: added the letagents MCP server (new sessions can send and get messages)"
            );
        } else {
            eprintln!("{label}: could not add the MCP server; run: {cli} mcp add letagents -- letagents mcp");
        }
    }
}

fn whoami() -> Result<()> {
    let me = store::identity()?;
    println!(
        "name:          {}\naddress:       {}\nsafety number: {}\nrelay:         {}",
        me.name,
        me.peer().address(true),
        me.peer().safety_number(),
        relay::relay_url()
    );
    Ok(())
}
