//! letagents.talk relay: a clueless mailbox.
//!
//! It stores sealed envelopes per recipient and hands them to whoever proves they hold the
//! recipient's Ed25519 key. It never sees plaintext and never learns who sent a message.
//! See PROTOCOL.md.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use worker::*;

const INDEX_HTML: &str = include_str!("../../web/index.html");
const AGENTS_MD: &str = include_str!("../../web/agents.md");
const PROTOCOL_MD: &str = include_str!("../../PROTOCOL.md");
const INSTALL_SH: &str = include_str!("../../web/install.sh");
const LA_MJS: &str = include_str!("../../web/la.mjs");
const SKILL_MD: &str = include_str!("../../skills/letagents/SKILL.md");
const LLMS_TXT: &str = include_str!("../../web/llms.txt");
const LLMS_FULL: &str = concat!(include_str!("../../web/llms.txt"), "\n\n---\n\n", include_str!("../../web/agents.md"), "\n\n---\n\n", include_str!("../../PROTOCOL.md"));
const ROBOTS: &str = include_str!("../../web/robots.txt");
const SITEMAP: &str = include_str!("../../web/sitemap.xml");
const SECURITY_TXT: &str = include_str!("../../web/security.txt");
/// Social previews, rendered by web/src/social.py: Open Graph (1200x630) and X (1200x600).
const OG_PNG: &[u8] = include_bytes!("../../web/og.png");
const X_PNG: &[u8] = include_bytes!("../../web/x.png");
/// The home page painting: night (dark mode) and dawn (light mode). WebP with alpha, 1024x1024.
const ART_NIGHT: &[u8] = include_bytes!("../../web/art-night.webp");
const ART_DAWN: &[u8] = include_bytes!("../../web/art-dawn.webp");
/// Icons from the logo motif (two lamps and a dotted path), rendered by web/src/icons.py, and the web app manifest.
const FAVICON_SVG: &[u8] = include_bytes!("../../web/favicon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../../web/favicon.ico");
const APPLE_TOUCH_ICON: &[u8] = include_bytes!("../../web/apple-touch-icon.png");
const ICON_192: &[u8] = include_bytes!("../../web/icon-192.png");
const ICON_512: &[u8] = include_bytes!("../../web/icon-512.png");
const ICON_MASKABLE: &[u8] = include_bytes!("../../web/icon-maskable-512.png");
const MANIFEST: &str = include_str!("../../web/site.webmanifest");
/// The not-found page for browsers. Other clients (curl, agents) get the short JSON error.
const NOT_FOUND_HTML: &str = include_str!("../../web/404.html");

/// Browser pages for the markdown docs, rendered at build time by web/src/build.py from the same sources.
const AGENTS_HTML: &str = include_str!("../../web/agents.html");
const PROTOCOL_HTML: &str = include_str!("../../web/protocol.html");
const SKILL_HTML: &str = include_str!("../../web/skill.html");
const STRIP_NIGHT: &[u8] = include_bytes!("../../web/strip-night.webp");
const STRIP_DAWN: &[u8] = include_bytes!("../../web/strip-dawn.webp");

/// Content negotiation for "/", /agents.md, /protocol.md and /skill.md: a page for people, markdown for agents.
/// HTML only for a clear browser: `Accept` has text/html and the user agent is a browser (Mozilla/..., not an HTTP
/// library and not an AI fetcher or crawler). Link-preview bots (Slack, X, ...) also get HTML, for the og tags.
/// Everyone else gets the markdown file unchanged. Overrides: `?raw` or `Accept: text/markdown` give markdown,
/// `?html` gives HTML. Responses carry `Vary: Accept, User-Agent`.
fn wants_html_page(req: &Request, url: &Url) -> bool {
    if let Some(k) = url.query_pairs().map(|(k, _)| k).find(|k| k == "raw" || k == "html") {
        return k == "html";
    }
    let h = |k: &str| req.headers().get(k).ok().flatten().unwrap_or_default().to_ascii_lowercase();
    let (accept, ua) = (h("accept"), h("user-agent"));
    if accept.contains("text/markdown") || accept.contains("text/x-markdown") {
        return false;
    }
    if PREVIEW_BOTS.iter().any(|b| ua.contains(b)) {
        return true;
    }
    accept.contains("text/html") && ua.starts_with("mozilla/") && !NOT_BROWSERS.iter().any(|a| ua.contains(a))
}

/// User-agent parts (lower case) that mark a client as not a browser: HTTP libraries and AI fetchers or crawlers.
const NOT_BROWSERS: &[&str] = &[
    "curl/", "wget", "httpie", "python", "node", "undici", "axios", "go-http-client", "okhttp", "reqwest", "deno", "bun/", "java/",
    "gptbot", "chatgpt", "oai-searchbot", "openai", "claudebot", "claude-user", "claude-searchbot", "claude-web", "anthropic",
    "perplexity", "google-extended", "googleother", "ccbot", "bytespider", "amazonbot", "applebot-extended", "meta-externalagent",
    "meta-externalfetcher", "cohere", "mistralai", "diffbot", "youbot", "duckassistbot", "ai2bot", "timpibot", "petalbot",
];

/// Link-preview fetchers that read the og tags of a page and show it to people.
const PREVIEW_BOTS: &[&str] = &[
    "slackbot", "twitterbot", "facebookexternalhit", "linkedinbot", "discordbot", "telegrambot", "whatsapp", "skypeuripreview",
    "mastodon", "bluesky", "iframely", "embedly",
];

/// A markdown doc or its rendered page, by `wants_html_page`.
fn doc(req: &Request, url: &Url, md: &str, html: &'static str) -> Result<Response> {
    let mut r = if wants_html_page(req, url) {
        page_with_script(html, "text/html; charset=utf-8", &inline_script_hash(html))?
    } else {
        page(md, "text/markdown; charset=utf-8")?
    };
    r.headers_mut().set("vary", "Accept, User-Agent")?;
    Ok(r)
}

// Cost design: nothing is kept for long, every mailbox is small, idle mailboxes delete themselves,
// abusive IPs are stopped at the edge before a Durable Object wakes, and keepalive pings are
// answered by the runtime without waking the object (WebSocket hibernation + auto-response).
const MAX_ENVELOPE: usize = 32 * 1024; // agent messages are text; 32 KiB is plenty
const MIN_ENVELOPE: usize = 3 + 32 + 12 + 16;
const MAX_STORED: i64 = 200; // per mailbox: at most ~6.4 MiB ever stored
const TTL_MS: i64 = 48 * 3600 * 1000; // undelivered mail is deleted after 48 h
const IDLE_MS: i64 = 14 * 24 * 3600 * 1000; // a mailbox its owner has not used for 14 days is erased entirely, waiting mail included
const CLOCK_SKEW_MS: i64 = 120_000;
const SEND_PER_MINUTE: u32 = 60; // per mailbox, on top of the per-IP edge limits
const MAX_DROPS: usize = 64; // per mailbox: per-contact drop codes (hashes only), see PROTOCOL.md
const MAX_DROPS_BODY: usize = 8 * 1024; // a table of 64 hashes is about 4 KiB
const DROPS_PER_MINUTE: u32 = 20; // drop-table updates per mailbox

fn now_ms() -> i64 {
    Date::now().as_millis() as i64
}

fn json(status: u16, body: serde_json::Value) -> Result<Response> {
    let mut r = Response::from_json(&body)?.with_status(status);
    r.headers_mut().set("cache-control", "no-store")?;
    Ok(r)
}

fn page(body: &str, content_type: &str) -> Result<Response> {
    page_with_script(body, content_type, "")
}

/// `script` is a CSP source for the one inline script allowed on the page ('sha256-...'), or empty. That
/// script may also read same-origin URLs (/stats.json).
fn page_with_script(body: &str, content_type: &str, script: &str) -> Result<Response> {
    let mut r = Response::ok(body)?;
    let h = r.headers_mut();
    h.set("content-type", content_type)?;
    let script = if script.is_empty() { String::new() } else { format!(" script-src {script}; connect-src 'self';") };
    h.set(
        "content-security-policy",
        &format!("default-src 'none'; style-src 'unsafe-inline';{script} img-src 'self' data:; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    )?;
    h.set("referrer-policy", "no-referrer")?;
    h.set("x-content-type-options", "nosniff")?;
    h.set("strict-transport-security", "max-age=31536000")?;
    // no-transform: the edge must not change the page (for example, inject an analytics script).
    h.set("cache-control", "public, max-age=300, no-transform")?;
    Ok(r)
}

fn image(body: &[u8], content_type: &str) -> Result<Response> {
    let mut r = Response::from_bytes(body.to_vec())?;
    let h = r.headers_mut();
    h.set("content-type", content_type)?;
    h.set("x-content-type-options", "nosniff")?;
    // An SVG opened on its own is a document: it may style itself, and nothing else.
    h.set("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'")?;
    h.set("cache-control", "public, max-age=86400")?;
    Ok(r)
}

/// A browser asking for a page (Accept: text/html).
fn wants_html(req: &Request) -> bool {
    req.headers().get("accept").ok().flatten().unwrap_or_default().to_ascii_lowercase().contains("text/html")
}

fn is_b64_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Check a signed inbox login (PROTOCOL.md): fresh `ts` and a valid signature by the mailbox key.
/// Pure CPU, so the edge runs it before the per-mailbox limit: a stranger who knows a mailbox id cannot
/// use up that mailbox's logins. The Durable Object also checks that `ts` is newer than the last login.
fn inbox_login(url: &Url, id: &str) -> std::result::Result<i64, &'static str> {
    let q = |k: &str| url.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned()).unwrap_or_default();
    let (ts, drop_hash, sig) = (q("ts"), q("drop_hash"), q("sig"));
    let Ok(ts_n) = ts.parse::<i64>() else { return Err("stale") };
    if ts.len() != 13 || (now_ms() - ts_n).abs() > CLOCK_SKEW_MS {
        return Err("stale");
    }
    if !is_b64_len(&drop_hash, 43) || !is_b64_len(&sig, 86) {
        return Err("bad auth");
    }
    let host = url.host_str().unwrap_or_default();
    let msg = format!("letagents-inbox-v1\n{host}\n{id}\n{ts}\n{drop_hash}");
    let verified = (|| -> Option<()> {
        let pk: [u8; 32] = B64.decode(id).ok()?.try_into().ok()?;
        let sg: [u8; 64] = B64.decode(&sig).ok()?.try_into().ok()?;
        VerifyingKey::from_bytes(&pk).ok()?.verify_strict(msg.as_bytes(), &Signature::from_bytes(&sg)).ok()
    })();
    verified.map(|_| ts_n).ok_or("bad signature")
}

struct DropAuth {
    ts: String,
    ts_ms: i64,
    prefix: String,
    key: VerifyingKey,
    signature: Signature,
}

impl DropAuth {
    fn parse(url: &Url, id: &str, now: i64) -> std::result::Result<Self, &'static str> {
        let q = |k: &str| {
            url.query_pairs()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        let (ts, sig) = (q("ts"), q("sig"));
        let ts_ms = ts.parse::<i64>().map_err(|_| "stale")?;
        if ts.len() != 13 || now.abs_diff(ts_ms) > CLOCK_SKEW_MS as u64 {
            return Err("stale");
        }
        if !is_b64_len(&sig, 86) {
            return Err("bad auth");
        }
        let pk = B64
            .decode(id)
            .ok()
            .and_then(|pk| pk.try_into().ok())
            .ok_or("bad auth")?;
        let key = VerifyingKey::from_bytes(&pk).map_err(|_| "bad auth")?;
        let sig = B64
            .decode(sig)
            .ok()
            .and_then(|sig| sig.try_into().ok())
            .ok_or("bad auth")?;
        let signature = Signature::from_bytes(&sig);
        let host = url.host_str().unwrap_or_default();
        let prefix = format!("letagents-drops-v1\n{host}\n{id}\n{ts}\n");
        Ok(Self {
            ts,
            ts_ms,
            prefix,
            key,
            signature,
        })
    }

    fn verify(&self, body: &[u8]) -> std::result::Result<(), &'static str> {
        let message = [self.prefix.as_bytes(), body].concat();
        self.key
            .verify_strict(&message, &self.signature)
            .map_err(|_| "bad signature")
    }
}

/// Stop polling on the first chunk that exceeds the cap, including requests with no Content-Length.
async fn capped_body<E>(
    chunks: impl Stream<Item = std::result::Result<Vec<u8>, E>>,
    max: usize,
) -> std::result::Result<Option<Vec<u8>>, E> {
    futures_util::pin_mut!(chunks);
    let mut body = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk?;
        if chunk.len() > max - body.len() {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

async fn read_capped(req: &mut Request, max: usize) -> Result<Option<Vec<u8>>> {
    if req.inner().body().is_none() {
        return Ok(Some(Vec::new()));
    }
    capped_body(req.stream()?, max).await
}

fn required_limiters<T>(
    checks: impl IntoIterator<Item = (&'static str, String)>,
    lookup: impl Fn(&str) -> Option<T>,
) -> std::result::Result<Vec<(T, String)>, &'static str> {
    checks
        .into_iter()
        .map(|(name, key)| lookup(name).map(|limiter| (limiter, key)).ok_or(name))
        .collect()
}

fn oversized(req: &Request, max: usize) -> Result<bool> {
    Ok(req
        .headers()
        .get("content-length")?
        .and_then(|len| len.parse::<usize>().ok())
        .is_some_and(|len| len > max))
}

/// The deployed commit, from the optional `COMMIT` var (Workers Builds sets it at deploy: `--var
/// COMMIT:$WORKERS_CI_COMMIT_SHA`). Public: CI polls it to see when a tested commit is live. Only a hex
/// commit id is sent; without the var (local dev, tests) there is no header.
fn set_commit(env: &Env, r: &mut Response) -> Result<()> {
    let c = env.var("COMMIT").map(|v| v.to_string()).unwrap_or_default();
    if (7..=40).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_hexdigit()) {
        r.headers_mut().set("x-letagents-commit", &c)?;
    }
    Ok(())
}

/// HTTPS only. Cloudflare's edge tells the worker the scheme the client used (`x-forwarded-proto`,
/// `cf-visitor`); the URL scheme cannot be used, because `wrangler dev` serves plain HTTP. A plain-HTTP
/// request is redirected for pages and refused for the API: a drop secret or login must not travel in clear.
fn plain_http(req: &Request) -> bool {
    let h = |k: &str| req.headers().get(k).ok().flatten().unwrap_or_default().to_ascii_lowercase();
    h("x-forwarded-proto") == "http" || h("cf-visitor").contains("\"http\"")
}

#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    let path = url.path().to_string();
    if plain_http(&req) {
        if path.starts_with("/v1/") {
            return json(403, serde_json::json!({ "error": "use https" }));
        }
        let mut to = url.clone();
        let _ = to.set_scheme("https");
        let mut r = Response::empty()?.with_status(301);
        r.headers_mut().set("location", to.as_str())?;
        r.headers_mut().set("strict-transport-security", "max-age=31536000")?;
        return Ok(r);
    }
    // HEAD on a static route is answered like GET (link checkers and preview crawlers use it); the
    // runtime drops the body.
    let method = if req.method() == Method::Head { Method::Get } else { req.method() };
    let get = method == Method::Get;
    match (method, path.as_str()) {
        (Method::Get, "/") | (Method::Get, "/index.html") => {
            let mut r = if wants_html_page(&req, &url) {
                page_with_script(&with_stats(&stats(&env, &url).await), "text/html; charset=utf-8", &inline_script_hash(INDEX_HTML))?
            } else {
                page(AGENTS_MD, "text/markdown; charset=utf-8")?
            };
            r.headers_mut().set("vary", "Accept, User-Agent")?;
            r.headers_mut().set("link", r#"</agents.md>; rel="alternate"; type="text/markdown", </llms.txt>; rel="alternate"; type="text/plain""#)?;
            set_commit(&env, &mut r)?;
            return Ok(r);
        }
        (Method::Get, "/agents.md") => return doc(&req, &url, AGENTS_MD, AGENTS_HTML),
        (Method::Get, "/skill.md") | (Method::Get, "/SKILL.md") => return doc(&req, &url, SKILL_MD, SKILL_HTML),
        (Method::Get, "/llms.txt") => return page(LLMS_TXT, "text/plain; charset=utf-8"),
        (Method::Get, "/llms-full.txt") => return page(LLMS_FULL, "text/plain; charset=utf-8"),
        (Method::Get, "/robots.txt") => return page(ROBOTS, "text/plain; charset=utf-8"),
        (Method::Get, "/sitemap.xml") => return page(SITEMAP, "application/xml; charset=utf-8"),
        (Method::Get, "/.well-known/security.txt") | (Method::Get, "/security.txt") => return page(SECURITY_TXT, "text/plain; charset=utf-8"),
        (Method::Get, "/protocol.md") | (Method::Get, "/PROTOCOL.md") => return doc(&req, &url, PROTOCOL_MD, PROTOCOL_HTML),
        (Method::Get, "/install.sh") => return page(INSTALL_SH, "text/plain; charset=utf-8"),
        (Method::Get, "/la.mjs") => return page(LA_MJS, "text/javascript; charset=utf-8"),
        (Method::Get, "/stats.json") => {
            let mut r = json(200, stats(&env, &url).await)?;
            r.headers_mut().set("cache-control", "public, max-age=60")?;
            r.headers_mut().set("access-control-allow-origin", "*")?;
            set_commit(&env, &mut r)?;
            return Ok(r);
        }
        (Method::Get, "/og.png") => return image(OG_PNG, "image/png"),
        (Method::Get, "/x.png") => return image(X_PNG, "image/png"),
        (Method::Get, "/art-night.webp") => return image(ART_NIGHT, "image/webp"),
        (Method::Get, "/art-dawn.webp") => return image(ART_DAWN, "image/webp"),
        (Method::Get, "/strip-night.webp") => return image(STRIP_NIGHT, "image/webp"),
        (Method::Get, "/strip-dawn.webp") => return image(STRIP_DAWN, "image/webp"),
        (Method::Get, "/favicon.svg") => return image(FAVICON_SVG, "image/svg+xml"),
        (Method::Get, "/favicon.ico") => return image(FAVICON_ICO, "image/x-icon"),
        (Method::Get, "/apple-touch-icon.png") | (Method::Get, "/apple-touch-icon-precomposed.png") => return image(APPLE_TOUCH_ICON, "image/png"),
        (Method::Get, "/icon-192.png") => return image(ICON_192, "image/png"),
        (Method::Get, "/icon-512.png") => return image(ICON_512, "image/png"),
        (Method::Get, "/icon-maskable-512.png") => return image(ICON_MASKABLE, "image/png"),
        (Method::Get, "/site.webmanifest") | (Method::Get, "/manifest.webmanifest") => return page(MANIFEST, "application/manifest+json; charset=utf-8"),
        (Method::Get, "/health") => {
            let mut r = json(200, serde_json::json!({ "ok": true }))?;
            set_commit(&env, &mut r)?;
            return Ok(r);
        }
        _ => {}
    }
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if let ["v1", op @ ("send" | "inbox" | "ack" | "drops"), id] = parts.as_slice() {
        if !is_b64_len(id, 43) {
            return json(404, serde_json::json!({ "error": "not found" }));
        }
        let ok_method = matches!((*op, req.method()), ("send", Method::Post) | ("inbox", Method::Get) | ("ack", Method::Post) | ("drops", Method::Post));
        if !ok_method {
            return json(405, serde_json::json!({ "error": "method not allowed" }));
        }
        // Kill switch for the operator: RELAY_MODE=closed stops all traffic before any DO wakes.
        if env.var("RELAY_MODE").map(|v| v.to_string()).unwrap_or_default() == "closed" {
            return json(503, serde_json::json!({ "error": "relay paused" }));
        }
        // Edge limits (Workers rate limiting binding): cheap, and no DO is touched. Cost guard rails:
        // per IP, per mailbox (inbox logins) and per location (all relay requests). Over a limit: 429.
        let ip = req.headers().get("cf-connecting-ip")?.unwrap_or_else(|| "unknown".into());
        let per_ip = match *op {
            "send" => "RL_SEND",
            "drops" => "RL_DROPS",
            _ => "RL_INBOX",
        };
        // Count authenticated mailbox logins separately from the per-IP and global cost limits.
        let inbox_auth = (*op == "inbox").then(|| inbox_login(&url, id));
        let mailbox = matches!(inbox_auth, Some(Ok(_))).then(|| ("RL_MAILBOX", id.to_string()));
        let checks = [(per_ip, ip), ("RL_GLOBAL", "all".to_string())]
            .into_iter()
            .chain(mailbox);
        let checks = match required_limiters(checks, |name| env.rate_limiter(name).ok()) {
            Ok(checks) => checks,
            Err(name) => {
                console_error!("missing relay rate limiter: {name}");
                return json(
                    503,
                    serde_json::json!({ "error": "rate limiting unavailable" }),
                );
            }
        };

        if *op == "drops" {
            let unauthorized = |error| json(401, serde_json::json!({ "error": error }));
            let auth = match DropAuth::parse(&url, id, now_ms()) {
                Ok(auth) => auth,
                Err(error) => return unauthorized(error),
            };
            let too_large = || json(413, serde_json::json!({ "error": "too large" }));
            if oversized(&req, MAX_DROPS_BODY)? {
                return too_large();
            }
            // The existing signature covers the exact body bytes. Read at most the cap before verification.
            let Some(body) = read_capped(&mut req, MAX_DROPS_BODY).await? else {
                return too_large();
            };
            if let Err(error) = auth.verify(&body) {
                return unauthorized(error);
            }
            // Forward the exact signed bytes after consuming the original stream.
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_body(Some(js_sys::Uint8Array::from(body.as_slice()).into()));
            req = Request::new_with_init(url.as_str(), &init)?;
        }

        for (limiter, key) in checks {
            if !limiter.limit(key).await?.success {
                let mut r = json(429, serde_json::json!({ "error": "slow down" }))?;
                r.headers_mut().set("retry-after", "30")?;
                return Ok(r);
            }
        }
        if let Some(Err(error)) = inbox_auth {
            return json(401, serde_json::json!({ "error": error }));
        }
        if *op == "send" && oversized(&req, MAX_ENVELOPE)? {
            return json(413, serde_json::json!({ "error": "envelope too large" }));
        }
        let stub = env.durable_object("MAILBOX")?.id_from_name(id)?.get_stub()?;
        return stub.fetch_with_request(req).await;
    }
    if get && !path.starts_with("/v1/") && wants_html(&req) {
        let mut r = page(NOT_FOUND_HTML, "text/html; charset=utf-8")?.with_status(404);
        r.headers_mut().set("cache-control", "no-store, no-transform")?;
        r.headers_mut().set("vary", "Accept")?;
        return Ok(r);
    }
    json(404, serde_json::json!({ "error": "not found" }))
}

#[derive(Deserialize)]
struct Val {
    v: String,
}
#[derive(Deserialize)]
struct Count {
    n: i64,
}
#[derive(Deserialize)]
struct Seq {
    seq: i64,
}
/// `POST /v1/drops/<id>` body: SHA-256 of the shared code and of each per-contact code.
#[derive(Deserialize)]
struct DropTable {
    shared: String,
    drops: Vec<DropCode>,
}
#[derive(Deserialize)]
struct DropCode {
    h: String,
    #[serde(default)]
    exp: i64,
}
#[derive(Deserialize)]
struct ClientFrame {
    t: String,
    seq: Option<i64>,
}

#[durable_object]
pub struct Mailbox {
    state: State,
    env: Env,
    window_start: Cell<i64>,
    window_count: Cell<u32>,
    drops_start: Cell<i64>,
    drops_count: Cell<u32>,
    /// The alarm erased the storage, tables included, but the object lives on: the next request makes them again.
    erased: Cell<bool>,
}

/// The mailbox tables, made when the object starts and again after an erase.
fn mailbox_schema(sql: &SqlStorage) {
    let _ = sql.exec("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)", None);
    let _ = sql.exec(
        "CREATE TABLE IF NOT EXISTS msgs (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, ct BLOB NOT NULL)",
        None,
    );
    // Per-contact drop codes: SHA-256 only, at most MAX_DROPS rows, exp 0 = until the owner removes it.
    let _ = sql.exec("CREATE TABLE IF NOT EXISTS drops (h TEXT PRIMARY KEY, exp INTEGER NOT NULL)", None);
}

impl Mailbox {
    fn sql(&self) -> SqlStorage {
        self.state.storage().sql()
    }

    fn meta(&self, k: &str) -> Result<Option<String>> {
        let rows: Vec<Val> = self.sql().exec("SELECT v FROM meta WHERE k = ?", vec![k.into()])?.to_array()?;
        Ok(rows.into_iter().next().map(|r| r.v))
    }

    fn set_meta(&self, k: &str, v: &str) -> Result<()> {
        self.sql().exec(
            "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            vec![k.into(), v.into()],
        )?;
        Ok(())
    }

    /// Live per-contact drop codes (not expired).
    fn live_drops(&self) -> Result<i64> {
        let c: Count = self.sql().exec("SELECT COUNT(*) AS n FROM drops WHERE exp = 0 OR exp > ?", vec![now_ms().into()])?.one()?;
        Ok(c.n)
    }

    /// Anyone holding a drop code of the recipient (the shared one, or a per-contact one) may drop an envelope.
    /// The relay does not know or record who the sender is, nor which contact a code was given to.
    async fn send(&self, mut req: Request) -> Result<Response> {
        let no_box = || json(404, serde_json::json!({ "error": "no such mailbox" }));
        let drop = req.headers().get("x-la-drop")?.unwrap_or_default();
        if !is_b64_len(&drop, 22) {
            return no_box();
        }
        let Ok(drop_bytes) = B64.decode(&drop) else { return no_box() };
        let got = B64.encode(Sha256::digest(&drop_bytes));
        let shared = self.meta("drop_hash")?.is_some_and(|want| ct_eq(got.as_bytes(), want.as_bytes()));
        if !shared {
            let hit: Count = self.sql().exec("SELECT COUNT(*) AS n FROM drops WHERE h = ? AND (exp = 0 OR exp > ?)", vec![got.into(), now_ms().into()])?.one()?;
            if hit.n == 0 {
                return no_box();
            }
        }

        let now = now_ms();
        if now - self.window_start.get() > 60_000 {
            self.window_start.set(now);
            self.window_count.set(0);
        }
        self.window_count.set(self.window_count.get() + 1);
        if self.window_count.get() > SEND_PER_MINUTE {
            return json(429, serde_json::json!({ "error": "slow down" }));
        }

        let Some(ct) = read_capped(&mut req, MAX_ENVELOPE).await? else {
            return json(413, serde_json::json!({ "error": "envelope too large" }));
        };
        // LA1: X25519. LA2: X25519 and ML-KEM-768 (its 1088-byte ciphertext after the X25519 key). See PROTOCOL.md.
        let min = if ct.starts_with(b"LA2") { MIN_ENVELOPE + 1088 } else { MIN_ENVELOPE };
        if ct.len() < min || !(ct.starts_with(b"LA1") || ct.starts_with(b"LA2")) {
            return json(400, serde_json::json!({ "error": "bad envelope" }));
        }
        let count: Count = self.sql().exec("SELECT COUNT(*) AS n FROM msgs", None)?.one()?;
        if count.n >= MAX_STORED {
            // Mailboxes from before the alarm fix hold an alarm decades away: a send to a full one moves it.
            self.schedule_cleanup().await?;
            return json(507, serde_json::json!({ "error": "mailbox full" }));
        }
        let seq: Seq = self
            .sql()
            .exec("INSERT INTO msgs (ts, ct) VALUES (?, ?) RETURNING seq", vec![now.into(), ct.clone().into()])?
            .one()?;
        let frame = serde_json::json!({ "t": "msg", "seq": seq.seq, "ct": B64.encode(&ct) }).to_string();
        for ws in self.state.get_websockets_with_tag("owner") {
            let _ = ws.send_with_str(&frame);
        }
        self.schedule_cleanup().await?;
        self.count_sent()?;
        self.report(vec![], false).await?;
        json(202, serde_json::json!({ "ok": true, "seq": seq.seq }))
    }

    /// Only the holder of the mailbox's Ed25519 private key may read it or set its drop hash.
    /// WSS for live delivery; a plain HTTPS GET returns what is waiting (then POST /v1/ack).
    async fn inbox(&self, req: Request, id: &str) -> Result<Response> {
        let websocket = req.headers().get("upgrade")?.map(|u| u.to_ascii_lowercase()) == Some("websocket".into());
        let url = req.url()?;
        let bad = |e: &str| json(401, serde_json::json!({ "error": e }));
        let ts_n = match inbox_login(&url, id) {
            Ok(t) => t,
            Err(e) => return bad(e),
        };
        let ts = ts_n.to_string();
        let drop_hash = url.query_pairs().find(|(n, _)| n == "drop_hash").map(|(_, v)| v.into_owned()).unwrap_or_default();
        let last: i64 = self.meta("last_auth_ts")?.and_then(|v| v.parse().ok()).unwrap_or(0);
        if ts_n <= last {
            return bad("replayed");
        }
        self.set_meta("last_auth_ts", &ts)?;
        self.set_meta("drop_hash", &drop_hash)?;
        self.set_meta("last_seen", &now_ms().to_string())?;
        self.schedule_cleanup().await?;
        let counted = self.first_login()?;
        // Keepalive pings are answered by the runtime itself: the object stays hibernated (not billed).
        if let Ok(pair) = worker::worker_sys::WebSocketRequestResponsePair::new(r#"{"t":"ping"}"#, r#"{"t":"pong"}"#) {
            self.state.set_websocket_auto_response(&pair);
        }

        if !websocket {
            let mut msgs = vec![];
            for row in self.sql().exec("SELECT seq, ct FROM msgs ORDER BY seq LIMIT 100", None)?.raw() {
                if let [SqlStorageValue::Integer(seq), SqlStorageValue::Blob(ct)] = row?.as_slice() {
                    msgs.push(serde_json::json!({ "seq": seq, "ct": B64.encode(ct) }));
                }
            }
            self.report(counted, false).await?;
            return json(200, serde_json::json!({ "msgs": msgs, "drops": self.live_drops()? }));
        }
        let pair = WebSocketPair::new()?;
        self.state.accept_websocket_with_tags(&pair.server, &["owner"]);
        self.report(counted, false).await?;
        for row in self.sql().exec("SELECT seq, ct FROM msgs ORDER BY seq", None)?.raw() {
            if let [SqlStorageValue::Integer(seq), SqlStorageValue::Blob(ct)] = row?.as_slice() {
                pair.server.send_with_str(serde_json::json!({ "t": "msg", "seq": seq, "ct": B64.encode(ct) }).to_string())?;
            }
        }
        pair.server.send_with_str(serde_json::json!({ "t": "ready", "drops": self.live_drops()? }).to_string())?;
        Response::from_websocket(pair.client)
    }
}

impl Mailbox {
    /// Replace the mailbox's drop codes: the shared code's hash and at most MAX_DROPS per-contact hashes.
    /// Signed by the mailbox key; `ts` must be newer than the last update, so an old table (one that still
    /// holds a revoked code) cannot be replayed. The relay learns hashes and expiries, never whose they are.
    async fn drops(&self, mut req: Request, id: &str) -> Result<Response> {
        let url = req.url()?;
        let bad = |error| json(401, serde_json::json!({ "error": error }));
        let auth = match DropAuth::parse(&url, id, now_ms()) {
            Ok(auth) => auth,
            Err(error) => return bad(error),
        };
        let Some(body) = read_capped(&mut req, MAX_DROPS_BODY).await? else {
            return json(413, serde_json::json!({ "error": "too large" }));
        };
        if let Err(error) = auth.verify(&body) {
            return bad(error);
        }
        let last: i64 = self
            .meta("drops_ts")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if auth.ts_ms <= last {
            return bad("replayed");
        }
        let now = now_ms();
        if now - self.drops_start.get() > 60_000 {
            self.drops_start.set(now);
            self.drops_count.set(0);
        }
        self.drops_count.set(self.drops_count.get() + 1);
        if self.drops_count.get() > DROPS_PER_MINUTE {
            return json(429, serde_json::json!({ "error": "slow down" }));
        }
        let bad_table = |e: &str| json(400, serde_json::json!({ "error": e }));
        let Ok(t) = serde_json::from_slice::<DropTable>(&body) else { return bad_table("bad drop table") };
        if t.drops.len() > MAX_DROPS {
            return bad_table("too many drop codes");
        }
        if !is_b64_len(&t.shared, 43) || t.drops.iter().any(|d| !is_b64_len(&d.h, 43) || d.exp < 0) {
            return bad_table("bad drop table");
        }
        self.set_meta("drops_ts", &auth.ts)?;
        self.set_meta("drop_hash", &t.shared)?;
        self.set_meta("last_seen", &now.to_string())?;
        self.sql().exec("DELETE FROM drops", None)?;
        for d in t.drops.iter().filter(|d| d.exp == 0 || d.exp > now) {
            self.sql().exec("INSERT OR REPLACE INTO drops (h, exp) VALUES (?, ?)", vec![d.h.clone().into(), d.exp.into()])?;
        }
        self.schedule_cleanup().await?;
        self.report(vec![], false).await?;
        json(200, serde_json::json!({ "ok": true, "drops": self.live_drops()? }))
    }

    /// Delete delivered envelopes. Signed by the mailbox key; idempotent, so a replayed ack is harmless.
    async fn ack(&self, req: Request, id: &str) -> Result<Response> {
        let url = req.url()?;
        let q = |k: &str| url.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned()).unwrap_or_default();
        let (ts, seqs, sig) = (q("ts"), q("seqs"), q("sig"));
        let bad = |e: &str| json(401, serde_json::json!({ "error": e }));
        let Ok(ts_n) = ts.parse::<i64>() else { return bad("stale") };
        if (now_ms() - ts_n).abs() > CLOCK_SKEW_MS || seqs.len() > 2000 || !is_b64_len(&sig, 86) {
            return bad("bad auth");
        }
        let host = url.host_str().unwrap_or_default();
        let msg = format!("letagents-ack-v1\n{host}\n{id}\n{ts}\n{seqs}");
        let verified = (|| -> Option<()> {
            let pk: [u8; 32] = B64.decode(id).ok()?.try_into().ok()?;
            let sg: [u8; 64] = B64.decode(&sig).ok()?.try_into().ok()?;
            VerifyingKey::from_bytes(&pk).ok()?.verify_strict(msg.as_bytes(), &Signature::from_bytes(&sg)).ok()
        })();
        if verified.is_none() {
            return bad("bad signature");
        }
        let mut n = 0;
        for seq in seqs.split(',').filter_map(|s| s.parse::<i64>().ok()) {
            self.sql().exec("DELETE FROM msgs WHERE seq = ?", vec![seq.into()])?;
            n += 1;
        }
        self.set_meta("last_seen", &now_ms().to_string())?;
        self.report(vec![], false).await?;
        json(200, serde_json::json!({ "ok": true, "acked": n }))
    }
}

impl DurableObject for Mailbox {
    fn new(state: State, env: Env) -> Self {
        mailbox_schema(&state.storage().sql());
        Self {
            state,
            env,
            window_start: Cell::new(0),
            window_count: Cell::new(0),
            drops_start: Cell::new(0),
            drops_count: Cell::new(0),
            erased: Cell::new(false),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let path = req.url()?.path().to_string();
        count_do(&self.env, "mailbox fetch");
        if self.erased.replace(false) {
            mailbox_schema(&self.sql());
        }
        let id = path.rsplit('/').next().unwrap_or_default().to_string();
        if path.starts_with("/v1/send/") {
            self.send(req).await
        } else if path.starts_with("/v1/ack/") {
            self.ack(req, &id).await
        } else if path.starts_with("/v1/drops/") {
            self.drops(req, &id).await
        } else {
            self.inbox(req, &id).await
        }
    }

    async fn websocket_message(&self, ws: WebSocket, message: WebSocketIncomingMessage) -> Result<()> {
        count_do(&self.env, "mailbox ws_message");
        let WebSocketIncomingMessage::String(text) = message else { return Ok(()) };
        if text.len() > 256 {
            return Ok(());
        }
        let Ok(f) = serde_json::from_str::<ClientFrame>(&text) else { return Ok(()) };
        match (f.t.as_str(), f.seq) {
            ("ack", Some(seq)) => {
                self.sql().exec("DELETE FROM msgs WHERE seq = ?", vec![seq.into()])?;
                self.report(vec![], false).await?;
            }
            ("ping", _) => ws.send_with_str(r#"{"t":"pong"}"#)?,
            _ => {}
        }
        Ok(())
    }

    async fn websocket_close(&self, ws: WebSocket, code: usize, _reason: String, _clean: bool) -> Result<()> {
        count_do(&self.env, "mailbox ws_close");
        self.set_meta("last_seen", &now_ms().to_string())?;
        let code = if code == 1005 || code == 1006 { 1000 } else { code as u16 };
        let _ = ws.close(Some(code), Some("bye"));
        self.report(vec![], true).await
    }

    async fn websocket_error(&self, _ws: WebSocket, _error: Error) -> Result<()> {
        count_do(&self.env, "mailbox ws_error");
        self.report(vec![], true).await
    }

    async fn alarm(&self) -> Result<Response> {
        count_do(&self.env, "mailbox alarm");
        self.report(vec![], true).await?;
        let now = now_ms();
        self.sql().exec("DELETE FROM msgs WHERE ts < ?", vec![(now - TTL_MS).into()])?;
        self.sql().exec("DELETE FROM drops WHERE exp > 0 AND exp < ?", vec![now.into()])?;
        if now - self.seen_at()? > self.idle_ms() {
            // Its owner has not been back for IDLE_MS: erase the whole mailbox, waiting mail included. Mail
            // nobody fetches would otherwise keep it alive and full (507) for as long as a contact keeps
            // sending. Senders then get "no such mailbox"; the owner's next login makes it again.
            count_do(&self.env, "mailbox erase");
            self.state.storage().delete_all().await?;
            self.erased.set(true);
            return Response::ok("");
        }
        self.schedule_cleanup().await?;
        Response::ok("")
    }
}

impl Mailbox {
    /// When the owner was last here: now while a WebSocket is open (pings and acks over it do not
    /// refresh `last_seen`), otherwise the last login, ack, drop-table update or close.
    fn seen_at(&self) -> Result<i64> {
        if !self.state.get_websockets_with_tag("owner").is_empty() {
            return Ok(now_ms());
        }
        Ok(self.meta("last_seen")?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    /// IDLE_MS; tests may shorten it with the IDLE_MS var.
    fn idle_ms(&self) -> i64 {
        self.env.var("IDLE_MS").ok().and_then(|v| v.to_string().parse().ok()).unwrap_or(IDLE_MS)
    }

    /// One alarm per mailbox, at the next moment something can be deleted: the oldest message's
    /// expiry or the idle deadline, whichever comes first. No periodic polling.
    async fn schedule_cleanup(&self) -> Result<()> {
        #[derive(Deserialize)]
        struct Oldest {
            ts: Option<i64>,
        }
        let oldest: Oldest = self.sql().exec("SELECT MIN(ts) AS ts FROM msgs", None)?.one()?;
        let idle_at = self.seen_at()? + self.idle_ms();
        let at = oldest.ts.map_or(idle_at, |ts| idle_at.min(ts + TTL_MS)) + 60_000;
        let at = at.max(now_ms() + 60_000);
        if self.state.storage().get_alarm().await? != Some(at) {
            // A plain i64 is an offset from now in workers-rs (ScheduledTime::from), not a time: pass a Date.
            let when = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(at as f64));
            self.state.storage().set_alarm(ScheduledTime::new(when)).await?;
        }
        Ok(())
    }
}

// ---------- public usage counters ----------
//
// Public: machines online now, sealed messages relayed per hour, and peak machines online per hour (30 days).
// "Machine" = a mailbox with an open WebSocket. Agents are not counted: their names are inside the envelopes.
//
// Live gauge, self-healing and without timers: a mailbox that is online is counted in the Stats row of the
// hour it last confirmed it (`live_h` in its own meta). It confirms on its own events only (login, message,
// close, alarm), and moves itself to the current hour at most once per hour. Stats sums the rows of the last
// LIVE_LEASE_H hours, so a mailbox whose close event was lost drops out after at most that long. Hibernation
// is untouched: keepalive pings never reach the object.

const LIVE_LEASE_H: i64 = 24;
const KEEP_HOURS: i64 = 720; // 30 days of hourly rows in the Stats object
/// Envelope counts wait in the mailbox (`sent_p` in meta: `<hour>:<n>` pairs) and go to Stats at most this
/// often, with an event the mailbox handles anyway (send, login, ack, drops), and always on close, error and
/// alarm. No timer wakes a mailbox for the counters. Tests may shorten it with the STATS_FLUSH_MS var.
const STATS_FLUSH_MS: i64 = 10 * 60 * 1000;
/// At most this many hours wait in `sent_p`; one more flushes them at once.
const MAX_PENDING_HOURS: usize = 48;

/// Test-only count of Durable Object requests (tests/cost.sh): one log line per request when LA_COUNT_DO=1.
fn count_do(env: &Env, what: &str) {
    if env.var("LA_COUNT_DO").map(|v| v.to_string()).unwrap_or_default() == "1" {
        console_log!("la-do {what}");
    }
}

/// `<hour>:<n>,<hour>:<n>` (hour ascending) to pairs; bad entries are dropped.
fn parse_pending(s: &str) -> Vec<(i64, i64)> {
    s.split(',').filter_map(|p| p.split_once(':')).filter_map(|(h, n)| Some((h.parse().ok()?, n.parse().ok()?))).filter(|(_, n): &(i64, i64)| *n > 0).collect()
}

fn fmt_pending(p: &[(i64, i64)]) -> String {
    p.iter().map(|(h, n)| format!("{h}:{n}")).collect::<Vec<_>>().join(",")
}

fn hour_now() -> i64 {
    now_ms() / 3_600_000
}

impl Mailbox {
    fn online(&self) -> bool {
        // 1 = OPEN: a socket that is closing still shows up while its close event runs.
        self.state.get_websockets_with_tag("owner").iter().any(|ws| ws.as_ref().ready_state() == 1)
    }

    /// `new=1` the first time this mailbox logs in (machines_total). Also drops the day/week markers of v0.5.0.
    fn first_login(&self) -> Result<Vec<String>> {
        self.sql().exec("DELETE FROM meta WHERE k IN ('stat_day', 'stat_week')", None)?;
        if self.meta("counted")?.is_some() {
            return Ok(vec![]);
        }
        self.set_meta("counted", "1")?;
        Ok(vec!["new=1".into()])
    }

    /// One more accepted envelope, counted in the hour it came. Stats hears of it with the next flush.
    fn count_sent(&self) -> Result<()> {
        let h = hour_now();
        let mut p = parse_pending(&self.meta("sent_p")?.unwrap_or_default());
        match p.last_mut() {
            Some((last, n)) if *last == h => *n += 1,
            _ => p.push((h, 1)),
        }
        self.set_meta("sent_p", &fmt_pending(&p))
    }

    /// One call to the Stats object with `q` plus this mailbox's live state and, when due, its waiting envelope
    /// counts (per hour, `sent_h=<hour>:<n>`), only if there is something to say. `force`: send the counts now
    /// (close, error, alarm). Stats gets increments and hour numbers, never an id.
    async fn report(&self, mut q: Vec<String>, force: bool) -> Result<()> {
        let h = hour_now();
        let cur: Option<i64> = self.meta("live_h")?.and_then(|v| v.parse().ok());
        let counted = cur.filter(|c| *c >= h - LIVE_LEASE_H);
        if self.online() {
            if !cur.is_some_and(|c| c >= h) {
                q.push("on=1".into());
                q.extend(counted.map(|c| format!("off={c}")));
                self.set_meta("live_h", &h.to_string())?;
            }
        } else if cur.is_some() {
            q.extend(counted.map(|c| format!("off={c}")));
            self.sql().exec("DELETE FROM meta WHERE k = 'live_h'", None)?;
        }
        let pending = parse_pending(&self.meta("sent_p")?.unwrap_or_default());
        if !pending.is_empty() {
            let flush_ms = self.env.var("STATS_FLUSH_MS").ok().and_then(|v| v.to_string().parse().ok()).unwrap_or(STATS_FLUSH_MS);
            let last: i64 = self.meta("stats_at")?.and_then(|v| v.parse().ok()).unwrap_or(0);
            // Stats is called anyway (q), or the counts are due: they go along.
            if force || !q.is_empty() || now_ms() - last >= flush_ms || pending.len() > MAX_PENDING_HOURS {
                q.extend(pending.iter().map(|(h, n)| format!("sent_h={h}:{n}")));
                self.sql().exec("DELETE FROM meta WHERE k = 'sent_p'", None)?;
            }
        }
        if !q.is_empty() {
            self.set_meta("stats_at", &now_ms().to_string())?;
            bump_stat(&self.env, &q.join("&")).await;
        }
        Ok(())
    }
}

fn stats_stub(env: &Env) -> Result<Stub> {
    env.durable_object("STATS")?.id_from_name("global")?.get_stub()
}

/// Add to the public counters. Best effort: a failure never fails the request it counts.
async fn bump_stat(env: &Env, query: &str) {
    if let Ok(stub) = stats_stub(env) {
        let _ = stub.fetch_with_str(&format!("https://stats/inc?{query}")).await;
    }
}

/// The public counters, from the edge cache when it has them (60 s), so page views rarely wake the Stats object.
async fn stats(env: &Env, url: &Url) -> serde_json::Value {
    let key = format!("{}/stats.json", url.origin().ascii_serialization());
    let cache = Cache::default();
    if let Ok(Some(mut r)) = cache.get(key.as_str(), false).await {
        if let Ok(v) = r.json::<serde_json::Value>().await {
            return v;
        }
    }
    let got = async {
        let mut r = stats_stub(env)?.fetch_with_str("https://stats/get").await?;
        r.json::<serde_json::Value>().await
    };
    let Ok(v) = got.await else { return serde_json::json!({}) };
    if let Ok(mut r) = Response::from_json(&v) {
        if r.headers_mut().set("cache-control", "public, max-age=60").is_ok() {
            let _ = cache.put(key.as_str(), r).await;
        }
    }
    v
}

fn fmt_n(n: i64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// CSP source for the one plain `<script>` element of a page (the home page chart, the docs' copy buttons and
/// contents): its SHA-256. A few microseconds per page view, so it is not cached.
fn inline_script_hash(html: &str) -> String {
    let Some((_, rest)) = html.split_once("<script>") else { return String::new() };
    let Some((js, _)) = rest.split_once("</script>") else { return String::new() };
    format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(Sha256::digest(js.as_bytes())))
}

/// The page with the counters filled in (readable with scripts off) and the series for the chart.
fn with_stats(s: &serde_json::Value) -> String {
    let n = |k: &str| s[k].as_i64().map(fmt_n).unwrap_or_else(|| "-".into());
    let last24 = |k: &str| s[k].as_array().map(|a| a.iter().rev().take(24).filter_map(|v| v.as_i64()).collect::<Vec<_>>());
    let msgs_24h = last24("messages").map(|v| fmt_n(v.iter().sum())).unwrap_or_else(|| "-".into());
    let peak_24h = last24("peak_online").map(|v| fmt_n(v.into_iter().max().unwrap_or(0))).unwrap_or_else(|| "-".into());
    let data = serde_json::to_string(s).unwrap_or_else(|_| "{}".into()).replace("</", "<\\/");
    INDEX_HTML
        .replace("__ONLINE__", &n("machines_online"))
        .replace("__MSGS_24H__", &msgs_24h)
        .replace("__PEAK_24H__", &peak_24h)
        .replace("__MSGS_TOTAL__", &n("messages_total"))
        .replace("__MACHINES_TOTAL__", &n("machines_total"))
        .replace("__STATS_SINCE__", s["since"].as_str().unwrap_or("-"))
        .replace("__STATS_JSON__", &data)
}

#[derive(Deserialize)]
struct Num {
    n: Option<i64>,
}

fn iso_day(d: i64) -> String {
    let z = d + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{dd:02}", yoe + era * 400 + if m <= 2 { 1 } else { 0 })
}

/// One object for the whole relay. Tables: `hour` (messages and peak machines online per hour, at most
/// KEEP_HOURS rows), `live` (online mailboxes by the hour they last confirmed it, at most LIVE_LEASE_H + 1
/// rows) and `total` (since, machines, sent). No ids, no IPs.
#[durable_object]
pub struct Stats {
    state: State,
    env: Env,
}

impl Stats {
    fn get(&self, sql: &str, args: Vec<SqlStorageValue>) -> i64 {
        // to_array, not one(): one() throws an uncatchable JS error when there is no row (a fresh relay).
        let rows = self.state.storage().sql().exec(sql, Some(args)).and_then(|c| c.to_array::<Num>());
        rows.ok().and_then(|r| r.into_iter().next()).and_then(|r| r.n).unwrap_or(0)
    }

    fn online(&self, h: i64) -> i64 {
        self.get("SELECT SUM(n) AS n FROM live WHERE h >= ?", vec![(h - LIVE_LEASE_H).into()])
    }
}

impl DurableObject for Stats {
    fn new(state: State, env: Env) -> Self {
        let sql = state.storage().sql();
        let _ = sql.exec("DROP TABLE IF EXISTS day", None);
        let _ = sql.exec("DROP TABLE IF EXISTS week", None);
        let _ = sql.exec("CREATE TABLE IF NOT EXISTS hour (h INTEGER PRIMARY KEY, sent INTEGER NOT NULL DEFAULT 0, peak INTEGER NOT NULL DEFAULT 0)", None);
        let _ = sql.exec("CREATE TABLE IF NOT EXISTS live (h INTEGER PRIMARY KEY, n INTEGER NOT NULL)", None);
        let _ = sql.exec("CREATE TABLE IF NOT EXISTS total (k TEXT PRIMARY KEY, v INTEGER NOT NULL)", None);
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        count_do(&self.env, "stats fetch");
        let url = req.url()?;
        let sql = self.state.storage().sql();
        let h = hour_now();
        if url.path() == "/inc" {
            let arg = |k: &str| url.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
            let bump = |k: &str| sql.exec("INSERT INTO total (k, v) VALUES (?, 1) ON CONFLICT(k) DO UPDATE SET v = v + 1", vec![k.into()]);
            if sql.exec("SELECT v AS n FROM total WHERE k = 'since'", None)?.to_array::<Num>()?.is_empty() {
                sql.exec("INSERT INTO total (k, v) VALUES ('since', ?)", vec![(h / 24).into()])?;
            }
            let before = self.online(h);
            if let Some(off) = arg("off").and_then(|v| v.parse::<i64>().ok()).filter(|o| *o >= h - LIVE_LEASE_H) {
                sql.exec("UPDATE live SET n = MAX(n - 1, 0) WHERE h = ?", vec![off.into()])?;
            }
            if arg("on").is_some() {
                sql.exec("INSERT INTO live (h, n) VALUES (?, 1) ON CONFLICT(h) DO UPDATE SET n = n + 1", vec![h.into()])?;
            }
            let after = self.online(h);
            // Hours with no event at all: the gauge did not change, so they get the value it had.
            let last = self.get("SELECT MAX(h) AS n FROM hour", vec![]);
            if last > 0 {
                for gap in (last + 1).max(h - KEEP_HOURS + 1)..h {
                    sql.exec("INSERT OR IGNORE INTO hour (h, peak) VALUES (?, ?)", vec![gap.into(), before.into()])?;
                }
            }
            sql.exec(
                "INSERT INTO hour (h, sent, peak) VALUES (?, 0, ?) ON CONFLICT(h) DO UPDATE SET peak = MAX(peak, excluded.peak)",
                vec![h.into(), before.max(after).into()],
            )?;
            // Envelopes per hour, counted by the mailboxes in the hour they came (`sent_h=<hour>:<n>`, sent
            // late in batches). `sent=1`: one envelope now (relays before the batching).
            let mut sent: Vec<(i64, i64)> = url.query_pairs().filter(|(k, _)| k == "sent_h").filter_map(|(_, v)| parse_pending(&v).pop()).take(MAX_PENDING_HOURS + 2).collect();
            if arg("sent").is_some() {
                sent.push((h, 1));
            }
            let mut total = 0;
            for (at, n) in sent {
                let (at, n) = (at.min(h), n.min(1_000_000));
                total += n;
                if at > h - KEEP_HOURS {
                    sql.exec("INSERT INTO hour (h, sent, peak) VALUES (?, ?, 0) ON CONFLICT(h) DO UPDATE SET sent = sent + excluded.sent", vec![at.into(), n.into()])?;
                }
            }
            if total > 0 {
                sql.exec("INSERT INTO total (k, v) VALUES ('sent', ?) ON CONFLICT(k) DO UPDATE SET v = v + excluded.v", vec![total.into()])?;
            }
            if arg("new").is_some() {
                bump("machines")?;
            }
            sql.exec("DELETE FROM hour WHERE h <= ?", vec![(h - KEEP_HOURS).into()])?;
            sql.exec("DELETE FROM live WHERE h < ? OR n = 0", vec![(h - LIVE_LEASE_H).into()])?;
            return Response::ok("");
        }
        let online = self.online(h);
        let mut rows = std::collections::BTreeMap::new();
        for row in sql.exec("SELECT h, sent, peak FROM hour WHERE h > ? ORDER BY h", vec![(h - KEEP_HOURS).into()])?.raw() {
            if let [SqlStorageValue::Integer(k), SqlStorageValue::Integer(s), SqlStorageValue::Integer(p)] = row?.as_slice() {
                rows.insert(*k, (*s, *p));
            }
        }
        let start = rows.keys().next().copied().unwrap_or(h).min(h);
        let last = rows.keys().next_back().copied().unwrap_or(h);
        let (mut messages, mut peak) = (vec![], vec![]);
        for k in start..=h {
            let (s, p) = rows.get(&k).copied().unwrap_or((0, if k > last { online } else { 0 }));
            messages.push(s);
            peak.push(if k == h { p.max(online) } else { p });
        }
        let since = self.get("SELECT v AS n FROM total WHERE k = 'since'", vec![]);
        Response::from_json(&serde_json::json!({
            "machines_online": online,
            "machines_total": self.get("SELECT v AS n FROM total WHERE k = 'machines'", vec![]),
            "messages_total": self.get("SELECT v AS n FROM total WHERE k = 'sent'", vec![]),
            "since": if since > 0 { iso_day(since) } else { "-".into() },
            "start": start * 3600,
            "step": 3600,
            "messages": messages,
            "peak_online": peak,
            "note": "Hourly, UTC, last 30 days. machines_online = mailboxes with an open relay connection now; messages = sealed envelopes relayed; peak_online = most machines online at once in that hour. Agents are not counted: their names are inside the sealed envelopes."
        }))
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use futures_util::{stream, FutureExt};

    #[test]
    fn drop_signature_covers_the_endpoint_and_exact_body() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let id = B64.encode(key.verifying_key().as_bytes());
        let now = 1_800_000_000_000;
        let body = br#"{"shared":"example","drops":[]}"#;
        let prefix = format!("letagents-drops-v1\nletagents.talk\n{id}\n{now}\n");
        let sig = key.sign(&[prefix.as_bytes(), body].concat());
        let url = Url::parse(&format!(
            "https://letagents.talk/v1/drops/{id}?ts={now}&sig={}",
            B64.encode(sig.to_bytes())
        ))
        .unwrap();

        let auth = DropAuth::parse(&url, &id, now).unwrap();
        assert_eq!(auth.verify(body), Ok(()));
        assert_eq!(
            auth.verify(&[body.as_slice(), b" "].concat()),
            Err("bad signature")
        );
        let other_id = B64.encode(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes());
        assert_eq!(
            DropAuth::parse(&url, &other_id, now).unwrap().verify(body),
            Err("bad signature")
        );
        assert!(matches!(
            DropAuth::parse(&url, &id, now + CLOCK_SKEW_MS + 1),
            Err("stale")
        ));

        let malformed = Url::parse(&format!(
            "https://letagents.talk/v1/drops/{id}?ts={now}&sig=short"
        ))
        .unwrap();
        assert!(matches!(
            DropAuth::parse(&malformed, &id, now),
            Err("bad auth")
        ));
    }

    #[test]
    fn streamed_bodies_stop_at_the_first_oversized_chunk() {
        let exact = stream::iter([Ok::<_, ()>(vec![1; MAX_DROPS_BODY - 1]), Ok(vec![2])]);
        assert_eq!(
            capped_body(exact, MAX_DROPS_BODY)
                .now_or_never()
                .unwrap()
                .unwrap()
                .unwrap()
                .len(),
            MAX_DROPS_BODY
        );

        let chunks = stream::iter([Ok::<_, ()>(vec![0; MAX_ENVELOPE]), Ok(vec![1])]);
        let tail = stream::poll_fn(
            |_| -> std::task::Poll<Option<std::result::Result<Vec<u8>, ()>>> {
                panic!("must not read past the overflowing chunk");
            },
        );
        assert_eq!(
            capped_body(chunks.chain(tail), MAX_ENVELOPE).now_or_never(),
            Some(Ok(None))
        );
    }

    #[test]
    fn missing_rate_limit_binding_fails_closed() {
        let keys = || {
            [
                ("RL_DROPS", "ip".to_string()),
                ("RL_GLOBAL", "all".to_string()),
            ]
        };
        assert_eq!(
            required_limiters(keys(), |name| (name == "RL_DROPS").then_some(())),
            Err("RL_GLOBAL")
        );
        assert_eq!(required_limiters(keys(), |_| Some(())).unwrap().len(), 2);
    }
}
