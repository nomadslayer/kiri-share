//! Tunnel sessions: the edge side of the `kiri-share/1` protocol.
//!
//! One TLS connection per share. The client opens with `Hello`; the edge
//! answers `Welcome` (or `Refused`) and lists the session under the
//! tunnel's leftmost DNS label. Each visitor connection becomes a numbered
//! stream: the edge sends `Open`, relays bytes as `Data` frames inside the
//! client's `Window` credit, and grants credit back as the visitor reads
//! what the client sends. The edge pings every 30 seconds; a session silent
//! for 90 seconds is dead.

use crate::limits::Bucket;
use crate::proto::{self, Msg};
use crate::state::now_unix;
use crate::{Account, Edge};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify};

/// Encodes one message as a ready-to-send frame.
pub fn enc(m: &Msg<'_>) -> Vec<u8> {
    let mut buf = Vec::new();
    m.encode(&mut buf);
    buf
}

/// How long a disconnected share keeps its address for the same computer.
const STICKY_SECS: u64 = 24 * 3600;
/// A session silent this long (no frames, pongs included) is dead.
const DEAD_AFTER: Duration = Duration::from_secs(90);
/// Send credit per stream each way (`Welcome.window` 0 = protocol default).
const WINDOW: u32 = proto::INITIAL_WINDOW;
/// Grant credit back to the client once this much of a stream was consumed.
pub const GRANT_AT: u32 = 64 * 1024;

/// (login, device, wanted label) -> (assigned label, last seen), so a
/// reconnecting share gets its old address back.
type Sticky = HashMap<(String, String, String), (String, u64)>;

pub struct Registry {
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    sticky: Mutex<Sticky>,
    /// Bytes waiting for visitors, all sessions together.
    pub buffered: AtomicU64,
    /// When "over the buffer limit" was last logged.
    warned: AtomicU64,
}

pub struct Session {
    /// The address without `.DOMAIN`: `NAME`, or `NAME.CODE` in portal mode.
    pub label: String,
    /// The first part of the label: `NAME`.
    pub leaf: String,
    /// The portal user's id.
    pub user: Option<i64>,
    pub url: String,
    pub login: String,
    pub device: String,
    pub machine: String,
    pub host: String,
    pub client: String,
    pub target: String,
    pub kind: String,
    pub started: u64,
    tx: mpsc::Sender<Vec<u8>>,
    streams: Mutex<HashMap<u32, Arc<VStream>>>,
    next_stream: AtomicU32,
    /// Bytes relayed since they were last added to the account's usage.
    pub bytes: AtomicU64,
    /// Speed limits, visitor -> client and client -> visitor.
    pub up: Bucket,
    pub down: Bucket,
    /// What the client may send ahead per stream.
    pub window: u32,
    /// Open visitor connections by visitor address.
    by_ip: Mutex<HashMap<std::net::IpAddr, u32>>,
    last_rx: AtomicU64,
    ended: AtomicBool,
    /// Flips to true once when the session ends; never missed by a waiter.
    end: watch::Sender<bool>,
}

/// One visitor connection inside a session.
pub struct VStream {
    /// Payloads from the client for this stream, headed to the visitor.
    /// Dropped when the client half-closes with `Close`. Unbounded as a
    /// channel, but bounded in bytes: the client may only send `window`
    /// ahead, so the session reader never waits on one slow visitor.
    pub to_visitor: Mutex<Option<mpsc::UnboundedSender<Queued>>>,
    /// Bytes from the client waiting for this visitor.
    pub queued: AtomicU32,
    /// Bytes the edge may still send the client on this stream.
    pub budget: Budget,
    /// Set on `Reset` or session end: both directions are gone.
    pub gone: AtomicBool,
    pub wake: Notify,
}

/// Bytes from the client on their way to a visitor. Counted, on the stream
/// and edge-wide, from arrival until written or thrown away.
pub struct Queued {
    pub data: Vec<u8>,
    st: Arc<VStream>,
    reg: Arc<Registry>,
}

impl Drop for Queued {
    fn drop(&mut self) {
        let n = self.data.len();
        self.st.queued.fetch_sub(n as u32, Ordering::Relaxed);
        self.reg.buffered.fetch_sub(n as u64, Ordering::Relaxed);
    }
}

pub struct Budget {
    avail: Mutex<u32>,
    notify: Notify,
}

impl Budget {
    fn new(n: u32) -> Self {
        Budget { avail: Mutex::new(n), notify: Notify::new() }
    }

    pub fn add(&self, n: u32) {
        let mut a = self.avail.lock().unwrap();
        *a = a.saturating_add(n);
        self.notify.notify_waiters();
    }

    /// Waits until `n` bytes of credit are available and takes them. False
    /// when the stream died while waiting.
    pub async fn take(&self, n: u32, st: &VStream) -> bool {
        loop {
            if st.gone.load(Ordering::Relaxed) {
                return false;
            }
            {
                let mut a = self.avail.lock().unwrap();
                if *a >= n {
                    *a -= n;
                    return true;
                }
            }
            tokio::select! {
                _ = self.notify.notified() => {}
                _ = st.wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }
}

impl Registry {
    pub fn new() -> Arc<Self> {
        Arc::new(Registry { sessions: Mutex::new(HashMap::new()), sticky: Mutex::new(HashMap::new()), buffered: AtomicU64::new(0), warned: AtomicU64::new(0) })
    }

    pub fn get(&self, label: &str) -> Option<Arc<Session>> {
        self.sessions.lock().unwrap().get(label).cloned()
    }

    pub fn all(&self) -> Vec<Arc<Session>> {
        self.sessions.lock().unwrap().values().cloned().collect()
    }

    pub fn count_for(&self, login: &str) -> u64 {
        self.sessions.lock().unwrap().values().filter(|s| s.login == login).count() as u64
    }

    /// Ends every session (edge shutdown); clients reconnect when it's back.
    pub async fn close_all(&self, reason: &str) {
        for s in self.all() {
            s.send(&Msg::Goodbye { reconnect: true, reason }).await;
            s.finish();
        }
    }

    /// Ends every session `which` picks; how many that was.
    pub async fn stop_where(&self, which: impl Fn(&Session) -> bool, reason: &str) -> usize {
        let list: Vec<_> = self.all().into_iter().filter(|s| which(s)).collect();
        for s in &list {
            self.stop(s, reason).await;
        }
        list.len()
    }

    /// Ends one session for good, with a reason the client shows.
    pub async fn stop(&self, sess: &Arc<Session>, reason: &str) {
        sess.send(&Msg::Goodbye { reconnect: false, reason }).await;
        sess.finish();
    }

    /// Lists `sess` under its label, unless someone other than `replacing`
    /// got there first.
    fn claim(&self, sess: Arc<Session>, replacing: Option<&Arc<Session>>) -> bool {
        let mut m = self.sessions.lock().unwrap();
        match (m.get(&sess.label), replacing) {
            (None, _) => {}
            (Some(cur), Some(old)) if Arc::ptr_eq(cur, old) => {}
            (Some(_), _) => return false,
        }
        m.insert(sess.label.clone(), sess);
        true
    }

    /// Unlists `sess`; true when it was still the one listed.
    fn remove(&self, sess: &Arc<Session>) -> bool {
        let mut m = self.sessions.lock().unwrap();
        if m.get(&sess.label).is_some_and(|cur| Arc::ptr_eq(cur, sess)) {
            m.remove(&sess.label);
            true
        } else {
            false
        }
    }
}

impl Session {
    /// Queues a message to the client.
    pub async fn send(&self, m: &Msg<'_>) {
        let _ = self.tx.send(enc(m)).await;
    }

    pub async fn send_frame(&self, frame: Vec<u8>) -> bool {
        self.tx.send(frame).await.is_ok()
    }

    /// Opens a stream for a visitor: registers it and tells the client.
    pub async fn open_stream(&self, remote: &str) -> (u32, Arc<VStream>) {
        let id = self.next_stream.fetch_add(1, Ordering::Relaxed);
        let st = Arc::new(VStream {
            to_visitor: Mutex::new(None),
            queued: AtomicU32::new(0),
            budget: Budget::new(WINDOW),
            gone: AtomicBool::new(false),
            wake: Notify::new(),
        });
        self.streams.lock().unwrap().insert(id, st.clone());
        let _ = self.tx.send(enc(&Msg::Open { stream: id, remote })).await;
        (id, st)
    }

    pub fn stream_count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    /// Counts one more connection from `ip`, unless it has `max` already.
    pub fn visitor_slot(self: &Arc<Self>, ip: std::net::IpAddr, max: u32) -> Option<IpSlot> {
        let mut m = self.by_ip.lock().unwrap();
        let n = m.entry(ip).or_insert(0);
        if max > 0 && *n >= max {
            return None;
        }
        *n += 1;
        Some(IpSlot { sess: self.clone(), ip })
    }

    pub fn drop_stream(&self, id: u32) {
        if let Some(st) = self.streams.lock().unwrap().remove(&id) {
            st.gone.store(true, Ordering::Relaxed);
            *st.to_visitor.lock().unwrap() = None;
            st.wake.notify_waiters();
        }
    }

    pub fn finish(&self) {
        if self.ended.swap(true, Ordering::Relaxed) {
            return;
        }
        for (_, st) in self.streams.lock().unwrap().drain() {
            st.gone.store(true, Ordering::Relaxed);
            *st.to_visitor.lock().unwrap() = None;
            st.wake.notify_waiters();
        }
        self.end.send_replace(true);
    }

    /// Resolves once the session has ended.
    pub async fn ended(&self) {
        let mut rx = self.end.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }
}

fn sanitize(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if matches!(c, '-' | '_' | ' ' | '.') && !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let mut out: String = out.trim_matches('-').chars().take(40).collect();
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// A label is a valid, reservable name: what `sanitize` would leave as is.
pub fn valid_label(name: &str) -> bool {
    !name.is_empty() && name.len() <= 40 && sanitize(name) == name
}

fn suffix() -> String {
    use rand::Rng;
    const ABC: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut r = rand::thread_rng();
    (0..4).map(|_| ABC[r.gen_range(0..ABC.len())] as char).collect()
}

/// Reads exactly one frame into `buf` (reused between calls).
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<()> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).await?;
    let total = proto::frame_len(&head).map_err(|e| std::io::Error::other(e.to_string()))?;
    buf.clear();
    buf.extend_from_slice(&head);
    buf.resize(total, 0);
    r.read_exact(&mut buf[4..]).await?;
    Ok(())
}

enum Admit {
    In { leaf: String, kick: Option<Arc<Session>> },
    Refuse(String),
}

/// Picks the tunnel's address and spots a takeover by the same computer.
fn admit(edge: &Edge, acct: &Account, device: &str, wanted: &str) -> Admit {
    let login = acct.login.as_str();
    let base = match sanitize(wanted) {
        s if s.is_empty() => "share".to_owned(),
        s => s,
    };
    let app = match (&edge.portal, &acct.user) {
        (Some(p), Some(u)) => p.db.app(u.id, &base).map(|a| a.paused),
        _ => edge.state.name_owner(&base).filter(|r| r.login == login).map(|_| false),
    };
    if app == Some(true) {
        return Admit::Refuse(format!("{base} is paused; resume it at https://{}", edge.cfg.portal.domain));
    }
    let reserved_by_me = app.is_some();
    // Names someone holds: in portal mode only this user's own count.
    let held = |leaf: &str| match (&edge.portal, &acct.user) {
        (Some(p), Some(u)) => p.db.app(u.id, leaf).is_some(),
        _ => edge.state.name_owner(leaf).is_some(),
    };
    let sessions = edge.reg.sessions.lock().unwrap();
    let mut sticky = edge.reg.sticky.lock().unwrap();
    let t = now_unix();
    sticky.retain(|_, (_, seen)| t.saturating_sub(*seen) < STICKY_SECS);

    // A reserved name is exact: NAME.domain, nobody else's.
    if reserved_by_me {
        return match sessions.get(&acct.label(&base)) {
            Some(live) if live.device == device => Admit::In { leaf: base, kick: Some(live.clone()) },
            Some(_) => Admit::Refuse("that name is already in use by another of your tunnels".into()),
            None => Admit::In { leaf: base, kick: None },
        };
    }
    // Otherwise the old address for this (login, device, name) when free,
    // else a fresh `name-xxxx`.
    let key = (login.to_owned(), device.to_owned(), base.clone());
    if let Some((leaf, _)) = sticky.get(&key).cloned() {
        match sessions.get(&acct.label(&leaf)) {
            Some(live) if live.device == device && live.login == login => {
                sticky.insert(key, (leaf.clone(), t));
                return Admit::In { leaf, kick: Some(live.clone()) };
            }
            Some(_) => {}
            None if !held(&leaf) => {
                sticky.insert(key, (leaf.clone(), t));
                return Admit::In { leaf, kick: None };
            }
            None => {}
        }
    }
    for _ in 0..64 {
        let leaf = format!("{base}-{}", suffix());
        if !sessions.contains_key(&acct.label(&leaf)) && !held(&leaf) {
            sticky.insert(key, (leaf.clone(), t));
            return Admit::In { leaf, kick: None };
        }
    }
    Admit::Refuse("no address is free for that name right now".into())
}

struct HelloInfo {
    token: String,
    device: String,
    name: String,
    target: String,
    client: String,
    machine: String,
    host: String,
    features: u32,
}

/// One visitor connection counted against its address; uncounted on drop.
pub struct IpSlot {
    sess: Arc<Session>,
    ip: std::net::IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.sess.by_ip.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// Runs one tunnel connection from the TLS handshake to the end.
pub async fn run_session<S>(stream: S, edge: Arc<Edge>, peer: std::net::SocketAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf = Vec::new();
    let refuse = |reason: &str| enc(&Msg::Refused(reason));

    // The first frame must be a Hello, promptly.
    if !matches!(tokio::time::timeout(Duration::from_secs(15), read_frame(&mut rd, &mut buf)).await, Ok(Ok(()))) {
        return;
    }
    let h = match proto::decode(&buf) {
        Ok(Msg::Hello(h)) if h.protocol == proto::PROTOCOL => HelloInfo {
            token: h.token.to_owned(),
            device: h.device.to_owned(),
            name: h.name.to_owned(),
            target: h.target.to_owned(),
            client: h.client.to_owned(),
            machine: h.machine.to_owned(),
            host: h.host.to_owned(),
            features: h.features,
        },
        Ok(Msg::Hello(_)) => {
            let _ = wr.write_all(&refuse("this edge speaks kiri-share protocol 1; update kiri")).await;
            return;
        }
        _ => return,
    };
    let Some(acct) = edge.account(&h.token) else {
        let _ = wr.write_all(&refuse("your sign-in is no longer valid; run `kiri share login`")).await;
        return;
    };

    // Account limits.
    let login = acct.login.clone();
    let lim = &acct.limits;
    let cap = lim.monthly_mb.saturating_mul(1024 * 1024);
    let used = edge.used_this_month(&acct);
    if cap > 0 && used >= cap {
        let _ = wr.write_all(&refuse("you've used this month's transfer allowance on this edge")).await;
        return;
    }

    let (leaf, kick) = match admit(&edge, &acct, &h.device, &h.name) {
        Admit::Refuse(reason) => {
            let _ = wr.write_all(&refuse(&reason)).await;
            return;
        }
        Admit::In { leaf, kick } => (leaf, kick),
    };
    let label = acct.label(&leaf);
    let open_now = edge.reg.count_for(&login) - u64::from(kick.is_some());
    if lim.tunnels > 0 && open_now >= lim.tunnels {
        let msg = format!("you have {open_now} tunnels open, the most this edge allows; stop one first");
        let _ = wr.write_all(&refuse(&msg)).await;
        return;
    }

    let url = format!("https://{label}.{}", edge.cfg.domain);
    // A bigger window only for clients that say they use it without lanes.
    let wanted = edge.cfg.limits.window_kb.saturating_mul(1024);
    let granted = if h.features & proto::FEATURE_WINDOW != 0 && wanted > 0 { wanted } else { proto::INITIAL_WINDOW };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let kind = if h.client.starts_with("Kiri") { "app" } else { "cli" };
    let sess = Arc::new(Session {
        label: label.clone(),
        leaf,
        user: acct.user.as_ref().map(|u| u.id),
        url: url.clone(),
        login: login.clone(),
        device: h.device,
        machine: h.machine,
        host: h.host,
        client: h.client,
        target: h.target,
        kind: kind.to_owned(),
        started: now_unix(),
        tx,
        streams: Mutex::new(HashMap::new()),
        next_stream: AtomicU32::new(1),
        bytes: AtomicU64::new(0),
        up: Bucket::new(lim.rate),
        down: Bucket::new(lim.rate),
        window: granted,
        by_ip: Mutex::new(HashMap::new()),
        last_rx: AtomicU64::new(now_unix()),
        ended: AtomicBool::new(false),
        end: watch::channel(false).0,
    });
    if !edge.reg.claim(sess.clone(), kick.as_ref()) {
        let _ = wr.write_all(&refuse("that name is already in use by another of your tunnels")).await;
        return;
    }
    if let Some(old) = kick {
        edge.reg.stop(&old, "replaced by a newer share of this name from your computer").await;
    }

    // Portal: an admin or the owner may have acted between the check above and
    // the listing; whatever they stopped must not slip through.
    if let (Some(p), Some(u)) = (&edge.portal, &acct.user) {
        let paused = p.db.app(u.id, &sess.leaf).is_some_and(|a| a.paused);
        if paused || edge.account(&h.token).is_none() {
            let _ = wr.write_all(&refuse("this share was stopped in the portal")).await;
            cleanup(&edge, &sess);
            return;
        }
        p.db.device_seen(&h.token, &sess.host);
        p.db.app_live(u.id, &sess.leaf, &sess.target, &sess.host);
    }

    // per-tunnel DNS: the record must exist before the address is handed out.
    let mut dns_note = None;
    if let Some(dns) = &edge.dns {
        match tokio::time::timeout(Duration::from_secs(20), dns.tunnel_up(&label)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => dns_note = Some(format!("the DNS record for this address could not be created: {e}")),
            Err(_) => dns_note = Some("the DNS record for this address is still being created".to_owned()),
        }
    }

    let welcome = enc(&Msg::Welcome(proto::Welcome {
        url: &url,
        rate: lim.rate,
        remaining: if cap > 0 { cap - used } else { u64::MAX },
        warning: false,
        domains: "",
        lanes: 0,
        lane_key: "",
        window: if granted == proto::INITIAL_WINDOW { 0 } else { granted },
    }));
    if wr.write_all(&welcome).await.is_err() {
        cleanup(&edge, &sess);
        return;
    }
    if let Some(n) = dns_note {
        tracing::warn!("{url}: {n}");
        let _ = wr.write_all(&enc(&Msg::Notice(&n))).await;
    }
    tracing::info!("{url} live for {login} ({peer}, {})", sess.target);

    // Writer: queued frames, a ping every 30 s, usage every 5 s.
    let (w_sess, w_edge, w_acct) = (sess.clone(), edge.clone(), acct.clone());
    let writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(Duration::from_secs(30));
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut usage = tokio::time::interval(Duration::from_secs(5));
        let mut n = 0u64;
        loop {
            tokio::select! {
                f = rx.recv() => match f {
                    Some(f) => if wr.write_all(&f).await.is_err() { break },
                    None => break,
                },
                _ = ping.tick() => {
                    if now_unix().saturating_sub(w_sess.last_rx.load(Ordering::Relaxed)) > DEAD_AFTER.as_secs() {
                        break;
                    }
                    n += 1;
                    if wr.write_all(&enc(&Msg::Ping(n))).await.is_err() { break }
                }
                _ = usage.tick() => {
                    w_edge.add_usage(&w_sess);
                    if cap > 0 && w_edge.used_this_month(&w_acct) >= cap {
                        let _ = wr.write_all(&enc(&Msg::Goodbye {
                            reconnect: false,
                            reason: "you've used this month's transfer allowance on this edge",
                        })).await;
                        w_sess.finish();
                        break;
                    }
                }
                _ = w_sess.ended() => {
                    // Send what's queued (the goodbye), then stop.
                    while let Ok(f) = rx.try_recv() {
                        if wr.write_all(&f).await.is_err() { break }
                    }
                    break;
                }
            }
        }
        let _ = wr.shutdown().await;
    });

    // Reader: the client's frames, dispatched to visitor streams.
    loop {
        let r = tokio::select! {
            r = tokio::time::timeout(DEAD_AFTER, read_frame(&mut rd, &mut buf)) => r,
            _ = sess.ended() => break,
        };
        if !matches!(r, Ok(Ok(()))) {
            break;
        }
        sess.last_rx.store(now_unix(), Ordering::Relaxed);
        let Ok(msg) = proto::decode(&buf) else { break };
        match msg {
            Msg::Data { stream, data } => match queue(&edge, &sess, stream, data) {
                Queue::Ok => {}
                Queue::Unknown => sess.send(&Msg::Reset { stream }).await,
                Queue::Drop => {
                    sess.send(&Msg::Reset { stream }).await;
                    sess.drop_stream(stream);
                }
            },
            Msg::Window { stream, credit } => {
                if let Some(st) = sess.streams.lock().unwrap().get(&stream) {
                    st.budget.add(credit);
                }
            }
            // The client sends no more on this stream; the visitor side
            // drains and closes, the other direction stays open.
            Msg::Close { stream } => {
                if let Some(st) = sess.streams.lock().unwrap().get(&stream) {
                    *st.to_visitor.lock().unwrap() = None;
                }
            }
            Msg::Reset { stream } => sess.drop_stream(stream),
            Msg::Ping(v) => sess.send(&Msg::Pong(v)).await,
            Msg::Pong(_) => {}
            Msg::Goodbye { .. } => break,
            // No lanes are granted and no challenge is sent, so none of these
            // belong on this connection.
            Msg::Join { .. } | Msg::Chunk { .. } | Msg::Attest { .. } | Msg::Hello(_) => break,
            _ => {}
        }
    }

    sess.finish();
    let _ = writer.await;
    cleanup(&edge, &sess);
    tracing::info!("{url} ended");
}

enum Queue {
    Ok,
    /// No such stream, or the client already closed it.
    Unknown,
    /// The stream has to go: its visitor left, or it is over a limit.
    Drop,
}

/// Hands client bytes to a visitor without waiting for it.
fn queue(edge: &Edge, sess: &Session, stream: u32, data: &[u8]) -> Queue {
    let Some(st) = sess.streams.lock().unwrap().get(&stream).cloned() else { return Queue::Unknown };
    let n = data.len();
    let to = st.to_visitor.lock().unwrap();
    let Some(tx) = to.as_ref() else { return Queue::Unknown };
    // The client may be ahead by its window (plus a frame, for rounding).
    if st.queued.load(Ordering::Relaxed) as usize + n > sess.window as usize + proto::MAX_CHUNK {
        tracing::warn!("{}: the client sent past its window; resetting that connection", sess.url);
        return Queue::Drop;
    }
    let cap = edge.cfg.limits.buffer_mb.saturating_mul(1024 * 1024);
    if cap > 0 && edge.reg.buffered.load(Ordering::Relaxed) + n as u64 > cap {
        let t = now_unix();
        if edge.reg.warned.swap(t, Ordering::Relaxed) != t {
            tracing::warn!("{} MB are waiting for slow visitors (limits.buffer_mb); resetting connections that would add more", edge.cfg.limits.buffer_mb);
        }
        return Queue::Drop;
    }
    st.queued.fetch_add(n as u32, Ordering::Relaxed);
    edge.reg.buffered.fetch_add(n as u64, Ordering::Relaxed);
    let item = Queued { data: data.to_vec(), st: st.clone(), reg: edge.reg.clone() };
    // A failed send drops the item, which uncounts it.
    if tx.send(item).is_err() {
        return Queue::Drop;
    }
    sess.bytes.fetch_add(n as u64, Ordering::Relaxed);
    Queue::Ok
}

fn cleanup(edge: &Arc<Edge>, sess: &Arc<Session>) {
    sess.finish();
    edge.add_usage(sess);
    if edge.reg.remove(sess) {
        if let (Some(p), Some(u)) = (&edge.portal, sess.user) {
            p.db.app_live(u, &sess.leaf, &sess.target, &sess.host);
        }
        if let Some(dns) = &edge.dns {
            dns.tunnel_down(&sess.label);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_sanitize() {
        assert_eq!(sanitize("My App_2"), "my-app-2");
        assert_eq!(sanitize("---"), "");
        assert_eq!(sanitize("Web"), "web");
        assert!(valid_label("demo"));
        assert!(!valid_label("Demo"));
        assert!(!valid_label(""));
        assert!(!valid_label("a.b"));
    }
}
