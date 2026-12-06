//! Persistent state, one JSON file (`state.json`) in the state directory:
//! accounts, sign-in tokens (stored only as SHA-256 hashes), one-time invite
//! codes (hashed too), reserved names, and monthly traffic per account.
//!
//! Changes that matter (sign-ins, names, invites) are written at once;
//! traffic counters are written every 30 seconds and on shutdown. Every
//! write goes through a temporary file and a rename.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Default, Serialize, Deserialize)]
struct Data {
    #[serde(default)]
    accounts: BTreeMap<String, AccountRec>,
    /// sha256(token) -> token record.
    #[serde(default)]
    tokens: BTreeMap<String, TokenRec>,
    /// sha256(code) -> invite.
    #[serde(default)]
    invites: BTreeMap<String, InviteRec>,
    #[serde(default)]
    names: BTreeMap<String, NameRec>,
    /// login -> "YYYY-MM" -> bytes.
    #[serde(default)]
    usage: BTreeMap<String, BTreeMap<String, u64>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRec {
    pub created: u64,
    /// "github" or "invite": how it first signed in.
    pub via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRec {
    pub login: String,
    pub device: String,
    pub created: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteRec {
    pub login: String,
    pub expires: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NameRec {
    pub login: String,
    pub created: u64,
}

pub struct State {
    path: PathBuf,
    data: Mutex<Data>,
    dirty: AtomicBool,
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Unix seconds as an RFC 3339 UTC timestamp, e.g. `2026-12-03T10:00:00Z`.
/// Days-to-civil conversion from Howard Hinnant's public-domain algorithm.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// The month a moment falls in, as `YYYY-MM` (UTC).
pub fn month_of(secs: u64) -> String {
    rfc3339(secs)[..7].to_owned()
}

pub fn hash(secret: &str) -> String {
    hex(&Sha256::digest(secret.as_bytes()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn random_token(prefix: &str, bytes: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}{}", hex(&b))
}

/// What `users` reports per account.
#[derive(Debug, Clone, Serialize)]
pub struct UserSummary {
    pub login: String,
    pub via: String,
    pub created: String,
    pub devices: usize,
    pub names: Vec<String>,
    pub used_this_month: u64,
}

impl State {
    /// Loads `state.json` from `dir`, or starts empty.
    pub fn load(dir: &std::path::Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("state.json");
        let data = match std::fs::read(&path) {
            Ok(raw) => serde_json::from_slice(&raw).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e),
        };
        Ok(State { path, data: Mutex::new(data), dirty: AtomicBool::new(false) })
    }

    fn save_locked(&self, data: &Data) {
        let raw = match serde_json::to_vec_pretty(data) {
            Ok(r) => r,
            Err(e) => return tracing::error!("state: {e}"),
        };
        match crate::acme::write_atomic(&self.path, &raw, true) {
            Ok(()) => self.dirty.store(false, Ordering::Relaxed),
            Err(e) => tracing::error!("state: could not save {}: {e}", self.path.display()),
        }
    }

    /// Writes the file if counters changed since the last write.
    pub fn flush(&self) {
        if self.dirty.load(Ordering::Relaxed) {
            let d = self.data.lock().unwrap();
            self.save_locked(&d);
        }
    }

    // ---------------------------------------------------------- sign-in

    /// Creates a one-time invite code for `login`, valid `hours`.
    pub fn create_invite(&self, login: &str, hours: u64) -> (String, u64) {
        let code = random_token("", 12);
        let expires = now_unix() + hours * 3600;
        let mut d = self.data.lock().unwrap();
        let t = now_unix();
        d.invites.retain(|_, i| i.expires > t);
        d.invites.insert(hash(&code), InviteRec { login: login.to_owned(), expires });
        self.save_locked(&d);
        (code, expires)
    }

    /// Uses up an invite code for `login`. True when it was valid.
    pub fn take_invite(&self, login: &str, code: &str) -> bool {
        let mut d = self.data.lock().unwrap();
        let key = hash(code);
        let ok = d.invites.get(&key).is_some_and(|i| i.login == login && i.expires > now_unix());
        if ok {
            d.invites.remove(&key);
            self.save_locked(&d);
        }
        ok
    }

    /// Signs `login` in on `device`: creates the account on first sign-in
    /// and returns a fresh token (only its hash is kept).
    pub fn sign_in(&self, login: &str, device: &str, via: &str) -> String {
        let token = random_token("ks_", 24);
        let mut d = self.data.lock().unwrap();
        d.accounts.entry(login.to_owned()).or_insert(AccountRec { created: now_unix(), via: via.to_owned() });
        // One token per device: signing in again replaces the old one.
        d.tokens.retain(|_, t| !(t.login == login && t.device == device && !device.is_empty()));
        d.tokens.insert(hash(&token), TokenRec { login: login.to_owned(), device: device.to_owned(), created: now_unix() });
        self.save_locked(&d);
        token
    }

    /// The account a Bearer token signs for.
    pub fn login_for(&self, token: &str) -> Option<String> {
        self.data.lock().unwrap().tokens.get(&hash(token)).map(|t| t.login.clone())
    }

    /// Signs `login` out everywhere. False when there was no such account.
    pub fn revoke(&self, login: &str) -> bool {
        let mut d = self.data.lock().unwrap();
        let before = d.tokens.len();
        d.tokens.retain(|_, t| t.login != login);
        d.invites.retain(|_, i| i.login != login);
        let existed = d.accounts.contains_key(login) || before != d.tokens.len();
        self.save_locked(&d);
        existed
    }

    pub fn users(&self) -> Vec<UserSummary> {
        let d = self.data.lock().unwrap();
        let month = month_of(now_unix());
        d.accounts
            .iter()
            .map(|(login, a)| UserSummary {
                login: login.clone(),
                via: a.via.clone(),
                created: rfc3339(a.created),
                devices: d.tokens.values().filter(|t| &t.login == login).count(),
                names: d.names.iter().filter(|(_, n)| &n.login == login).map(|(k, _)| k.clone()).collect(),
                used_this_month: d.usage.get(login).and_then(|m| m.get(&month)).copied().unwrap_or(0),
            })
            .collect()
    }

    // ---------------------------------------------------------- names

    pub fn name_owner(&self, name: &str) -> Option<NameRec> {
        self.data.lock().unwrap().names.get(name).cloned()
    }

    pub fn names_of(&self, login: &str) -> Vec<(String, NameRec)> {
        let d = self.data.lock().unwrap();
        let mut v: Vec<_> = d.names.iter().filter(|(_, r)| r.login == login).map(|(n, r)| (n.clone(), r.clone())).collect();
        v.sort_by_key(|(_, r)| r.created);
        v
    }

    /// Reserves `name` for `login`. Err(true): someone else has it;
    /// Err(false): `login` already holds `limit` names.
    pub fn reserve(&self, name: &str, login: &str, limit: u64) -> Result<NameRec, bool> {
        let mut d = self.data.lock().unwrap();
        if let Some(r) = d.names.get(name) {
            return if r.login == login { Ok(r.clone()) } else { Err(true) };
        }
        if limit > 0 && d.names.values().filter(|r| r.login == login).count() as u64 >= limit {
            return Err(false);
        }
        let rec = NameRec { login: login.to_owned(), created: now_unix() };
        d.names.insert(name.to_owned(), rec.clone());
        self.save_locked(&d);
        Ok(rec)
    }

    pub fn release(&self, name: &str, login: &str) -> bool {
        let mut d = self.data.lock().unwrap();
        if d.names.get(name).is_some_and(|r| r.login == login) {
            d.names.remove(name);
            self.save_locked(&d);
            true
        } else {
            false
        }
    }

    // ---------------------------------------------------------- traffic

    /// Adds relayed bytes to this month's counter (written by `flush`).
    pub fn add_usage(&self, login: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let month = month_of(now_unix());
        let mut d = self.data.lock().unwrap();
        *d.usage.entry(login.to_owned()).or_default().entry(month).or_default() += bytes;
        self.dirty.store(true, Ordering::Relaxed);
    }

    pub fn used_this_month(&self, login: &str) -> u64 {
        let month = month_of(now_unix());
        self.data.lock().unwrap().usage.get(login).and_then(|m| m.get(&month)).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("share-edge-state-{}-{}", std::process::id(), rand::random::<u32>()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(month_of(1_767_225_599), "2025-12");
    }

    #[test]
    fn invites_work_once_and_only_for_their_login() {
        let st = State::load(&tmp()).unwrap();
        let (code, _) = st.create_invite("johndoe", 1);
        assert!(!st.take_invite("mallory", &code));
        assert!(st.take_invite("johndoe", &code));
        assert!(!st.take_invite("johndoe", &code), "used up");
    }

    #[test]
    fn tokens_are_stored_hashed_and_survive_reload() {
        let dir = tmp();
        let st = State::load(&dir).unwrap();
        let t = st.sign_in("johndoe", "dev1", "invite");
        assert_eq!(st.login_for(&t).as_deref(), Some("johndoe"));
        let raw = std::fs::read_to_string(dir.join("state.json")).unwrap();
        assert!(!raw.contains(&t), "plain token must not be on disk");
        let st2 = State::load(&dir).unwrap();
        assert_eq!(st2.login_for(&t).as_deref(), Some("johndoe"));
        // Same device signing in again replaces its token.
        let t2 = st2.sign_in("johndoe", "dev1", "invite");
        assert!(st2.login_for(&t).is_none());
        assert!(st2.login_for(&t2).is_some());
        assert!(st2.revoke("johndoe"));
        assert!(st2.login_for(&t2).is_none());
    }

    #[test]
    fn name_limits() {
        let st = State::load(&tmp()).unwrap();
        assert!(st.reserve("a", "johndoe", 1).is_ok());
        assert!(st.reserve("a", "johndoe", 1).is_ok(), "own name again is fine");
        assert!(!st.reserve("b", "johndoe", 1).unwrap_err(), "limit reached");
        assert!(st.reserve("a", "eve", 0).unwrap_err(), "taken");
        assert!(st.release("a", "johndoe"));
        assert!(st.reserve("b", "johndoe", 1).is_ok());
    }
}
