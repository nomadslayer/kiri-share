//! The portal's database: one SQLite file, `portal.db`, in the state
//! directory. Users, their browser sessions, connected computers, apps,
//! one-time links and monthly traffic.
//!
//! Secrets (session ids, device tokens, links) are stored only as SHA-256
//! hashes, passwords only as Argon2id hashes.

use crate::state::{hash, month_of, now_unix};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// 0 means no limit, for every one.
    pub tunnels: u64,
    pub names: u64,
    pub rate: u32,
    pub monthly_mb: u64,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub username: String,
    /// The fixed part of this user's app addresses: `<app>.<code>.<domain>`.
    pub code: String,
    pub admin: bool,
    /// Until the invite link is used there is no password to sign in with.
    pub has_password: bool,
    pub suspended: bool,
    pub created: u64,
    pub limits: Limits,
    /// "" while waiting, "ready", or why the last attempt failed.
    pub cert: String,
}

#[derive(Debug, Clone)]
pub struct App {
    pub name: String,
    pub paused: bool,
    pub created: u64,
    pub last_live: u64,
    /// What it pointed at, and on which computer, when last live.
    pub target: String,
    pub host: String,
}

#[derive(Debug, Clone)]
pub struct Device {
    pub id: i64,
    pub device: String,
    pub host: String,
    pub created: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user: User,
    pub csrf: String,
}

pub struct Db {
    conn: Mutex<Connection>,
    /// (user, app) -> bytes not written yet; see `flush_usage`.
    usage: Mutex<HashMap<(i64, String), u64>>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  code TEXT NOT NULL UNIQUE, pw TEXT, admin INTEGER NOT NULL DEFAULT 0, suspended INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL, tunnels INTEGER NOT NULL, names INTEGER NOT NULL, rate INTEGER NOT NULL, monthly_mb INTEGER NOT NULL,
  cert TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions (
  hash TEXT PRIMARY KEY, user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS links (
  hash TEXT PRIMARY KEY, user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device TEXT NOT NULL, host TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS apps (
  user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, paused INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL, last_live INTEGER NOT NULL DEFAULT 0, target TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (user, name));
CREATE TABLE IF NOT EXISTS usage (
  user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, app TEXT NOT NULL, month TEXT NOT NULL, bytes INTEGER NOT NULL,
  PRIMARY KEY (user, app, month));
";

const USER_COLS: &str = "u.id,u.email,u.username,u.code,u.admin,u.pw IS NOT NULL,u.suspended,u.created,u.tunnels,u.names,u.rate,u.monthly_mb,u.cert";

fn user_row(r: &Row<'_>) -> rusqlite::Result<User> {
    let n = |i: usize| r.get::<_, i64>(i).map(|v| v.max(0) as u64);
    Ok(User {
        id: r.get(0)?,
        email: r.get(1)?,
        username: r.get(2)?,
        code: r.get(3)?,
        admin: r.get(4)?,
        has_password: r.get(5)?,
        suspended: r.get(6)?,
        created: n(7)?,
        limits: Limits { tunnels: n(8)?, names: n(9)?, rate: n(10)?.min(u64::from(u32::MAX)) as u32, monthly_mb: n(11)? },
        cert: r.get(12)?,
    })
}

fn app_row(r: &Row<'_>) -> rusqlite::Result<App> {
    Ok(App {
        name: r.get(0)?,
        paused: r.get(1)?,
        created: r.get::<_, i64>(2)? as u64,
        last_live: r.get::<_, i64>(3)? as u64,
        target: r.get(4)?,
        host: r.get(5)?,
    })
}

fn io_err(e: rusqlite::Error) -> io::Error {
    io::Error::other(format!("portal.db: {e}"))
}

fn random(bytes: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    crate::state::hex(&b)
}

/// Twelve lowercase letters and digits, starting with a letter.
fn new_code() -> String {
    use rand::Rng;
    const ABC: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut r = rand::thread_rng();
    (0..12).map(|i| ABC[r.gen_range(0..if i == 0 { 26 } else { ABC.len() })] as char).collect()
}

/// Why a write that people can trigger was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Taken(&'static str),
    Full,
    Other(String),
}

impl Db {
    pub fn open(path: &Path) -> io::Result<Db> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path).map_err(io_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=3000;").map_err(io_err)?;
        conn.execute_batch(SCHEMA).map_err(io_err)?;
        Ok(Db { conn: Mutex::new(conn), usage: Mutex::new(HashMap::new()) })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let r = f(&self.conn.lock().unwrap());
        if let Err(e) = &r {
            if !matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                tracing::error!("portal.db: {e}");
            }
        }
        r
    }

    // ------------------------------------------------------------ users

    pub fn create_user(&self, email: &str, username: &str, admin: bool, l: &Limits) -> Result<User, Refused> {
        for _ in 0..5 {
            let code = new_code();
            let r = {
                let c = self.conn.lock().unwrap();
                c.execute(
                    "INSERT INTO users (email,username,code,admin,created,tunnels,names,rate,monthly_mb) VALUES (?,?,?,?,?,?,?,?,?)",
                    params![email, username, code, admin, now_unix() as i64, l.tunnels as i64, l.names as i64, i64::from(l.rate), l.monthly_mb as i64],
                )
                .map(|_| c.last_insert_rowid())
            };
            match r {
                Ok(id) => return self.user(id).ok_or_else(|| Refused::Other("the new user vanished".into())),
                Err(e) if e.to_string().contains("users.email") => return Err(Refused::Taken("email")),
                Err(e) if e.to_string().contains("users.username") => return Err(Refused::Taken("username")),
                Err(e) if e.to_string().contains("users.code") => continue,
                Err(e) => return Err(Refused::Other(e.to_string())),
            }
        }
        Err(Refused::Other("no free code".into()))
    }

    fn one_user(&self, cond: &str, p: impl rusqlite::Params) -> Option<User> {
        self.with(|c| c.query_row(&format!("SELECT {USER_COLS} FROM users u WHERE {cond}"), p, user_row).optional()).ok().flatten()
    }

    pub fn user(&self, id: i64) -> Option<User> {
        self.one_user("u.id=?", [id])
    }

    pub fn user_by_email(&self, email: &str) -> Option<User> {
        self.one_user("u.email=?", [email])
    }

    pub fn user_by_code(&self, code: &str) -> Option<User> {
        self.one_user("u.code=?", [code])
    }

    pub fn users(&self) -> Vec<User> {
        self.with(|c| c.prepare(&format!("SELECT {USER_COLS} FROM users u ORDER BY u.username"))?.query_map([], user_row)?.collect())
            .unwrap_or_default()
    }

    pub fn password_hash(&self, id: i64) -> Option<String> {
        self.with(|c| c.query_row("SELECT pw FROM users WHERE id=?", [id], |r| r.get::<_, Option<String>>(0)).optional()).ok().flatten().flatten()
    }

    /// Sets the password, and signs the user's browsers out and voids their
    /// links, except the session `keep` (a hash).
    pub fn set_password(&self, id: i64, pw: &str, keep: &str) -> bool {
        self.with(|c| {
            c.execute("UPDATE users SET pw=? WHERE id=?", params![pw, id])?;
            c.execute("DELETE FROM sessions WHERE user=? AND hash<>?", params![id, keep])?;
            c.execute("DELETE FROM links WHERE user=?", [id])
        })
        .is_ok()
    }

    pub fn set_suspended(&self, id: i64, on: bool) -> bool {
        self.with(|c| {
            c.execute("UPDATE users SET suspended=? WHERE id=?", params![on, id])?;
            if on {
                c.execute("DELETE FROM sessions WHERE user=?", [id])?;
                c.execute("DELETE FROM links WHERE user=?", [id])?;
            }
            Ok(())
        })
        .is_ok()
    }

    pub fn set_limits(&self, id: i64, l: &Limits) -> bool {
        self.with(|c| {
            c.execute(
                "UPDATE users SET tunnels=?,names=?,rate=?,monthly_mb=? WHERE id=?",
                params![l.tunnels as i64, l.names as i64, i64::from(l.rate), l.monthly_mb as i64, id],
            )
        })
        .is_ok()
    }

    pub fn set_cert(&self, id: i64, state: &str) {
        let _ = self.with(|c| c.execute("UPDATE users SET cert=? WHERE id=?", params![state, id]));
    }

    pub fn set_admin(&self, id: i64, on: bool) {
        let _ = self.with(|c| c.execute("UPDATE users SET admin=? WHERE id=?", params![on, id]));
    }

    pub fn delete_user(&self, id: i64) -> bool {
        self.usage.lock().unwrap().retain(|(u, _), _| *u != id);
        self.with(|c| c.execute("DELETE FROM users WHERE id=?", [id])).is_ok_and(|n| n > 0)
    }

    // ------------------------------------------------- one-time links

    /// A new link for `id` (invite or reset); older ones stop working.
    pub fn new_link(&self, id: i64, hours: u64) -> Option<String> {
        let token = random(24);
        self.with(|c| {
            c.execute("DELETE FROM links WHERE user=? OR expires<?", params![id, now_unix() as i64])?;
            c.execute("INSERT INTO links (hash,user,expires) VALUES (?,?,?)", params![hash(&token), id, (now_unix() + hours * 3600) as i64])
        })
        .ok()
        .map(|_| token)
    }

    pub fn link_user(&self, token: &str) -> Option<User> {
        self.one_user("NOT u.suspended AND u.id=(SELECT user FROM links WHERE hash=? AND expires>?)", params![hash(token), now_unix() as i64])
    }

    // --------------------------------------------------- browser sessions

    pub fn new_session(&self, id: i64, hours: u64) -> Option<String> {
        let sid = random(24);
        self.with(|c| {
            c.execute("DELETE FROM sessions WHERE expires<?", [now_unix() as i64])?;
            c.execute(
                "INSERT INTO sessions (hash,user,csrf,expires) VALUES (?,?,?,?)",
                params![hash(&sid), id, random(16), (now_unix() + hours * 3600) as i64],
            )
        })
        .ok()
        .map(|_| sid)
    }

    pub fn session(&self, sid: &str) -> Option<Session> {
        self.with(|c| {
            c.query_row(
                &format!("SELECT {USER_COLS},s.csrf FROM users u JOIN sessions s ON s.user=u.id WHERE s.hash=? AND s.expires>? AND NOT u.suspended"),
                params![hash(sid), now_unix() as i64],
                |r| Ok(Session { user: user_row(r)?, csrf: r.get(13)? }),
            )
            .optional()
        })
        .ok()
        .flatten()
    }

    pub fn end_session(&self, sid: &str) {
        let _ = self.with(|c| c.execute("DELETE FROM sessions WHERE hash=?", [hash(sid)]));
    }

    // ---------------------------------------------------------- computers

    /// Signs a computer in: a fresh token, replacing that computer's old one.
    pub fn add_device(&self, id: i64, device: &str) -> Option<String> {
        let token = format!("ks_{}", random(24));
        let t = now_unix() as i64;
        self.with(|c| {
            if !device.is_empty() {
                c.execute("DELETE FROM devices WHERE user=? AND device=?", params![id, device])?;
            }
            c.execute("INSERT INTO devices (hash,user,device,created,last_seen) VALUES (?,?,?,?,?)", params![hash(&token), id, device, t, t])
        })
        .ok()
        .map(|_| token)
    }

    /// The (not suspended) user a computer's token signs for.
    pub fn user_for_token(&self, token: &str) -> Option<User> {
        self.one_user("NOT u.suspended AND u.id=(SELECT user FROM devices WHERE hash=?)", [hash(token)])
    }

    pub fn device_seen(&self, token: &str, host: &str) {
        let _ = self.with(|c| c.execute("UPDATE devices SET host=?,last_seen=? WHERE hash=?", params![host, now_unix() as i64, hash(token)]));
    }

    pub fn devices(&self, id: i64) -> Vec<Device> {
        self.with(|c| {
            c.prepare("SELECT id,device,host,created,last_seen FROM devices WHERE user=? ORDER BY last_seen DESC")?
                .query_map([id], |r| {
                    Ok(Device { id: r.get(0)?, device: r.get(1)?, host: r.get(2)?, created: r.get::<_, i64>(3)? as u64, last_seen: r.get::<_, i64>(4)? as u64 })
                })?
                .collect()
        })
        .unwrap_or_default()
    }

    /// Disconnects one of `user`'s computers; its device id, if it was theirs.
    pub fn remove_device(&self, user: i64, device_row: i64) -> Option<String> {
        self.with(|c| c.query_row("DELETE FROM devices WHERE id=? AND user=? RETURNING device", params![device_row, user], |r| r.get(0)).optional())
            .ok()
            .flatten()
    }

    pub fn remove_devices(&self, user: i64) {
        let _ = self.with(|c| c.execute("DELETE FROM devices WHERE user=?", [user]));
    }

    // --------------------------------------------------------------- apps

    pub fn add_app(&self, user: i64, name: &str, limit: u64) -> Result<App, Refused> {
        if let Some(a) = self.app(user, name) {
            return Ok(a);
        }
        let n = self
            .with(|c| {
                c.execute(
                    "INSERT INTO apps (user,name,created) SELECT ?1,?2,?3 WHERE ?4=0 OR (SELECT COUNT(*) FROM apps WHERE user=?1)<?4",
                    params![user, name, now_unix() as i64, limit as i64],
                )
            })
            .map_err(|e| Refused::Other(e.to_string()))?;
        if n == 0 {
            return Err(Refused::Full);
        }
        self.app(user, name).ok_or_else(|| Refused::Other("the new app vanished".into()))
    }

    pub fn app(&self, user: i64, name: &str) -> Option<App> {
        self.with(|c| c.query_row("SELECT name,paused,created,last_live,target,host FROM apps WHERE user=? AND name=?", params![user, name], app_row).optional())
            .ok()
            .flatten()
    }

    pub fn apps(&self, user: i64) -> Vec<App> {
        self.with(|c| c.prepare("SELECT name,paused,created,last_live,target,host FROM apps WHERE user=? ORDER BY name")?.query_map([user], app_row)?.collect())
            .unwrap_or_default()
    }

    pub fn set_paused(&self, user: i64, name: &str, on: bool) -> bool {
        self.with(|c| c.execute("UPDATE apps SET paused=? WHERE user=? AND name=?", params![on, user, name])).is_ok_and(|n| n > 0)
    }

    pub fn app_live(&self, user: i64, name: &str, target: &str, host: &str) {
        let _ = self.with(|c| {
            c.execute("UPDATE apps SET last_live=?,target=?,host=? WHERE user=? AND name=?", params![now_unix() as i64, target, host, user, name])
        });
    }

    pub fn delete_app(&self, user: i64, name: &str) -> bool {
        self.with(|c| c.execute("DELETE FROM apps WHERE user=? AND name=?", params![user, name])).is_ok_and(|n| n > 0)
    }

    // ------------------------------------------------------------ traffic

    /// Adds relayed bytes; `flush_usage` writes them.
    pub fn add_usage(&self, user: i64, app: &str, bytes: u64) {
        if bytes > 0 {
            *self.usage.lock().unwrap().entry((user, app.to_owned())).or_default() += bytes;
        }
    }

    pub fn flush_usage(&self) {
        let pending = std::mem::take(&mut *self.usage.lock().unwrap());
        if pending.is_empty() {
            return;
        }
        let month = month_of(now_unix());
        let _ = self.with(|c| {
            c.execute_batch("BEGIN")?;
            for ((user, app), n) in &pending {
                // A user deleted meanwhile has nothing left to count for.
                c.execute(
                    "INSERT INTO usage (user,app,month,bytes) SELECT ?1,?2,?3,?4 WHERE EXISTS (SELECT 1 FROM users WHERE id=?1)
                     ON CONFLICT(user,app,month) DO UPDATE SET bytes=bytes+?4",
                    params![user, app, month, *n as i64],
                )?;
            }
            c.execute_batch("COMMIT")
        })
        .map_err(|_| self.with(|c| c.execute_batch("ROLLBACK")));
    }

    /// This month's bytes per app, and unwritten ones included.
    pub fn usage_by_app(&self, user: i64) -> HashMap<String, u64> {
        let month = month_of(now_unix());
        let mut m: HashMap<String, u64> = self
            .with(|c| {
                c.prepare("SELECT app,bytes FROM usage WHERE user=? AND month=?")?
                    .query_map(params![user, month], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))?
                    .collect()
            })
            .unwrap_or_default();
        for ((u, app), n) in self.usage.lock().unwrap().iter() {
            if *u == user {
                *m.entry(app.clone()).or_default() += n;
            }
        }
        m
    }

    pub fn used_this_month(&self, user: i64) -> u64 {
        self.usage_by_app(user).values().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits { tunnels: 0, names: 2, rate: 0, monthly_mb: 0 };

    fn db() -> Db {
        Db::open(&std::env::temp_dir().join(format!("share-edge-db-{}-{:x}/portal.db", std::process::id(), rand::random::<u64>()))).unwrap()
    }

    #[test]
    fn codes_look_right() {
        for _ in 0..200 {
            let c = new_code();
            assert_eq!(c.len(), 12);
            assert!(c.as_bytes()[0].is_ascii_lowercase());
            assert!(c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        }
    }

    #[test]
    fn users_are_unique_and_links_work_once() {
        let d = db();
        let u = d.create_user("johndoe@example.com", "johndoe", false, &L).unwrap();
        assert!(!u.has_password && !u.admin);
        assert_eq!(d.create_user("JOHNDOE@example.com", "johndoe2", false, &L).unwrap_err(), Refused::Taken("email"));
        assert_eq!(d.create_user("b@example.com", "Johndoe", false, &L).unwrap_err(), Refused::Taken("username"));

        let first = d.new_link(u.id, 1).unwrap();
        let second = d.new_link(u.id, 1).unwrap();
        assert!(d.link_user(&first).is_none(), "a newer link voids the older");
        assert_eq!(d.link_user(&second).unwrap().id, u.id);
        assert!(d.set_password(u.id, "hash", ""));
        assert!(d.link_user(&second).is_none(), "used up");
        let gone = d.new_link(u.id, 0).unwrap();
        assert!(d.link_user(&gone).is_none(), "expired");
    }

    #[test]
    fn sessions_devices_and_suspension() {
        let d = db();
        let u = d.create_user("a@example.com", "a", false, &L).unwrap();
        let sid = d.new_session(u.id, 1).unwrap();
        let other = d.new_session(u.id, 1).unwrap();
        assert_eq!(d.session(&sid).unwrap().user.id, u.id);
        d.set_password(u.id, "h", &hash(&sid));
        assert!(d.session(&sid).is_some() && d.session(&other).is_none(), "a new password signs other browsers out");

        let t1 = d.add_device(u.id, "dev1").unwrap();
        let t2 = d.add_device(u.id, "dev1").unwrap();
        assert!(d.user_for_token(&t1).is_none(), "one token per computer");
        assert_eq!(d.user_for_token(&t2).unwrap().id, u.id);
        let b = d.create_user("b@example.com", "b", false, &L).unwrap();
        let row = d.devices(u.id)[0].id;
        assert!(d.remove_device(b.id, row).is_none(), "only your own computers");

        d.set_suspended(u.id, true);
        assert!(d.user_for_token(&t2).is_none() && d.session(&sid).is_none());
        d.set_suspended(u.id, false);
        assert!(d.user_for_token(&t2).is_some() && d.session(&sid).is_none());
        assert_eq!(d.remove_device(u.id, row).as_deref(), Some("dev1"));
        assert!(d.user_for_token(&t2).is_none());
    }

    #[test]
    fn apps_are_per_user_and_limited() {
        let d = db();
        let a = d.create_user("a@example.com", "a", false, &L).unwrap();
        let b = d.create_user("b@example.com", "b", false, &L).unwrap();
        d.add_app(a.id, "myapp", 2).unwrap();
        d.add_app(b.id, "myapp", 2).unwrap();
        d.add_app(a.id, "two", 2).unwrap();
        d.add_app(a.id, "two", 2).unwrap();
        assert_eq!(d.add_app(a.id, "three", 2).unwrap_err(), Refused::Full);
        assert!(d.set_paused(a.id, "myapp", true));
        assert!(d.app(a.id, "myapp").unwrap().paused && !d.app(b.id, "myapp").unwrap().paused);
        assert!(d.delete_app(a.id, "myapp") && !d.delete_app(a.id, "myapp"));
        assert!(d.app(b.id, "myapp").is_some());
    }

    #[test]
    fn traffic_counts_and_users_delete_cleanly() {
        let d = db();
        let a = d.create_user("a@example.com", "a", false, &L).unwrap();
        d.add_usage(a.id, "x", 10);
        assert_eq!(d.used_this_month(a.id), 10, "counted before it is written");
        d.flush_usage();
        d.add_usage(a.id, "x", 5);
        d.flush_usage();
        assert_eq!(d.usage_by_app(a.id)["x"], 15);
        d.add_app(a.id, "x", 0).unwrap();
        let t = d.add_device(a.id, "d").unwrap();
        assert!(d.delete_user(a.id));
        assert!(d.user_for_token(&t).is_none() && d.apps(a.id).is_empty());
        d.add_usage(a.id, "x", 5);
        d.flush_usage();
        assert_eq!(d.used_this_month(a.id), 0);
    }
}
