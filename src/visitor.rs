//! Visitor connections: a browser (or anything) opening
//! `https://<name>.<domain>`. The whole TCP connection is relayed raw as one
//! protocol stream — the head bytes already read for routing go first — so
//! keep-alive, streaming responses and WebSockets all just work.

use crate::proto::{self, Msg};
use crate::httpx::respond_with;
use crate::state::now_unix;
use crate::tunnel::{enc, Queued, Session, GRANT_AT};
use crate::Edge;
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Relays one visitor connection through `sess`. `head` is what was already
/// read from the visitor while routing.
pub async fn relay<S>(edge: &Edge, sess: Arc<Session>, mut conn: S, head: Vec<u8>, peer: std::net::SocketAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Kiri gives each open visitor connection its own threads, so too many
    // stop the app for everyone; one visitor can't take them all either.
    let lim = &edge.cfg.limits;
    let full = lim.visitors_per_app > 0 && sess.stream_count() >= lim.visitors_per_app;
    let slot = if full { None } else { sess.visitor_slot(peer.ip(), lim.visitors_per_ip) };
    let Some(_slot) = slot else {
        let page = b"<!doctype html><meta charset=utf-8><title>Busy</title><body style=\"font-family:system-ui;margin:4rem auto;max-width:34rem\">\
            <h2>This app is busy</h2><p>Too many visitors are connected right now. Try again in a minute.</p>";
        let _ = respond_with(&mut conn, 503, "text/html; charset=utf-8", "Retry-After: 30\r\n", page).await;
        return;
    };
    let idle = lim.visitor_idle_secs;
    let last = Arc::new(AtomicU64::new(now_unix()));
    let (id, st) = sess.open_stream(&peer.to_string()).await;
    let (tx, mut rx) = mpsc::unbounded_channel::<Queued>();
    *st.to_visitor.lock().unwrap() = Some(tx);
    let (mut vr, mut vw) = tokio::io::split(conn);

    // Visitor -> client: the routing head first, then the socket, in frames
    // no larger than the protocol's chunk, inside the client's window and
    // the speed limit.
    let (up_sess, up_st, up_last) = (sess.clone(), st.clone(), last.clone());
    let up = tokio::spawn(async move {
        let mut pending = head;
        // Most of the time a visitor connection is idle, so it waits with a
        // small buffer; one that fills it doubles, up to a frame's worth.
        let mut size = SMALL_READ;
        let mut sock = Vec::new();
        loop {
            if pending.is_empty() {
                sock.resize(size, 0);
                match vr.read(&mut sock).await {
                    Ok(0) => {
                        let _ = up_sess.send_frame(enc(&Msg::Close { stream: id })).await;
                        return;
                    }
                    Ok(n) => {
                        up_last.store(now_unix(), Ordering::Relaxed);
                        pending = sock[..n].to_vec();
                        size = next_read_size(size, n);
                        sock = Vec::new();
                    }
                    Err(_) => {
                        // The visitor is gone both ways: don't wait for the
                        // client to say so before letting the stream go.
                        let _ = up_sess.send_frame(enc(&Msg::Reset { stream: id })).await;
                        up_sess.drop_stream(id);
                        return;
                    }
                }
            }
            for chunk in pending.chunks(proto::MAX_CHUNK) {
                if !up_st.budget.take(chunk.len() as u32, &up_st).await {
                    return; // Stream reset or session over.
                }
                up_sess.up.take(chunk.len()).await;
                if !up_sess.send_frame(enc(&Msg::Data { stream: id, data: chunk })).await {
                    return;
                }
                up_sess.bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            pending.clear();
        }
    });

    // Client -> visitor: payloads from the session reader; credit goes back
    // as they are written, so the client keeps sending.
    let (down_sess, down_last) = (sess.clone(), last.clone());
    let down = tokio::spawn(async move {
        let mut consumed: u32 = 0;
        while let Some(q) = rx.recv().await {
            let n = q.data.len();
            down_sess.down.take(n).await;
            if vw.write_all(&q.data).await.is_err() {
                down_sess.send(&Msg::Reset { stream: id }).await;
                return;
            }
            drop(q);
            down_last.store(now_unix(), Ordering::Relaxed);
            consumed += n as u32;
            if consumed >= GRANT_AT {
                let _ = down_sess.send_frame(enc(&Msg::Window { stream: id, credit: consumed })).await;
                consumed = 0;
            }
        }
        // The client closed its side (or the stream was reset).
        let _ = vw.shutdown().await;
    });

    // The client side ends first in practice (response done, or reset).
    // If the stream is gone, nothing will read the visitor's bytes: stop.
    // Meanwhile, a connection quiet both ways for `idle` seconds is closed,
    // so idle ones don't pile up.
    let (mut up, mut down) = (up, down);
    let (mut up_done, mut down_done) = (false, false);
    let mut tick = tokio::time::interval(Duration::from_secs(if idle == 0 { 3600 } else { (idle / 4).clamp(1, 30) }));
    tick.tick().await;
    loop {
        tokio::select! {
            _ = &mut down, if !down_done => {
                down_done = true;
                if up_done || st.gone.load(Ordering::Relaxed) {
                    break;
                }
            }
            _ = &mut up, if !up_done => {
                up_done = true;
                if down_done {
                    break;
                }
            }
            _ = tick.tick() => {
                if idle > 0 && now_unix().saturating_sub(last.load(Ordering::Relaxed)) >= idle {
                    sess.send(&Msg::Reset { stream: id }).await;
                    break;
                }
            }
        }
    }
    up.abort();
    down.abort();
    sess.drop_stream(id);
}

/// What a waiting visitor connection reads into.
const SMALL_READ: usize = 2048;

/// The next read's buffer: double after a full read, halve after a small one.
fn next_read_size(size: usize, got: usize) -> usize {
    if got == size {
        (size * 2).min(proto::MAX_CHUNK)
    } else if got < size / 4 {
        (size / 2).max(SMALL_READ)
    } else {
        size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_buffers_follow_the_traffic() {
        let mut s = SMALL_READ;
        for _ in 0..10 {
            s = next_read_size(s, s);
        }
        assert_eq!(s, proto::MAX_CHUNK, "a busy upload reads whole frames");
        for _ in 0..10 {
            s = next_read_size(s, 100);
        }
        assert_eq!(s, SMALL_READ, "an idle connection waits small");
        assert_eq!(next_read_size(8192, 4000), 8192);
    }
}

/// What a visitor sees at an address with no live tunnel.
pub async fn no_tunnel<S: AsyncWrite + Unpin>(s: &mut S, host: &str) {
    let host = crate::api::html_escape(host);
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Nothing here</title>\
         <body style=\"font-family:system-ui;margin:4rem auto;max-width:30rem;color:#333\">\
         <h2>Nothing is shared at {host} right now</h2>\
         <p>The tunnel that used this address is offline.</p>"
    );
    let _ = crate::httpx::respond(s, 502, "text/html; charset=utf-8", body.as_bytes()).await;
}
