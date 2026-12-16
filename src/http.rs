//! Shared HTTP send behaviour: transparent retry of rate-limited requests.
//!
//! Internxt's API sits behind Cloudflare, whose rate limiter answers a burst of
//! requests (e.g. a folder upload of many small files) with `429 Too Many
//! Requests` ("error code: 1015") and blocks the client for a while. A 429 is
//! rejected *before* the request reaches the origin, so resending it is safe for
//! every method, POST included. Every request the engine makes goes through
//! [`SendRetry::send_retry`], so a burst slows down instead of failing.
//!
//! Requests whose body is a stream can't be replayed (`try_clone` yields
//! `None`); those are sent once, as before.

use reqwest::{RequestBuilder, Response, StatusCode};
use std::time::Duration;

/// Backoff between attempts when the response carries no usable `Retry-After`.
/// Cloudflare's 1015 block observed in practice lifts after ~40 s.
const BACKOFF_SECS: [u64; 5] = [2, 4, 8, 16, 30];
/// Upper bound on a server-provided `Retry-After`, so one bad header can't park
/// a transfer for an hour.
const MAX_RETRY_AFTER_SECS: u64 = 30;
/// Total time one request may spend waiting out rate limits before its 429 is
/// returned. Bounded so an interactive caller (a mount, a WebDAV client) gets
/// an answer within a minute instead of timing out on its own.
const MAX_TOTAL_WAIT_SECS: u64 = 60;

pub(crate) trait SendRetry {
    /// `RequestBuilder::send`, resending on `429 Too Many Requests` with backoff.
    fn send_retry(self) -> impl std::future::Future<Output = reqwest::Result<Response>> + Send;
}

impl SendRetry for RequestBuilder {
    async fn send_retry(self) -> reqwest::Result<Response> {
        let mut current = self;
        let mut waited = 0;
        for delay in BACKOFF_SECS {
            let spare = current.try_clone();
            let resp = current.send().await?;
            if resp.status() != StatusCode::TOO_MANY_REQUESTS {
                return Ok(resp);
            }
            let Some(next) = spare else {
                return Ok(resp);
            };
            let wait = retry_after(&resp).unwrap_or(delay);
            if waited + wait > MAX_TOTAL_WAIT_SECS {
                return Ok(resp);
            }
            waited += wait;
            drop(resp);
            tokio::time::sleep(Duration::from_secs(wait)).await;
            current = next;
        }
        current.send().await
    }
}

/// `Retry-After` in seconds (the delta-seconds form; HTTP-dates are ignored).
fn retry_after(resp: &Response) -> Option<u64> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(|s| s.clamp(1, MAX_RETRY_AFTER_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A raw server answering 429 (Retry-After: 1) to the first request and 200
    /// afterwards: send_retry must come back with the 200, having sent twice.
    #[tokio::test]
    async fn retries_a_rate_limited_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let n = h.fetch_add(1, Ordering::SeqCst);
                let reply: &[u8] = if n == 0 {
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = sock.write_all(reply).await;
            }
        });
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/x"))
            .body("payload")
            .send_retry()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
