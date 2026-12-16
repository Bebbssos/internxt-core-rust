//! Static configuration. Mirrors og/cli .env.template defaults.
//! Values can be overridden via environment variables of the same name.
//!
//! Only API endpoints + app constants live here — no filesystem paths. Where the
//! front-end stores credentials is the front-end's concern (it owns persistence).

pub fn get(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

pub fn drive_web_url() -> String {
    get("DRIVE_WEB_URL", "https://drive.internxt.com")
}

/// Drive / auth REST API base (DRIVE_NEW_API_URL in the node CLI).
pub fn drive_api_url() -> String {
    get("DRIVE_NEW_API_URL", "https://gateway.internxt.com/drive")
}

/// Network (bridge) base url.
pub fn network_url() -> String {
    get("NETWORK_URL", "https://gateway.internxt.com/network")
}

/// Payments API base (PAYMENTS_API_URL in the node clients). Used only for the
/// best-effort plan/tier lookup; the drive gateway covers usage + limits.
pub fn payments_api_url() -> String {
    get("PAYMENTS_API_URL", "https://gateway.internxt.com/payments")
}

/// Secret used for CryptoJS-compatible AES of salt / password hash / credentials file.
pub fn app_crypto_secret() -> String {
    get("APP_CRYPTO_SECRET", "6KYQBP847D4ATSFA")
}

pub fn desktop_header() -> String {
    get("DESKTOP_HEADER", "3b68706a367fd567b929396290b1de40768bb768")
}

/// VPN API base (locations list, anonymous token). Not in og/cli's
/// .env.template — no official CLI ports this, and og/vpn's `.env.example`
/// ships blank with no fallback in source. Confirmed live by probing:
/// `GET https://vpn.internxt.com/users/anonymous/token` returns 200 with a
/// real token.
#[cfg(feature = "vpn")]
pub fn vpn_api_url() -> String {
    get("VPN_API_URL", "https://vpn.internxt.com")
}

/// VPN proxy server (gost) host. A **plain, unencrypted** HTTP CONNECT
/// proxy (`scheme: "http"`, not https) — one endpoint for every location;
/// the location is selected via the Proxy-Authorization *username* (see
/// `vpn::proxy_credentials`), not by connecting to a different host.
///
/// og/vpn's own source (`.env.example`, k8s manifests) is stale: it names a
/// TLS-fronted `dihgihw.internxt.com:8083` that no longer resolves. This
/// value instead comes from decompiling the *installed* Chrome extension
/// (`chunks/popup-*.js`, `gs={HOST:"162.19.68.243",PORT:8082}` feeding a
/// `scheme:"http"` `chrome.proxy.settings` rule) and was confirmed live:
/// `curl -x http://162.19.68.243:8082 https://example.com -U
/// "FR:<anonymous-token>"` tunnels successfully.
#[cfg(feature = "vpn")]
pub fn vpn_proxy_host() -> String {
    get("VPN_PROXY_HOST", "162.19.68.243")
}

/// VPN proxy server port. See [`vpn_proxy_host`] for how this was found.
#[cfg(feature = "vpn")]
pub fn vpn_proxy_port() -> u16 {
    get("VPN_PROXY_PORT", "8082").parse().unwrap_or(8082)
}

/// Whether image thumbnail generation/upload is enabled (default on). Set
/// `IXR_THUMBNAILS` to `0`/`false`/`no`/`off` (case-insensitive) to turn it
/// off across every upload path (upload-file/-folder and the serve backends).
pub fn thumbnails_enabled() -> bool {
    match std::env::var("IXR_THUMBNAILS") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

use std::sync::OnceLock;

static CLIENT_NAME: OnceLock<String> = OnceLock::new();
static CLIENT_VERSION: OnceLock<String> = OnceLock::new();

/// Set the client identity (the `internxt-client` / `internxt-version` headers)
/// the embedder wants to present. Call once at startup, before any API/network
/// use. The cli front-end sets `internxt-cli-rust` + its own crate version; a
/// GUI or other embedder picks its own. Only the first call per process takes
/// effect. Core reads no env here — any ad-hoc env override is the front-end's
/// concern (the cli reads `IXR_INTERNXT_CLIENT` / `IXR_INTERNXT_VERSION` and
/// passes them in), keeping core free of environment/config policy.
pub fn set_client_identity(name: impl Into<String>, version: impl Into<String>) {
    let _ = CLIENT_NAME.set(name.into());
    let _ = CLIENT_VERSION.set(version.into());
}

/// Value of the `internxt-client` header. Identifies the client to the backend.
/// We do **not** impersonate the official `internxt-cli` — default is
/// `internxt-core-rust`; embedders override via [`set_client_identity`].
///
/// This header is *not* how non-Ultimate plans are gated — that gate lives on the
/// `/cli/`-namespaced endpoints (`/auth/cli/login/access`, `/users/cli/refresh`),
/// which we avoid entirely in favour of the general `/auth/login/access` +
/// `/users/refresh`. Endpoints, crypto, payloads and the `x-internxt-desktop-header`
/// token are otherwise identical across all official clients.
pub fn client_name() -> String {
    CLIENT_NAME
        .get()
        .cloned()
        .unwrap_or_else(|| "internxt-core-rust".to_string())
}

/// Value of the `internxt-version` header. Free-form. Defaults to this crate's
/// version; embedders override via [`set_client_identity`].
pub fn client_version() -> String {
    CLIENT_VERSION
        .get()
        .cloned()
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

static USER_AGENT: OnceLock<String> = OnceLock::new();

/// Set the `User-Agent` sent on every HTTP request (Drive API, network/bridge,
/// VPN). Call once at startup, before any API/network use; only the first call
/// per process takes effect. Like [`set_client_identity`], core reads no env
/// here — the front-end decides any override policy.
///
/// Without one, [`user_agent`] falls back to `<client_name>/<client_version>`.
///
/// Returns `false` (and changes nothing) when a User-Agent was already set,
/// or for a value that isn't a valid HTTP header value (e.g. one containing a
/// newline): an invalid User-Agent would
/// make the client builder fail, which used to fall back to a bare client with
/// no User-Agent (the Cloudflare 403 again) and no timeouts.
pub fn set_user_agent(user_agent: impl Into<String>) -> bool {
    let ua = user_agent.into();
    if !valid_header_value(&ua) {
        return false;
    }
    USER_AGENT.set(ua).is_ok()
}

fn valid_header_value(s: &str) -> bool {
    !s.trim().is_empty() && reqwest::header::HeaderValue::from_str(s).is_ok()
}

/// Value of the `User-Agent` header. Defaults to
/// `<client_name>/<client_version>` (e.g. `internxt-cli-rust/0.3.1`); embedders
/// override via [`set_user_agent`].
///
/// A User-Agent is required: Internxt's Cloudflare WAF answers requests that
/// carry none with `403 Sorry, you have been blocked` (seen on
/// `POST /drive/auth/login`, 2026-12), and reqwest sends none by default.
pub fn user_agent() -> String {
    if let Some(ua) = USER_AGENT.get() {
        return ua.clone();
    }
    let derived = format!("{}/{}", client_name(), client_version());
    // The client name/version are env-overridable; never let a bad override
    // produce a header value the client builder rejects.
    if valid_header_value(&derived) {
        derived
    } else {
        format!("internxt-core/{}", env!("CARGO_PKG_VERSION"))
    }
}

/// A [`reqwest::ClientBuilder`] preset with the configured [`user_agent`].
/// Every HTTP client core builds starts from this, so none goes out without a
/// User-Agent.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().user_agent(user_agent())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Every core HTTP client starts from `http_client_builder`, so a request
    /// from it must carry a User-Agent (Cloudflare blocks requests without one).
    #[tokio::test]
    async fn http_client_builder_sends_a_user_agent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            String::from_utf8_lossy(&buf).to_ascii_lowercase()
        });
        let client = super::http_client_builder().no_proxy().build().unwrap();
        client.get(format!("http://{addr}/")).send().await.unwrap();
        let req = server.join().unwrap();
        let expected = format!("user-agent: {}", super::user_agent()).to_ascii_lowercase();
        assert!(req.contains(&expected), "no user-agent in request:\n{req}");
        assert!(!super::user_agent().is_empty());
    }

    #[test]
    fn rejects_a_user_agent_that_is_not_a_header_value() {
        assert!(!super::set_user_agent("bad\nagent"));
        assert!(!super::set_user_agent("   "));
        assert!(!super::user_agent().contains('\n'));
    }
}
