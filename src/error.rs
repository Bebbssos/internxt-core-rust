//! Typed HTTP errors for the Drive/bridge/VPN REST calls.
//!
//! Every failing API call in this crate still returns [`anyhow::Error`] — no
//! public signature changes — but the error inside it is now an [`ApiError`]
//! carrying the upstream status code, the raw body and the server-provided
//! detail message, instead of a flattened string. A caller that only prints
//! the error sees the same text as before; a caller that needs the status can
//! recover it with `err.downcast_ref::<ApiError>()`.
//!
//! The motivating consumer is a server front-end: a WebDAV/SFTP/FUSE backend
//! built on this crate can map the upstream status straight onto its own
//! response (a Drive 404/403/507 reaches the client as 404/403/507 instead of
//! a blanket 500), which is what the official Node CLI does in its WebDAV
//! error middleware.

use reqwest::StatusCode;
use serde_json::Value;
use std::fmt;

/// A non-success HTTP response from one of Internxt's REST APIs (Drive, the
/// network/bridge, or the VPN service).
///
/// Construct it from the failing response (see [`ApiError::from_response`]);
/// it converts into [`anyhow::Error`] for free, so the existing
/// `anyhow::Result` call sites keep working:
///
/// ```no_run
/// # use internxt_core::ApiError;
/// # async fn demo(api: &internxt_core::api::DriveApi, token: &str, uuid: &str) -> anyhow::Result<()> {
/// if let Err(e) = api.get_folder_meta(token, uuid).await {
///     match e.downcast_ref::<ApiError>() {
///         // 404 -> tell the client the folder is gone, not "server error".
///         Some(api_err) if api_err.status_code() == 404 => { /* ... */ }
///         Some(api_err) => eprintln!("HTTP {}: {}", api_err.status_code(), api_err.detail().unwrap_or(api_err.body())),
///         None => eprintln!("{e:#}"),
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ApiError {
    context: String,
    status: StatusCode,
    body: String,
    detail: Option<String>,
    error_code: Option<String>,
    recommended_version: Option<String>,
    service: Service,
}

/// Which service answered: decides whether a 401 says anything about the
/// account's Drive session (see [`is_session_dead`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Service {
    /// The Drive API (and anything built with the public [`ApiError::new`]).
    Drive,
    /// The network/bridge API, authenticated with the bucket's network
    /// credentials rather than the session token.
    Bridge,
    /// A presigned storage (S3) URL.
    Storage,
    /// The VPN service.
    #[cfg(feature = "vpn")]
    Vpn,
}

/// Drive calls made before there is a session to lose: a 401 from these is
/// a failed login attempt (wrong password, wrong or missing 2FA code), which
/// goes through `loginAccess`.
const LOGIN_CONTEXTS: [&str; 2] = ["securityDetails", "loginAccess"];

/// `errorCode` the backend answers with when it refuses this client's version
/// (og `CLIENT_VERSION_UNSUPPORTED`, `utils/errors.utils.ts`).
pub const CLIENT_VERSION_UNSUPPORTED: &str = "CLIENT_VERSION_UNSUPPORTED";

impl ApiError {
    /// Build the error from an already-read body. `context` is the short call
    /// name used in the message (`"getFolderMeta"`, `"startUpload"`, ...); the
    /// detail message is extracted from `body` by [`ApiError::extract_detail`].
    pub fn new(context: impl Into<String>, status: StatusCode, body: impl Into<String>) -> Self {
        let body = body.into();
        let detail = Self::extract_detail(&body);
        let json: Option<Value> = serde_json::from_str(&body).ok();
        let str_field = |key: &str| {
            json.as_ref()
                .and_then(|j| j.get(key))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
        };
        let error_code = str_field("errorCode");
        let recommended_version = str_field("recommendedVersion");
        ApiError {
            context: context.into(),
            status,
            body,
            detail,
            error_code,
            recommended_version,
            service: Service::Drive,
        }
    }

    fn with_service(mut self, service: Service) -> Self {
        self.service = service;
        self
    }

    /// [`ApiError::new`] for a network/bridge call (`startUpload`,
    /// `getDownloadLinks`, ...).
    pub(crate) fn bridge(context: impl Into<String>, status: StatusCode, body: impl Into<String>) -> Self {
        Self::new(context, status, body).with_service(Service::Bridge)
    }

    /// [`ApiError::new`] for a VPN service call.
    #[cfg(feature = "vpn")]
    pub(crate) fn vpn(context: impl Into<String>, status: StatusCode, body: impl Into<String>) -> Self {
        Self::new(context, status, body).with_service(Service::Vpn)
    }

    /// Whether this is a 401 from an authenticated Drive API call, i.e. the
    /// session token was refused. See [`is_session_dead`].
    fn is_drive_session_rejected(&self) -> bool {
        self.status == StatusCode::UNAUTHORIZED
            && self.service == Service::Drive
            && !LOGIN_CONTEXTS.contains(&self.context.as_str())
    }

    /// Consume a failed response and read its body into the error. Only call
    /// this once the status is known to be a failure — it drains the body.
    pub async fn from_response(context: impl Into<String>, resp: reqwest::Response) -> Self {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Self::new(context, status, body)
    }

    /// The upstream HTTP status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The upstream HTTP status as a plain number — handy for front-ends whose
    /// http types differ from reqwest's.
    pub fn status_code(&self) -> u16 {
        self.status.as_u16()
    }

    /// The call that failed (`"getFolderMeta"`, `"startUpload"`, ...).
    pub fn context(&self) -> &str {
        &self.context
    }

    /// The raw response body, exactly as received (may be empty, may be
    /// non-JSON — e.g. an S3 XML error or a proxy's HTML page).
    pub fn body(&self) -> &str {
        &self.body
    }

    /// The server-provided explanation, when the body carried one.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// The machine-readable `errorCode` of the body, when present
    /// (e.g. [`CLIENT_VERSION_UNSUPPORTED`]).
    pub fn error_code(&self) -> Option<&str> {
        self.error_code.as_deref()
    }

    /// The `recommendedVersion` the backend suggests upgrading to, when present.
    pub fn recommended_version(&self) -> Option<&str> {
        self.recommended_version.as_deref()
    }

    /// Whether the backend refused the request because it no longer supports
    /// this client's version (`errorCode: CLIENT_VERSION_UNSUPPORTED`, og
    /// `ErrorUtils.isClientVersionUnsupported`). The session itself is still
    /// valid: front-ends should not drop credentials, and should stop retrying
    /// rather than treat it as transient.
    pub fn is_client_version_unsupported(&self) -> bool {
        self.error_code() == Some(CLIENT_VERSION_UNSUPPORTED)
    }

    /// Pull the human-readable detail out of a JSON error body, mirroring the
    /// Node CLI's `getErrorDetail`: Internxt's API answers with a `message`
    /// field that is either a string (`{"message":"Folder not found"}`) or an
    /// array of strings from the NestJS validation pipe
    /// (`{"message":["name must be a string","name should not be empty"]}`),
    /// which is joined with `", "`. Anything else — blank, missing, non-JSON —
    /// yields `None`.
    fn extract_detail(body: &str) -> Option<String> {
        let json: Value = serde_json::from_str(body).ok()?;
        match json.get("message")? {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Array(items) => {
                let parts: Vec<&str> = items
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .collect();
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join(", "))
                }
            }
            _ => None,
        }
    }
}

/// Kept byte-for-byte compatible with the string this crate used to build, so
/// front-ends that only print the error show the same text as before. The body
/// is omitted when empty (it used to leave a dangling `": "`).
impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed: HTTP {}", self.context, self.status)?;
        if !self.body.is_empty() {
            write!(f, ": {}", self.body)?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    /// Build the error for a failed request to a presigned storage (S3) URL.
    ///
    /// S3's XML error bodies can echo the canonical request and string to
    /// sign, which carry the credential scope and signature. Only the status
    /// and S3's `<Code>`/`<Message>` are kept; a body without them is kept
    /// length-capped with any `X-Amz-*`, `Signature` or `AWSAccessKeyId`
    /// token removed.
    pub(crate) fn storage(context: impl Into<String>, status: StatusCode, body: impl Into<String>) -> Self {
        Self::new(context, status, redact_storage_body(&body.into())).with_service(Service::Storage)
    }

    /// [`ApiError::storage`] from a failed presigned-URL response.
    pub(crate) async fn from_storage_response(context: impl Into<String>, resp: reqwest::Response) -> Self {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Self::storage(context, status, body)
    }
}

/// Longest storage error body kept when it isn't S3 XML.
const STORAGE_BODY_CAP: usize = 1024;

fn xml_element<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = body.find(&open)? + open.len();
    let len = body[start..].find(&format!("</{tag}>"))?;
    Some(body[start..start + len].trim()).filter(|s| !s.is_empty())
}

/// Remove every token that can carry a presigned credential, matched in any
/// case:
///
/// - any `X-Amz-…` name, with its value when one is assigned;
/// - `Signature…`, `Credential…` and `AWSAccessKeyId…` names (and longer
///   names starting with them) followed by an assigned value.
///
/// "Assigned" covers the query form (`Signature=abc`), the Authorization
/// header form (`Credential=AKIA…/scope, SignedHeaders=…`), quoted values
/// (`Signature="abc"`) and JSON (`"X-Amz-Signature":"abc"`). An unquoted value
/// runs to the next separator; a quoted one to its closing quote. A bare
/// `signature` word in prose is left alone.
fn scrub_presign_tokens(text: &str) -> String {
    const NAMES: [&str; 3] = ["signature", "credential", "awsaccesskeyid"];
    let lower = text.to_ascii_lowercase();
    let is_sep = |c: char| {
        c.is_whitespace() || matches!(c, '&' | '<' | '>' | '"' | '\'' | ',' | ';' | ')')
    };
    let name_end = |from: usize| {
        let mut end = from;
        while let Some(c) = text[end..].chars().next() {
            if !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
                break;
            }
            end += c.len_utf8();
        }
        end
    };
    // After a name ending at `k`: an optional closing quote of a quoted (JSON)
    // name, `=` or `:`, then the value. Returns where the value ends and the
    // name's closing quote, if it had one.
    let assigned_value_end = |mut k: usize| -> Option<(usize, Option<char>)> {
        let skip_ws = |mut k: usize| {
            while text[k..].starts_with([' ', '\t']) {
                k += 1;
            }
            k
        };
        let name_quote = text[k..].chars().next().filter(|c| matches!(c, '"' | '\''));
        if let Some(q) = name_quote {
            k += q.len_utf8();
        }
        k = skip_ws(k);
        if !text[k..].starts_with(['=', ':']) {
            return None;
        }
        k = skip_ws(k + 1);
        match text[k..].chars().next() {
            Some(q @ ('"' | '\'')) => {
                let close = text[k + 1..].find(q).map_or(text.len(), |p| k + 1 + p + 1);
                Some((close, name_quote))
            }
            _ => {
                while let Some(c) = text[k..].chars().next() {
                    if is_sep(c) {
                        break;
                    }
                    k += c.len_utf8();
                }
                Some((k, name_quote))
            }
        }
    };

    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let rest = &lower[i..];
        let amz = rest.starts_with("x-amz-");
        if amz || NAMES.iter().any(|n| rest.starts_with(n)) {
            let end = name_end(i);
            if let Some((value_end, name_quote)) = assigned_value_end(end) {
                out.push_str("[redacted]");
                if let Some(q) = name_quote {
                    out.push(q);
                }
                i = value_end;
                continue;
            }
            if amz {
                out.push_str("[redacted]");
                i = end;
                continue;
            }
        }
        let c = text[i..].chars().next().unwrap();
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn redact_storage_body(body: &str) -> String {
    if let Some(code) = xml_element(body, "Code") {
        let code = scrub_presign_tokens(code);
        return match xml_element(body, "Message") {
            Some(msg) => format!("{code}: {}", scrub_presign_tokens(msg)),
            None => code,
        };
    }
    let mut capped: String = body.chars().take(STORAGE_BODY_CAP).collect();
    if capped.len() < body.len() {
        capped.push('…');
    }
    scrub_presign_tokens(&capped)
}

/// Why a stored session can't be used at all: the user has to log in again.
/// [`crate::auth::refresh_credentials`] returns these (inside the
/// [`anyhow::Error`]) so a front-end can tell a dead session from, say, a
/// network failure without matching message text; [`is_session_dead`] is the
/// usual way to ask. The `Display` text is the message the call always gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionDead {
    /// The session token has expired.
    Expired,
    /// The stored token or mnemonic is malformed.
    Invalid,
}

impl fmt::Display for SessionDead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionDead::Expired => "Your session has expired.",
            SessionDead::Invalid => "Stored credentials are invalid.",
        })
    }
}

impl std::error::Error for SessionDead {}

/// Whether `err` means the account's session is dead (log in again). True
/// when anywhere in its chain there is:
///
/// - a [`SessionDead`] (expired or malformed stored credentials), or
/// - an HTTP 401 [`ApiError`] from an authenticated Drive API call — one that
///   sent the session token, e.g. `getFolderMeta` or `refreshUserCredentials`.
///   An [`ApiError`] a front-end builds itself with [`ApiError::new`] counts
///   as a Drive call.
///
/// A 401 does NOT count when it comes from:
///
/// - the login calls (`securityDetails`, `loginAccess`, which also carries
///   the 2FA code): that is a failed login attempt, not a lost session;
/// - the network/bridge API (`startUpload`, `finishUpload`,
///   `getDownloadLinks`, `downloadShard`, ...), which authenticates with the
///   bucket's network credentials, not the session token;
/// - presigned storage URLs (`uploadFile`, `uploadPart`);
/// - the VPN service.
///
/// A workspace session that couldn't be refreshed doesn't count either —
/// that says nothing about the account's own session.
pub fn is_session_dead(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<SessionDead>().is_some()
            || e.downcast_ref::<ApiError>().is_some_and(ApiError::is_drive_session_rejected)
    })
}

/// Whether anywhere in `err`'s chain is an [`ApiError`] for which
/// [`ApiError::is_client_version_unsupported`] holds.
pub fn is_client_version_unsupported(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|e| e.downcast_ref::<ApiError>())
        .any(ApiError::is_client_version_unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_version_unsupported_is_detected() {
        let e = ApiError::new(
            "getFolderMeta",
            StatusCode::FORBIDDEN,
            r#"{"statusCode":403,"message":"Please update","errorCode":"CLIENT_VERSION_UNSUPPORTED","recommendedVersion":"1.6.13"}"#,
        );
        assert!(e.is_client_version_unsupported());
        assert_eq!(e.error_code(), Some(CLIENT_VERSION_UNSUPPORTED));
        assert_eq!(e.recommended_version(), Some("1.6.13"));
        assert_eq!(e.detail(), Some("Please update"));

        let wrapped = anyhow::Error::new(e).context("listing folder");
        assert!(is_client_version_unsupported(&wrapped));
    }

    #[test]
    fn ordinary_errors_are_not_client_version_unsupported() {
        let e = ApiError::new("x", StatusCode::FORBIDDEN, r#"{"message":"Forbidden"}"#);
        assert!(!e.is_client_version_unsupported());
        assert_eq!(e.error_code(), None);
        assert!(!is_client_version_unsupported(&anyhow::anyhow!("plain")));
        assert!(!ApiError::new("x", StatusCode::BAD_GATEWAY, "<html/>").is_client_version_unsupported());
    }

    #[test]
    fn detail_from_string_message() {
        let e = ApiError::new(
            "getFolderMeta",
            StatusCode::NOT_FOUND,
            r#"{"statusCode":404,"message":"Folder not found","error":"Not Found"}"#,
        );
        assert_eq!(e.detail(), Some("Folder not found"));
        assert_eq!(e.status_code(), 404);
        assert_eq!(e.status(), StatusCode::NOT_FOUND);
        assert_eq!(e.context(), "getFolderMeta");
    }

    #[test]
    fn detail_from_array_message_joins_with_comma() {
        let e = ApiError::new(
            "createFolder",
            StatusCode::BAD_REQUEST,
            r#"{"message":["name must be a string","name should not be empty"]}"#,
        );
        assert_eq!(
            e.detail(),
            Some("name must be a string, name should not be empty")
        );
    }

    #[test]
    fn no_detail_without_message_field() {
        let e = ApiError::new(
            "listFolders",
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"statusCode":500,"error":"Internal Server Error"}"#,
        );
        assert_eq!(e.detail(), None);
        assert_eq!(e.body(), r#"{"statusCode":500,"error":"Internal Server Error"}"#);
    }

    #[test]
    fn no_detail_from_blank_or_empty_message() {
        assert_eq!(
            ApiError::new("x", StatusCode::BAD_REQUEST, r#"{"message":"   "}"#).detail(),
            None
        );
        assert_eq!(
            ApiError::new("x", StatusCode::BAD_REQUEST, r#"{"message":[]}"#).detail(),
            None
        );
    }

    #[test]
    fn no_detail_from_non_json_body() {
        // S3 presigned URLs answer with XML, proxies with HTML.
        let e = ApiError::new(
            "downloadShard",
            StatusCode::FORBIDDEN,
            "<Error><Code>AccessDenied</Code></Error>",
        );
        assert_eq!(e.detail(), None);
        assert_eq!(e.status_code(), 403);
    }

    #[test]
    fn display_matches_the_legacy_message_and_skips_an_empty_body() {
        let e = ApiError::new("securityDetails", StatusCode::NOT_FOUND, "{\"a\":1}");
        assert_eq!(
            e.to_string(),
            "securityDetails failed: HTTP 404 Not Found: {\"a\":1}"
        );
        let empty = ApiError::new("downloadShard", StatusCode::NOT_FOUND, "");
        assert_eq!(empty.to_string(), "downloadShard failed: HTTP 404 Not Found");
    }

    #[test]
    fn dead_session_is_typed_and_keeps_its_message() {
        let expired = anyhow::Error::new(SessionDead::Expired);
        let invalid = anyhow::Error::new(SessionDead::Invalid);
        assert_eq!(expired.to_string(), "Your session has expired.");
        assert_eq!(invalid.to_string(), "Stored credentials are invalid.");
        assert!(is_session_dead(&expired) && is_session_dead(&invalid));
        assert!(is_session_dead(&expired.context("refreshing credentials")));
        let unauthorized: anyhow::Error =
            ApiError::new("getFolderMeta", StatusCode::UNAUTHORIZED, "").into();
        assert!(is_session_dead(&unauthorized.context("listing")));

        // A plain message with the same text is not the marker, and network or
        // other HTTP failures say nothing about the session.
        assert!(!is_session_dead(&anyhow::anyhow!("Your session has expired.")));
        assert!(!is_session_dead(&anyhow::anyhow!("error sending request")));
        let forbidden: anyhow::Error = ApiError::new("x", StatusCode::FORBIDDEN, "").into();
        assert!(!is_session_dead(&forbidden));
        let unavailable: anyhow::Error =
            ApiError::new("x", StatusCode::SERVICE_UNAVAILABLE, "").into();
        assert!(!is_session_dead(&unavailable));
    }

    /// A 401 is a dead session only from an authenticated Drive call: not
    /// from a failed login, the bridge, presigned storage or the VPN service.
    #[test]
    fn only_a_drive_401_is_a_dead_session() {
        let dead = |e: ApiError| is_session_dead(&anyhow::Error::new(e).context("ctx"));
        let u = StatusCode::UNAUTHORIZED;
        for ctx in ["getFolderMeta", "refreshUserCredentials", "getWorkspaceCredentials", "createFolder"] {
            assert!(dead(ApiError::new(ctx, u, "")), "{ctx}");
        }
        for ctx in LOGIN_CONTEXTS {
            assert!(!dead(ApiError::new(ctx, u, r#"{"message":"Wrong login credentials"}"#)), "{ctx}");
        }
        for ctx in ["startUpload", "finishUpload", "getDownloadLinks", "downloadShard"] {
            assert!(!dead(ApiError::bridge(ctx, u, "")), "{ctx}");
        }
        assert!(!dead(ApiError::storage("uploadFile", u, "")));
        assert!(!dead(ApiError::storage("uploadPart", u, "")));
        #[cfg(feature = "vpn")]
        assert!(!dead(ApiError::vpn("vpn availableLocations", u, "")));
        // Other statuses from Drive calls still don't count.
        assert!(!dead(ApiError::new("getFolderMeta", StatusCode::FORBIDDEN, "")));
    }

    /// What S3 answers a presigned PUT with a bad signature: the canonical
    /// request and string-to-sign echo the credential scope and signature.
    const SIGNATURE_MISMATCH: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided. Check your key and signing method.</Message><AWSAccessKeyId>AKIAEXAMPLEKEY123</AWSAccessKeyId><StringToSign>AWS4-HMAC-SHA256
20261219T120000Z
20261219/us-east-1/s3/aws4_request
abcdef0123</StringToSign><SignatureProvided>deadbeefsignature</SignatureProvided><CanonicalRequest>PUT
/bucket/object
X-Amz-Algorithm=AWS4-HMAC-SHA256&amp;X-Amz-Credential=AKIAEXAMPLEKEY123%2F20261219%2Fus-east-1%2Fs3%2Faws4_request&amp;X-Amz-Date=20261219T120000Z&amp;X-Amz-Expires=900&amp;X-Amz-Signature=deadbeefsignature&amp;X-Amz-SignedHeaders=host
host:s3.example.com

host
UNSIGNED-PAYLOAD</CanonicalRequest><RequestId>R1</RequestId></Error>"#;

    #[test]
    fn storage_error_keeps_code_and_message_only() {
        let e = ApiError::storage("uploadPart", StatusCode::FORBIDDEN, SIGNATURE_MISMATCH);
        let shown = format!("{e} {e:?} {}", e.body());
        for secret in ["AKIAEXAMPLEKEY123", "deadbeefsignature", "X-Amz-", "aws4_request", "CanonicalRequest"] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        assert_eq!(e.status_code(), 403);
        assert!(e.to_string().starts_with("uploadPart failed: HTTP 403 Forbidden: SignatureDoesNotMatch"), "{e}");
        assert!(e.to_string().contains("does not match the signature you provided"), "{e}");
    }

    #[test]
    fn storage_error_without_xml_is_scrubbed_and_capped() {
        let body = format!(
            "proxy said: https://s3.example.com/b/o?X-Amz-Credential=AKIAX%2Fscope&X-Amz-Signature=abc123 \
             Signature=xyz789&AWSAccessKeyId=AKIAOLD {}",
            "x".repeat(5000)
        );
        let e = ApiError::storage("uploadFile", StatusCode::BAD_GATEWAY, body);
        let shown = e.to_string();
        for secret in ["AKIAX", "abc123", "xyz789", "AKIAOLD", "X-Amz-"] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        assert!(shown.contains("proxy said"), "{shown}");
        assert!(e.body().len() < 1100, "{}", e.body().len());

        // Authorization-header, quoted and JSON forms.
        let body = r#"Authorization: AWS4-HMAC-SHA256 Credential=AKIAHDR/20261219/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=hdrsig1
            sig="quoted" Signature="qsig2" X-Amz-Signature='qsig3' credential = "spaced4"
            {"Signature":"jsig5","X-Amz-Signature": "jsig6", "x-amz-credential":"AKIAJSON", "SignatureProvided":"jsig7"}
            The request signature we calculated does not match the signature you provided."#;
        let shown = ApiError::storage("uploadFile", StatusCode::FORBIDDEN, body).to_string();
        for secret in [
            "AKIAHDR", "aws4_request", "hdrsig1", "qsig2", "qsig3", "spaced4", "jsig5", "jsig6",
            "AKIAJSON", "jsig7", "X-Amz-",
        ] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        // Non-secret text, including prose mentioning a signature, survives.
        assert!(shown.contains("SignedHeaders=host"), "{shown}");
        assert!(shown.contains(r#"sig="quoted""#), "{shown}");
        assert!(shown.contains("does not match the signature you provided"), "{shown}");
        assert!(shown.contains(r#"{"[redacted]","[redacted]", "[redacted]""#), "{shown}");
        // Empty stays empty.
        assert_eq!(ApiError::storage("x", StatusCode::NOT_FOUND, "").body(), "");
    }

    #[test]
    fn status_survives_an_anyhow_round_trip() {
        fn failing() -> anyhow::Result<()> {
            Err(ApiError::new(
                "getFolderMeta",
                StatusCode::INSUFFICIENT_STORAGE,
                r#"{"message":"Not enough storage"}"#,
            )
            .into())
        }

        let err = failing().unwrap_err();
        // Printing is unchanged for callers that don't care about the status.
        assert!(err.to_string().starts_with("getFolderMeta failed: HTTP 507"));

        let api_err = err
            .downcast_ref::<ApiError>()
            .expect("ApiError survives the anyhow round-trip");
        assert_eq!(api_err.status_code(), 507);
        assert_eq!(api_err.detail(), Some("Not enough storage"));
    }
}
