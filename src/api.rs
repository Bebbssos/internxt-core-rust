//! Drive REST API client (DRIVE_NEW_API_URL). Mirrors og/sdk auth + storage.

use anyhow::{anyhow, Result};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Client;
use serde_json::{json, Value};
use std::time::Duration;

use crate::config;
use crate::error::ApiError;
use crate::http::SendRetry;
use crate::models::{Credentials, DriveFileData, FileLimits, FileVersion, FolderPathMeta, FolderStats, SearchFilters, SearchResult, SharingRole, UserPublicKeyResponse};

/// Connecting to a reachable API host should be fast; anything slower almost
/// certainly means a dead peer or a firewalled black hole rather than a slow
/// server, so we don't let it hang indefinitely.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Every [`DriveApi`] call is a small metadata/JSON request (auth, folder
/// listings, file entry CRUD, ...) — never a large file body (those go
/// through [`crate::network::NetworkApi`] to presigned storage URLs). So it's
/// safe, and desirable, to cap the *total* request duration here — unlike the
/// network client, which streams large bodies and must not be capped this way.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Page size for the cursor-paginated listings (`/folders/v2/content/...`,
/// `/files/sync`, `/folders/sync`). The API accepts 50–1000; og uses 1000
/// (`PaginationUtils.MAX_PAGE_SIZE`).
pub const CURSOR_PAGE_LIMIT: u32 = 1000;

/// Page size for the remaining offset-paginated listings (workspace context).
pub const OFFSET_PAGE_LIMIT: u32 = 50;

/// First `updatedAt` of a full trash scan via the sync endpoints (og
/// `TrashService.SCAN_FROM`, `new Date(0).toISOString()`).
const TRASH_SCAN_FROM: &str = "1970-01-01T00:00:00.000Z";

/// Where the next page of a listing starts. Personal-drive listings are
/// cursor-paginated (an opaque `nextCursor`); workspace listings still only have
/// offset endpoints. Callers treat it as opaque: pass back what
/// [`ListingPage::next`] returned.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PageCursor {
    /// `nextCursor` from a cursor-paginated endpoint.
    Cursor(String),
    /// Offset into an offset-paginated endpoint.
    Offset(u32),
}

/// One page of a folder or trash listing.
#[derive(Debug, Clone, Default)]
pub struct ListingPage {
    /// The raw items (`FileDto` / `FolderDto` JSON), only `EXISTS` ones for
    /// folder-content listings.
    pub items: Vec<Value>,
    /// Where the next page starts; `None` once the listing is exhausted.
    pub next: Option<PageCursor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentKind {
    Files,
    Folders,
}

impl ContentKind {
    fn key(self) -> &'static str {
        match self {
            ContentKind::Files => "files",
            ContentKind::Folders => "folders",
        }
    }
}

/// Whether a listed item still exists. Items without a `status` count as live,
/// matching [`DriveFileData::is_live`].
fn item_is_live(item: &Value) -> bool {
    !matches!(item.get("status").and_then(Value::as_str), Some(s) if !s.is_empty() && s != "EXISTS")
}

/// Guards a paging loop against a server that never ends it: every
/// continuation must be new, so a repeated cursor (immediately, or after a
/// cycle like A→B→A) is an error instead of an endless loop.
#[derive(Debug, Default)]
pub struct PageGuard {
    seen: std::collections::HashSet<PageCursor>,
}

impl PageGuard {
    /// Record `next` before fetching it. `what` names the listing in the error.
    pub fn advance(&mut self, what: &str, next: &PageCursor) -> Result<()> {
        if self.seen.insert(next.clone()) {
            Ok(())
        } else {
            Err(anyhow!("{what} did not advance (repeated page cursor)"))
        }
    }
}

/// Pull `nextCursor` out of a cursor-paginated response. Missing, null or
/// empty ends the listing (og `page.nextCursor ?? undefined`); any other
/// non-string value is an unusable page, not a silent end.
fn next_cursor(page: &Value) -> Result<Option<PageCursor>> {
    match page.get("nextCursor") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(c)) if c.is_empty() => Ok(None),
        Some(Value::String(c)) => Ok(Some(PageCursor::Cursor(c.clone()))),
        Some(other) => Err(anyhow!("unusable page from the API: nextCursor is {other}")),
    }
}

/// The items array of a cursor-paginated response under `key`. A missing or
/// non-array value is an error (og `PaginationUtils.fetchAllPages` throws
/// "Unusable page received from the API"): treating it as empty would make
/// callers believe a folder is empty or a listing complete.
fn cursor_page_items(page: &Value, key: &str) -> Result<Vec<Value>> {
    page.get(key)
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| anyhow!("unusable page from the API: no `{key}` array"))
}

/// Render `pairs` as a `?k=v&...` query string, every value percent-encoded
/// (cursors are opaque base64-ish tokens that may carry `+`, `/` or `=`).
fn query_string(pairs: &[(&str, &str)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", encode_segment(v)))
        .collect();
    format!("?{}", parts.join("&"))
}

/// The items of an offset-paginated (workspace) page. Accepted shapes, in
/// order: an array under `key`; an array under `result` (the workspace
/// endpoints' envelope); a bare top-level array; an object whose `key` is
/// present but `null` (an empty page). Anything else is an unusable page, not
/// an empty one (see [`cursor_page_items`]); the error names the top-level
/// keys seen (never their values) to help diagnose a new shape.
fn page_items(page: &Value, key: &str) -> Result<Vec<Value>> {
    if let Some(items) = page
        .get(key)
        .and_then(Value::as_array)
        .or_else(|| page.get("result").and_then(Value::as_array))
        .or_else(|| page.as_array())
    {
        return Ok(items.clone());
    }
    if page.get(key).is_some_and(Value::is_null) {
        return Ok(Vec::new());
    }
    let seen = match page.as_object() {
        Some(obj) => {
            let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            format!("top-level keys [{}]", keys.join(", "))
        }
        None => format!("a JSON {}", json_kind(page)),
    };
    Err(anyhow!(
        "unusable page from the API: no `{key}` or `result` array (got {seen})"
    ))
}

/// `maxSpaceBytes` of a `/users/limit` reply. Like the sizes elsewhere in this
/// API (see [`crate::models::SizeField`]) it may arrive as a number or as a
/// numeric string; both are accepted. Absent, `null`, negative or any other
/// type is an error — reading it as 0 would report a zero-byte plan.
fn parse_space_limit(v: &Value) -> Result<u64> {
    let m = v
        .get("maxSpaceBytes")
        .ok_or_else(|| anyhow!("spaceLimit: no `maxSpaceBytes` in the response"))?;
    let parsed = match m {
        Value::Null => return Err(anyhow!("spaceLimit: `maxSpaceBytes` is null in the response")),
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64)),
        Value::String(s) => {
            let s = s.trim();
            s.parse::<u64>().ok().or_else(|| {
                s.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f as u64)
            })
        }
        _ => None,
    };
    parsed.ok_or_else(|| {
        anyhow!(
            "spaceLimit: `maxSpaceBytes` is not a byte count (got a JSON {})",
            json_kind(m)
        )
    })
}

/// The JSON type name of `v`, for error messages that must not echo values.
fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// The array a response must carry under `key`. Missing, `null` or not an
/// array is an error: reading it as empty would tell the caller "nothing
/// exists" (no duplicates, no results) on the strength of a malformed answer.
fn required_array(v: &Value, key: &str, ctx: &str) -> Result<Vec<Value>> {
    v.get(key)
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| anyhow!("{ctx}: no `{key}` array in the response"))
}

/// Timeouts for [`DriveApi`]'s HTTP client.
#[derive(Clone, Copy, Debug)]
pub struct DriveTimeouts {
    pub connect: Duration,
    pub request: Duration,
}

impl Default for DriveTimeouts {
    fn default() -> Self {
        DriveTimeouts {
            connect: DEFAULT_CONNECT_TIMEOUT,
            request: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

pub struct DriveApi {
    client: Client,
    base: String,
    /// Active workspace as (uuid, token). When set, requests carry the
    /// `x-internxt-workspace` header and folder/trash/file-entry calls route to
    /// the `/workspaces/{id}/...` endpoints.
    workspace: Option<(String, String)>,
}

fn base_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&config::client_version()) {
        h.insert("internxt-version", v);
    }
    if let Ok(v) = HeaderValue::from_str(&config::client_name()) {
        h.insert("internxt-client", v);
    }
    if let Ok(v) = HeaderValue::from_str(&config::desktop_header()) {
        h.insert("x-internxt-desktop-header", v);
    }
    h
}

/// Percent-encode a single URL path segment, `/` included.
///
/// Unlike [`encode_path`], nothing is kept literal: the value is one segment,
/// so a `/` inside it (legal in a search term) must not be allowed to split the
/// path. og interpolates the raw string into the URL and has that bug.
fn encode_segment(segment: &str) -> String {
    encode_path(segment).replace('/', "%2F")
}

/// Percent-encode a Drive path for use in a query string, keeping `/` literal.
///
/// Everything outside the RFC 3986 unreserved set (plus `/`) is escaped, so a
/// space becomes `%20` rather than `+`: the `+`-for-space convention belongs to
/// form encoding, and only `%20` was verified against the live endpoint.
fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

impl DriveApi {
    pub fn new() -> Self {
        Self::with_timeouts(DriveTimeouts::default())
    }

    /// Same as [`Self::new`], with caller-adjustable timeouts (e.g. so
    /// `internxt-cli-rust` can widen them via a flag/env var).
    pub fn with_timeouts(timeouts: DriveTimeouts) -> Self {
        let client = config::http_client_builder()
            .connect_timeout(timeouts.connect)
            .timeout(timeouts.request)
            .build()
            .unwrap_or_default();
        DriveApi {
            client,
            base: config::drive_api_url(),
            workspace: None,
        }
    }

    /// Build a client scoped to the credentials' active workspace (if any), so
    /// every request carries the workspace header and routes appropriately.
    pub fn for_credentials(creds: &Credentials) -> Self {
        let mut api = Self::new();
        if let Some(w) = &creds.workspace {
            api.workspace = Some((w.id.clone(), w.token.clone()));
        }
        api
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// URL for the `?path=` metadata lookups (`/files/meta`, `/folders/meta`).
    ///
    /// The Drive path is percent-encoded before it goes into the query string.
    /// og interpolates it raw, which breaks on any name containing `&`, `#`,
    /// `?` or `%` — ordinary characters in a filename. `/` is deliberately left
    /// literal: it's the path separator the endpoint is parsing, not data.
    fn meta_by_path_url(&self, kind: &str, path: &str) -> String {
        format!("{}?path={}", self.url(&format!("/{kind}/meta")), encode_path(path))
    }

    /// `true` when this client is scoped to an active workspace. Backups have
    /// no workspace-scoped variant, so callers use this to skip/reject
    /// backup-device lookups while a workspace is active.
    pub fn is_workspace(&self) -> bool {
        self.workspace.is_some()
    }

    /// Authenticated headers, including `x-internxt-workspace` when a workspace
    /// is active (mirrors node SdkManager.init with a workspaceToken).
    fn auth_headers(&self, token: &str) -> Result<HeaderMap> {
        let mut h = base_headers();
        h.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}"))?);
        if let Some((_, ws_token)) = &self.workspace {
            h.insert("x-internxt-workspace", HeaderValue::from_str(ws_token)?);
        }
        Ok(h)
    }

    /// Turn a response into its JSON body, or into a typed [`ApiError`] that
    /// keeps the upstream status (a WebDAV/SFTP front-end forwards it to its
    /// own client instead of collapsing everything to 500).
    ///
    /// An empty success body reads as `Value::Null`, for the endpoints that
    /// legitimately answer bodiless (deletes, renames, trash). A body that
    /// can't be read in full (connection cut mid-body) or isn't JSON is an
    /// error, never an empty success. Endpoints whose answer *is* the data use
    /// [`Self::check_body`] instead.
    async fn check(resp: reqwest::Response, ctx: &str) -> Result<Value> {
        let status = resp.status();
        let text = match resp.text().await {
            Ok(text) => text,
            Err(e) if status.is_success() => {
                return Err(anyhow::Error::new(e)
                    .context(format!("{ctx}: could not read the response body")))
            }
            Err(_) => String::new(),
        };
        if !status.is_success() {
            return Err(ApiError::new(ctx, status, text).into());
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| anyhow!("{ctx}: response is not valid JSON: {e}"))
    }

    /// [`Self::check`] for an endpoint that must answer with data: an empty
    /// (or `null`) body is an error rather than `Value::Null`.
    async fn check_body(resp: reqwest::Response, ctx: &str) -> Result<Value> {
        match Self::check(resp, ctx).await? {
            Value::Null => Err(anyhow!("{ctx}: empty response from the API")),
            v => Ok(v),
        }
    }

    /// POST /auth/login -> (encrypted_salt (sKey), tfa_enabled)
    pub async fn security_details(&self, email: &str) -> Result<(String, bool)> {
        let resp = self
            .client
            .post(self.url("/auth/login"))
            .headers(base_headers())
            .json(&json!({ "email": email }))
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "securityDetails").await?;
        let skey = v["sKey"]
            .as_str()
            .ok_or_else(|| anyhow!("no sKey in response: {v}"))?
            .to_string();
        let tfa = v["tfa"].as_bool().unwrap_or(false) || v["tfa"].is_string();
        Ok((skey, tfa))
    }

    /// POST /auth/login/access (no keys) -> full response json (newToken, user, ...)
    pub async fn login_access(
        &self,
        email: &str,
        encrypted_password_hash: &str,
        tfa: Option<&str>,
    ) -> Result<Value> {
        let body = json!({
            "email": email,
            "password": encrypted_password_hash,
            "tfa": tfa,
        });
        let resp = self
            .client
            .post(self.url("/auth/login/access"))
            .headers(base_headers())
            .json(&body)
            .send_retry()
            .await?;
        Self::check_body(resp, "loginAccess").await
    }

    /// GET /users/refresh -> new session token (refreshUserCredentials).
    /// Returns the `newToken`; the rest of the user identity is unchanged.
    pub async fn refresh_user_token(&self, token: &str) -> Result<String> {
        let v = self.refresh_user_credentials(token).await?;
        v["newToken"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("no newToken in refresh response: {v}"))
    }

    /// GET /users/refresh -> full `{ user, token, newToken }` (RefreshUserTokensDto).
    /// Used by the SSO login flow to fetch the user identity, since the
    /// universal link only carries the mnemonic, token and ecc private key.
    ///
    /// The node CLI hits `/users/cli/refresh`, but that path is tier-gated by the
    /// backend (`402 "CLI access not allowed for this user tier"` on non-Ultimate
    /// plans). `/users/refresh` is the first-party GUI endpoint (drive-web /
    /// drive-desktop) and returns the identical `RefreshUserTokensDto`, so we use
    /// it to work on every plan. See config `client_name` note on the gate.
    pub async fn refresh_user_credentials(&self, token: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .get(self.url("/users/refresh"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check_body(resp, "refreshUserCredentials").await
    }

    /// GET /users/usage -> space used, split drive / backups / total (bytes).
    /// Mirrors og `storageClient.spaceUsageV2()`.
    pub async fn space_usage(&self, token: &str) -> Result<crate::models::SpaceUsage> {
        let resp = self
            .client
            .get(self.url("/users/usage"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "spaceUsage").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /users/limit -> the plan's total space limit in bytes (`maxSpaceBytes`).
    /// Mirrors og `storageClient.spaceLimitV2()`.
    pub async fn space_limit(&self, token: &str) -> Result<u64> {
        let resp = self
            .client
            .get(self.url("/users/limit"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "spaceLimit").await?;
        parse_space_limit(&v)
    }

    /// GET /files/limits -> the plan's file limits: the per-upload size cap and
    /// the versioning entitlement. Mirrors og
    /// `storageClient.getFileVersionLimits()`.
    ///
    /// og's node CLI reads only `maxUploadFileSize` from this (to reject an
    /// oversized upload before spending bandwidth on it); the versioning block
    /// is what drive-web gates its version-history UI on.
    ///
    /// There is no separate size-precheck endpoint to pair with this: og's SDK
    /// declares `POST /files/check-size-limit`, but it answers 404 on the live
    /// API, so this is the only way to learn the cap.
    pub async fn get_file_limits(&self, token: &str) -> Result<FileLimits> {
        let resp = self
            .client
            .get(self.url("/files/limits"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFileLimits").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET {payments}/products/tier -> the plan's human `label` (e.g. "Pro").
    /// Best-effort (separate API, og cli never calls it). **Unreliable for
    /// legacy plans**: those come back `label:"free"` regardless, so callers
    /// must corroborate with [`Self::user_subscription`] before trusting it.
    pub async fn user_tier(&self, token: &str) -> Result<Option<String>> {
        let url = format!("{}/products/tier", config::payments_api_url());
        let mut headers = base_headers();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}"))?);
        let resp = self.client.get(url).headers(headers).send_retry().await?;
        let v = Self::check(resp, "userTier").await?;
        Ok(v.get("label")
            .and_then(|l| l.as_str())
            .map(|s| s.to_string()))
    }

    /// GET {payments}/subscriptions -> the billing `type`: `free`, `lifetime`,
    /// or `subscription`. This is the authoritative plan signal (legacy lifetime
    /// accounts report `lifetime` here even while the tier endpoint mislabels
    /// them `free`). Best-effort; `None` on error/absent. Not workspace-scoped.
    pub async fn user_subscription(&self, token: &str) -> Result<Option<String>> {
        let url = format!("{}/subscriptions", config::payments_api_url());
        let mut headers = base_headers();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}"))?);
        let resp = self.client.get(url).headers(headers).send_retry().await?;
        let v = Self::check(resp, "userSubscription").await?;
        Ok(v.get("type").and_then(|t| t.as_str()).map(|s| s.to_string()))
    }

    /// GET /files/{uuid}/meta
    pub async fn get_file_meta(&self, token: &str, uuid: &str) -> Result<DriveFileData> {
        let resp = self
            .client
            .get(self.url(&format!("/files/{uuid}/meta")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFileMeta").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /files/{uuid}/meta — raw JSON, for the fields [`DriveFileData`]
    /// still doesn't type (`encryptVersion`, `sharings`, the numeric ids).
    pub async fn get_file_meta_value(&self, token: &str, uuid: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/files/{uuid}/meta")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check_body(resp, "getFileMeta").await
    }

    /// GET /files/meta?path=... — resolve an absolute Drive path to a file in a
    /// **single** request, instead of walking one listing per path component.
    /// Mirrors og `storageClient.getFileByPath`, which the node CLI uses for
    /// every WebDAV resource lookup.
    ///
    /// Path rules, confirmed against the live API:
    /// * the leading `/` is **required** — without it the server answers
    ///   `400 Invalid path provided`;
    /// * the file **extension is part of the path** (`/dir/notes.txt`, not
    ///   `/dir/notes`) — the bare stem answers `404 File not found`;
    /// * a missing file is a `404`, surfaced here as an `Err`.
    ///
    /// Not workspace-aware: og exposes no workspace-scoped variant, and this
    /// account had no workspace to verify one against, so callers holding a
    /// workspace-scoped client must keep using component-wise resolution.
    pub async fn get_file_by_path(&self, token: &str, path: &str) -> Result<DriveFileData> {
        let resp = self
            .client
            .get(self.meta_by_path_url("files", path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFileByPath").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /folders/meta?path=... — the folder counterpart of
    /// [`Self::get_file_by_path`]; same path rules (leading `/` required, a
    /// trailing `/` is tolerated, missing is a `404`).
    ///
    /// Returns [`FolderPathMeta`] rather than the usual folder value because
    /// this endpoint alone answers in snake_case — see that type's note.
    pub async fn get_folder_by_path(&self, token: &str, path: &str) -> Result<FolderPathMeta> {
        let resp = self
            .client
            .get(self.meta_by_path_url("folders", path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFolderByPath").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /users/public-key/{email} -> that user's public keys. Mirrors og
    /// `usersClient.getPublicKey`.
    ///
    /// This is the lookup any "share with someone" flow starts from: the item
    /// key gets wrapped to the recipient's key. Both are returned — the OpenPGP
    /// `ecc` key every account has, and the post-quantum `kyber` key hybrid
    /// accounts add (absent for ecc-only accounts).
    ///
    /// The email is percent-encoded, so a `+`-tagged address survives the round
    /// trip.
    pub async fn get_user_public_key(
        &self,
        token: &str,
        email: &str,
    ) -> Result<UserPublicKeyResponse> {
        let resp = self
            .client
            .get(self.url(&format!("/users/public-key/{}", encode_path(email))))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getUserPublicKey").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /files/{uuid}/versions -> the file's version history, newest first.
    /// Mirrors og `storageClient.getFileVersions`.
    ///
    /// **Versions are minted only for a fixed set of file types.** Replacing a
    /// file in place with [`Self::replace_file`] (`PUT /files/{uuid}`) archives
    /// the previous content as a version when the file's extension is `pdf`,
    /// `docx`, `xlsx` or `csv`, and stores nothing at all for any other type.
    /// That is the same set drive-web gates its version-history UI on
    /// (`ALLOWED_VERSIONING_EXTENSIONS` in
    /// `views/Drive/components/VersionHistory/utils`), but the backend enforces
    /// it too — the extension does not merely decide whether the UI offers the
    /// feature. `GET /files/limits` reports the plan entitlement
    /// (`versioning.enabled`) and says nothing about the extension rule.
    ///
    /// Verified live against the production API: a `.pdf`, a `.csv` and a
    /// `.docx` each produced exactly one version after a second in-place
    /// replace, while a `.txt` replaced the same way stayed at `200 []` however
    /// long it was polled. Entries carry `id`, `fileId` (the file's uuid),
    /// `networkFileId` (the archived content), `size`, `status`,
    /// `modificationTime`, `createdAt`/`updatedAt` and an `expiresAt` 30 days
    /// out — stored versions are not kept forever.
    ///
    /// So `200 []` for a file that was just replaced is a normal answer, not a
    /// sign that the feature is off: check the extension first.
    pub async fn get_file_versions(&self, token: &str, uuid: &str) -> Result<Vec<FileVersion>> {
        let resp = self
            .client
            .get(self.url(&format!("/files/{uuid}/versions")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFileVersions").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// DELETE /files/{uuid}/versions/{version_id} — drop one stored version.
    /// The file's current content is untouched. Mirrors og
    /// `storageClient.deleteFileVersion`. Verified live against a real version:
    /// the entry disappears from [`Self::get_file_versions`] and the file still
    /// serves the content it had before the call.
    pub async fn delete_file_version(
        &self,
        token: &str,
        uuid: &str,
        version_id: &str,
    ) -> Result<()> {
        let resp = self
            .client
            .delete(self.url(&format!("/files/{uuid}/versions/{version_id}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "deleteFileVersion").await?;
        Ok(())
    }

    /// POST /files/{uuid}/versions/{version_id}/restore — make a stored version
    /// the file's current content, keeping its uuid. Returns the updated file.
    /// Mirrors og `storageClient.restoreFileVersion`. Verified live against a
    /// real version: the file keeps its uuid, its content and `size` become the
    /// restored version's, its `fileId` becomes that version's `networkFileId`,
    /// and the restored entry leaves the history — the content it replaced is
    /// *not* archived in its place, so a restore is not itself undoable.
    pub async fn restore_file_version(
        &self,
        token: &str,
        uuid: &str,
        version_id: &str,
    ) -> Result<DriveFileData> {
        let resp = self
            .client
            .post(self.url(&format!("/files/{uuid}/versions/{version_id}/restore")))
            .headers(self.auth_headers(token)?)
            .json(&json!({}))
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "restoreFileVersion").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /folders/{uuid}/tree -> the folder's entire subtree (files plus
    /// recursively nested subfolders) in one request. Mirrors og
    /// `storageClient.getFolderTree`.
    ///
    /// This replaces a breadth-first walk that costs one paginated listing per
    /// folder — worth a lot for whole-tree work like sync or compare.
    ///
    /// **Only safe for bounded subtrees.** The backend builds the whole tree
    /// eagerly and gives up on big ones: verified working on a 31-file folder
    /// (nesting confirmed several levels deep), but the same call against a
    /// ~1000-file, 37 GB account root answered **HTTP 520** — an upstream
    /// failure, not a normal error body. Callers must be ready to fall back to
    /// paginated listing, and shouldn't reach for this on an arbitrary folder.
    /// [`Self::get_folder_stats`] is a cheap way to gauge size beforehand.
    ///
    /// **Dead endpoint:** the server now answers HTTP 410 `ENDPOINT_DEPRECATED`
    /// for every account. Kept only so the public API doesn't break.
    #[deprecated(
        note = "`GET /folders/{uuid}/tree` answers HTTP 410 ENDPOINT_DEPRECATED; use `list_folder_subfolders`/`list_folder_subfiles` per folder"
    )]
    #[allow(deprecated)]
    pub async fn get_folder_tree(&self, token: &str, uuid: &str) -> Result<crate::models::FolderTree> {
        let resp = self
            .client
            .get(self.url(&format!("/folders/{uuid}/tree")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFolderTree").await?;
        // The subtree is wrapped: `{ "tree": { ... } }`.
        let tree = v
            .get("tree")
            .cloned()
            .ok_or_else(|| anyhow!("getFolderTree: no `tree` in response"))?;
        Ok(serde_json::from_value(tree)?)
    }

    /// GET /folders/{uuid}/stats -> file count and total size for a subtree.
    /// Mirrors og `storageClient.getFolderStats`.
    ///
    /// Check [`FolderStats::is_file_count_exact`] /
    /// [`FolderStats::is_total_size_exact`] before presenting the numbers as
    /// precise — the backend estimates for large folders and clears the flags.
    pub async fn get_folder_stats(&self, token: &str, uuid: &str) -> Result<FolderStats> {
        let resp = self
            .client
            .get(self.url(&format!("/folders/{uuid}/stats")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFolderStats").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// POST /folders/content/{uuid}/files/existence -> those of `files` that
    /// already exist in the folder. Mirrors og
    /// `storageClient.checkDuplicatedFiles`.
    ///
    /// `files` is a list of `(plain_name, file_type)` pairs, where the type is
    /// the extension without the dot (`("notes", "txt")`). Answers with the
    /// full records of the ones that collide, so a caller can go straight to
    /// replacing them; an empty result means every name is free.
    ///
    /// Cheaper and more direct than listing the folder to look for collisions,
    /// which is what upload paths do today.
    pub async fn check_duplicate_files(
        &self,
        token: &str,
        folder_uuid: &str,
        files: &[(&str, &str)],
    ) -> Result<Vec<DriveFileData>> {
        let payload: Vec<Value> = files
            .iter()
            .map(|(name, ty)| json!({ "plainName": name, "type": ty }))
            .collect();
        let resp = self
            .client
            .post(self.url(&format!("/folders/content/{folder_uuid}/files/existence")))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "files": payload }))
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "checkDuplicateFiles").await?;
        let list = required_array(&v, "existentFiles", "checkDuplicateFiles")?;
        Ok(serde_json::from_value(Value::Array(list))?)
    }

    /// POST /folders/content/{uuid}/folders/existence -> those of `names` that
    /// already exist as subfolders. Mirrors og
    /// `storageClient.checkDuplicatedFolders`.
    ///
    /// Returns the raw records rather than a typed folder struct: core has no
    /// camelCase folder DTO yet, and the other folder reads here
    /// (`get_folder_meta`, the content listings) likewise hand back [`Value`].
    pub async fn check_duplicate_folders(
        &self,
        token: &str,
        folder_uuid: &str,
        names: &[&str],
    ) -> Result<Vec<Value>> {
        let resp = self
            .client
            .post(self.url(&format!("/folders/content/{folder_uuid}/folders/existence")))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "plainNames": names }))
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "checkDuplicateFolders").await?;
        required_array(&v, "existentFolders", "checkDuplicateFolders")
    }

    /// GET /files/recents?limit=N -> the account's most recently modified
    /// files, newest first, across every folder. Mirrors og
    /// `storageClient.getRecentFiles`.
    ///
    /// Entries carry the timestamps a listing does (`modificationTime`,
    /// `creationTime`, `createdAt`/`updatedAt`) plus `folderUuid` *and* the
    /// parent folder inlined under `folder` — [`DriveFileData::folder`] — so a
    /// caller can name where each file lives without a request per row. This
    /// is the only read that inlines the parent.
    pub async fn get_recent_files(&self, token: &str, limit: u32) -> Result<Vec<DriveFileData>> {
        let resp = self
            .client
            .get(self.url(&format!("/files/recents?limit={limit}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getRecentFiles").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /users/me/upload-status -> whether the account has ever uploaded a
    /// file. Mirrors og `storageClient.hasUploadedFiles`, which drive-web uses
    /// to tell a genuinely empty account from a still-loading one.
    pub async fn has_uploaded_files(&self, token: &str) -> Result<bool> {
        let resp = self
            .client
            .get(self.url("/users/me/upload-status"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "hasUploadedFiles").await?;
        v.get("hasUploadedFiles")
            .and_then(Value::as_bool)
            .ok_or_else(|| anyhow!("hasUploadedFiles: no `hasUploadedFiles` in the response"))
    }

    /// POST /fuzzy/{search} -> items whose name fuzzy-matches `query`, ranked
    /// best first. Mirrors og `storageClient.getGlobalSearchItems`.
    ///
    /// og moved this off `GET .../fuzzy/{search}?offset=N` in sdk 1.20.x: the
    /// parameters now travel as a JSON body ([`SearchFilters`]) so the new
    /// extension/size/date filters have somewhere to live. Pass
    /// [`SearchFilters::default()`] for an unfiltered first page.
    ///
    /// Workspace-aware: with a workspace active this searches that workspace's
    /// drive (`/workspaces/{id}/fuzzy/{search}`) rather than the personal one.
    /// The search term is percent-encoded, so a term containing `/`, `?` or `#`
    /// can't corrupt the path. A term that is empty, `.` or `..` is refused
    /// before sending: as a path segment URL parsing drops it or resolves it
    /// to the parent (`%2E` counts as a dot too, so encoding can't help), and
    /// the request would reach `/fuzzy/` or the API root instead.
    pub async fn global_search(
        &self,
        token: &str,
        query: &str,
        filters: &SearchFilters,
    ) -> Result<Vec<SearchResult>> {
        if matches!(query, "" | "." | "..") {
            return Err(anyhow!(
                "globalSearch: the search term {query:?} can't be sent as a path segment"
            ));
        }
        let search = encode_segment(query);
        let path = match &self.workspace {
            Some((id, _)) => format!("/workspaces/{id}/fuzzy/{search}"),
            None => format!("/fuzzy/{search}"),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .headers(self.auth_headers(token)?)
            .json(filters)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "globalSearch").await?;
        let list = required_array(&v, "data", "globalSearch")?;
        Ok(serde_json::from_value(Value::Array(list))?)
    }

    /// PUT /favorites/{item_type}/{uuid} -> mark a file or folder as a
    /// favorite. `item_type` is `"file"` or `"folder"`.
    ///
    /// Idempotent: favoriting an already-favorited item succeeds and creates no
    /// duplicate. Returns the item's resulting favorite state — the endpoint
    /// answers `{ "favorited": true }`, but is documented as a bodiless 200, so
    /// an empty response is read as success.
    pub async fn mark_favorite(&self, token: &str, item_type: &str, uuid: &str) -> Result<bool> {
        let resp = self
            .client
            .put(self.url(&format!("/favorites/{item_type}/{uuid}")))
            .headers(self.auth_headers(token)?)
            .json(&json!({}))
            .send_retry()
            .await?;
        let v = Self::check(resp, "markFavorite").await?;
        Ok(v.get("favorited").and_then(|f| f.as_bool()).unwrap_or(true))
    }

    /// DELETE /favorites/{item_type}/{uuid} -> drop a file or folder from the
    /// favorites. Idempotent like [`Self::mark_favorite`]: unfavoriting an item
    /// that isn't favorited is a successful no-op. Returns the resulting
    /// favorite state (`false` when the response carries no body).
    pub async fn unmark_favorite(&self, token: &str, item_type: &str, uuid: &str) -> Result<bool> {
        let resp = self
            .client
            .delete(self.url(&format!("/favorites/{item_type}/{uuid}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check(resp, "unmarkFavorite").await?;
        Ok(v.get("favorited").and_then(|f| f.as_bool()).unwrap_or(false))
    }

    /// GET /favorites?type=…&limit=…&offset=… -> one page of the account's
    /// favorited files *or* folders — the endpoint returns one kind per call,
    /// chosen by `item_type` (`"file"` or `"folder"`).
    ///
    /// `sort` is `uuid`, `plainName` or `updatedAt` and `order` is `ASC` or
    /// `DESC`; both are optional and left to the backend's default when `None`.
    /// Records come back raw: folders have no camelCase DTO in core (same
    /// reasoning as [`Self::check_duplicate_folders`]). For files, prefer the
    /// typed [`Self::get_favorite_files`].
    pub async fn get_favorites(
        &self,
        token: &str,
        item_type: &str,
        limit: u32,
        offset: u32,
        sort: Option<&str>,
        order: Option<&str>,
    ) -> Result<Vec<Value>> {
        let mut path = format!("/favorites?type={item_type}&limit={limit}&offset={offset}");
        if let Some(sort) = sort {
            path.push_str(&format!("&sort={sort}"));
        }
        if let Some(order) = order {
            path.push_str(&format!("&order={order}"));
        }
        let resp = self
            .client
            .get(self.url(&path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getFavorites").await?;
        v.as_array()
            .cloned()
            .ok_or_else(|| anyhow!("getFavorites: expected an array, got {v}"))
    }

    /// [`Self::get_favorites`] for files, decoded into [`DriveFileData`] — the
    /// same shape the folder listings hand back, so a favorites page can feed
    /// straight into a download.
    pub async fn get_favorite_files(
        &self,
        token: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<DriveFileData>> {
        let list = self
            .get_favorites(token, "file", limit, offset, None, None)
            .await?;
        Ok(serde_json::from_value(Value::Array(list))?)
    }

    /// GET folder ancestors — the chain from the folder itself (first element) up
    /// to the account/workspace root (last element, `parentUuid: null`). Each entry
    /// carries `uuid`/`plainName`/`parentUuid`. Workspace-aware
    /// (`/workspaces/{id}/folders/{uuid}/ancestors`).
    pub async fn get_folder_ancestors(&self, token: &str, uuid: &str) -> Result<Value> {
        let path = match &self.workspace {
            Some((id, _)) => format!("/workspaces/{id}/folders/{uuid}/ancestors"),
            None => format!("/folders/{uuid}/ancestors"),
        };
        let resp = self
            .client
            .get(self.url(&path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check_body(resp, "getFolderAncestors").await
    }

    /// POST /files (createFileEntryByUuid), or POST /workspaces/{id}/files when a
    /// workspace is active. The workspace variant omits `creationTime` and adds a
    /// `date` field (mirrors og workspaceClient.createFileEntry).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_file_entry(
        &self,
        token: &str,
        plain_name: &str,
        file_type: &str,
        size: u64,
        folder_uuid: &str,
        file_id: &str,
        bucket: &str,
        creation_time: &str,
        modification_time: &str,
    ) -> Result<DriveFileData> {
        let (path, body) = match &self.workspace {
            Some((id, _)) => (
                format!("/workspaces/{id}/files"),
                json!({
                    "name": plain_name,
                    "plainName": plain_name,
                    "type": file_type,
                    "size": size,
                    "folderUuid": folder_uuid,
                    "fileId": file_id,
                    "bucket": bucket,
                    "encryptVersion": "03-aes",
                    "modificationTime": modification_time,
                    "date": modification_time,
                }),
            ),
            None => (
                "/files".to_string(),
                json!({
                    "plainName": plain_name,
                    "type": file_type,
                    "size": size,
                    "folderUuid": folder_uuid,
                    "fileId": file_id,
                    "bucket": bucket,
                    "encryptVersion": "03-aes",
                    "creationTime": creation_time,
                    "modificationTime": modification_time,
                }),
            ),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .headers(self.auth_headers(token)?)
            .json(&body)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "createFileEntry").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// PUT /files/{uuid} — replace an existing file's content in place (keeps the
    /// same uuid/name/folder, swaps `fileId` + `size`). Mirrors og
    /// storage.replaceFile; avoids the 409 that createFileEntry raises for a
    /// duplicate name in the same folder.
    ///
    /// Sends no modification time, so the entry keeps its *previous*
    /// `modificationTime`; use [`Self::replace_file_with_mtime`] to set it.
    pub async fn replace_file(
        &self,
        token: &str,
        uuid: &str,
        file_id: &str,
        size: u64,
    ) -> Result<DriveFileData> {
        self.replace_file_with_mtime(token, uuid, file_id, size, None)
            .await
    }

    /// [`Self::replace_file`], also setting the entry's `modificationTime`
    /// (same string format as [`Self::create_file_entry`]'s). The server
    /// accepts the field on this request; without it a replaced file keeps the
    /// old content's modification time. `None` leaves it out of the body.
    pub async fn replace_file_with_mtime(
        &self,
        token: &str,
        uuid: &str,
        file_id: &str,
        size: u64,
        modification_time: Option<&str>,
    ) -> Result<DriveFileData> {
        let mut body = json!({ "fileId": file_id, "size": size });
        if let Some(mtime) = modification_time {
            body["modificationTime"] = json!(mtime);
        }
        let resp = self
            .client
            .put(self.url(&format!("/files/{uuid}")))
            .headers(self.auth_headers(token)?)
            .json(&body)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "replaceFile").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// Replace a file's content, tolerating the zero-byte case.
    ///
    /// A zero-byte file has no network object behind it — nothing is uploaded,
    /// so its `fileId` is the empty string. `POST /files` accepts that happily
    /// (creating an empty file works), but `PUT /files/{uuid}` answers an empty
    /// `fileId` with a 500, so truncating an existing Drive file to zero bytes
    /// can never go through `replace_file`. Fall back to trash-then-create for
    /// that one case: the old entry is trashed (recoverable, not permanently
    /// deleted) and a fresh empty entry takes over its name.
    ///
    /// If that create fails the trash is rolled back — some plans reject
    /// empty-file creation outright (HTTP 402), and without the rollback such
    /// an account would see a truncate leave its file in the trash instead of
    /// in place. Restoring is just a move back to the parent folder, the same
    /// thing an explicit "restore from trash" does.
    ///
    /// Note the uuid is NOT preserved on that path — the returned
    /// `DriveFileData` carries the new one, so callers holding a per-file uuid
    /// must adopt it instead of reusing what they passed in.
    ///
    /// `modification_time` only reaches the recreated entry: the in-place
    /// branch keeps the old one, as [`Self::replace_file`] does. Use
    /// [`Self::replace_file_or_recreate_with_mtime`] to set it on both.
    #[allow(clippy::too_many_arguments)]
    pub async fn replace_file_or_recreate(
        &self,
        token: &str,
        uuid: &str,
        file_id: &str,
        size: u64,
        plain_name: &str,
        file_type: &str,
        folder_uuid: &str,
        bucket: &str,
        creation_time: &str,
        modification_time: &str,
    ) -> Result<DriveFileData> {
        self.replace_or_recreate(
            token, uuid, file_id, size, plain_name, file_type, folder_uuid, bucket,
            creation_time, modification_time, false,
        )
        .await
    }

    /// [`Self::replace_file_or_recreate`] that also sends `modification_time`
    /// on the in-place replace ([`Self::replace_file_with_mtime`]), so the
    /// entry ends up with that modification time whichever branch runs.
    #[allow(clippy::too_many_arguments)]
    pub async fn replace_file_or_recreate_with_mtime(
        &self,
        token: &str,
        uuid: &str,
        file_id: &str,
        size: u64,
        plain_name: &str,
        file_type: &str,
        folder_uuid: &str,
        bucket: &str,
        creation_time: &str,
        modification_time: &str,
    ) -> Result<DriveFileData> {
        self.replace_or_recreate(
            token, uuid, file_id, size, plain_name, file_type, folder_uuid, bucket,
            creation_time, modification_time, true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn replace_or_recreate(
        &self,
        token: &str,
        uuid: &str,
        file_id: &str,
        size: u64,
        plain_name: &str,
        file_type: &str,
        folder_uuid: &str,
        bucket: &str,
        creation_time: &str,
        modification_time: &str,
        replace_sends_mtime: bool,
    ) -> Result<DriveFileData> {
        if !file_id.is_empty() {
            let mtime = replace_sends_mtime.then_some(modification_time);
            return self
                .replace_file_with_mtime(token, uuid, file_id, size, mtime)
                .await;
        }
        self.trash_items(token, json!([{ "uuid": uuid, "type": "file" }]))
            .await?;
        // The trashed original can keep holding its name for a moment after
        // the trash call returns (Internxt applies it asynchronously), so the
        // create may answer 409 "already exists". Wait and retry before giving up.
        let mut created;
        let mut delays = EMPTY_RECREATE_RETRY_MS.iter();
        loop {
            created = self
                .create_file_entry(
                    token,
                    plain_name,
                    file_type,
                    size,
                    folder_uuid,
                    file_id,
                    bucket,
                    creation_time,
                    modification_time,
                )
                .await;
            let conflict = matches!(&created, Err(e) if api_status(e) == Some(409));
            match delays.next() {
                Some(ms) if conflict => {
                    tokio::time::sleep(Duration::from_millis(*ms)).await;
                }
                _ => break,
            }
        }
        match created {
            Ok(created) => Ok(created),
            Err(e) => match self.move_file(token, uuid, folder_uuid).await {
                Ok(_) => Err(e.context(
                    "could not create the empty file; the original was restored from the trash",
                )),
                Err(restore) => Err(e.context(format!(
                    "could not create the empty file, and restoring the original from the trash \
                     also failed ({restore:#}) — it is still in the trash"
                ))),
            },
        }
    }

    /// POST /files/thumbnail — register a thumbnail for a file (mirrors og
    /// storage.createThumbnailEntryWithUUID). The thumbnail bytes must already be
    /// uploaded to the network; `bucket_file` is that network file id.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_thumbnail_entry(
        &self,
        token: &str,
        file_uuid: &str,
        thumbnail_type: &str,
        size: u64,
        max_width: u32,
        max_height: u32,
        bucket: &str,
        bucket_file: &str,
    ) -> Result<crate::models::Thumbnail> {
        let body = json!({
            "fileUuid": file_uuid,
            "type": thumbnail_type,
            "size": size,
            "maxWidth": max_width,
            "maxHeight": max_height,
            "bucketId": bucket,
            "bucketFile": bucket_file,
            "encryptVersion": "03-aes",
        });
        let resp = self
            .client
            .post(self.url("/files/thumbnail"))
            .headers(self.auth_headers(token)?)
            .json(&body)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "createThumbnailEntry").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /workspaces/ — available + pending workspaces (WorkspacesResponse).
    pub async fn get_workspaces(&self, token: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url("/workspaces/"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getWorkspaces").await
    }

    /// GET /workspaces/{id}/credentials — network creds + token header for a workspace.
    pub async fn get_workspace_credentials(&self, token: &str, workspace_id: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/workspaces/{workspace_id}/credentials")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check_body(resp, "getWorkspaceCredentials").await
    }

    // ---- Workspace administration ----
    //
    // These read the membership/quota side of a workspace, as opposed to the
    // credentials the transfer paths need. All of them hand back raw [`Value`]
    // rather than typed structs, on purpose: the account available for probing
    // belongs to **no workspace at all** (`GET /workspaces/` answers
    // `{"availableWorkspaces": [], "pendingWorkspaces": []}`), so every response
    // observed was an empty list. Typing them would mean transcribing og's
    // OpenAPI schema and presenting a guess as a contract. Raw values keep the
    // uncertainty visible, and match how the other workspace and folder reads
    // here already behave.
    //
    // The account-wide reads answer 200 with an empty body on an account with
    // no workspace: `/workspaces/`, `/workspaces/pending-setup` and
    // `/workspaces/invitations`.
    //
    // The `{workspace_id}`-scoped calls below exist and are reachable — each
    // answers `404 {"message":"Workspace not found"}` for an id the caller
    // cannot see, which is the handler talking, not the router: a genuinely
    // absent route answers `404 Cannot GET /api/workspaces/...` instead.
    // Confirmed for `/workspaces/{id}` and its `/members`, `/teams`, `/usage`,
    // `/usage/member` and `/credentials` children. What is still unverified is
    // the *shape* of a successful response — that needs a populated workspace.
    // Anyone with one should re-probe and promote these to real types.

    /// GET /workspaces/{id} -> a single workspace's details.
    /// Unverified — see the note above.
    pub async fn get_workspace(&self, token: &str, workspace_id: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/workspaces/{workspace_id}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getWorkspace").await
    }

    /// GET /workspaces/{id}/members -> the workspace's members.
    /// Unverified — see the note above.
    pub async fn get_workspace_members(&self, token: &str, workspace_id: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/workspaces/{workspace_id}/members")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getWorkspaceMembers").await
    }

    /// GET /workspaces/{id}/teams -> the workspace's teams.
    /// Unverified — see the note above.
    pub async fn get_workspace_teams(&self, token: &str, workspace_id: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/workspaces/{workspace_id}/teams")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getWorkspaceTeams").await
    }

    /// GET /workspaces/{id}/usage -> the workspace's overall space usage.
    /// Unverified — see the note above.
    pub async fn get_workspace_usage(&self, token: &str, workspace_id: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/workspaces/{workspace_id}/usage")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getWorkspaceUsage").await
    }

    /// GET /workspaces/{id}/usage/member -> the calling member's own usage
    /// within the workspace. Unverified — see the note above.
    pub async fn get_workspace_member_usage(
        &self,
        token: &str,
        workspace_id: &str,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/workspaces/{workspace_id}/usage/member")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getWorkspaceMemberUsage").await
    }

    /// GET /workspaces/pending-setup -> workspaces the caller owns that still
    /// need setting up. Answers `200 []` on an account with no workspaces.
    pub async fn get_pending_setup_workspaces(&self, token: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url("/workspaces/pending-setup"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getPendingSetupWorkspaces").await
    }

    /// GET /workspaces/invitations -> workspace invitations awaiting the
    /// caller's response. Answers `200 []` on an account with none.
    ///
    /// `limit` must be an integer in `1..=25` and `offset` must be >= 0; the
    /// API rejects anything else with a `400` listing the violated rules.
    pub async fn get_workspace_invitations(
        &self,
        token: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!(
                "/workspaces/invitations?limit={limit}&offset={offset}"
            )))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getWorkspaceInvitations").await
    }

    // ---- Sharings (read + revoke) ----
    //
    // Covers listing what is shared, inspecting one item's sharing, and
    // stopping a share. **Creating** a share is deliberately absent: it wraps
    // the item key to the recipient (or to a link password), which needs
    // crypto this crate doesn't have yet. That belongs in its own change.
    //
    // `item_type` throughout is `"file"` or `"folder"`, matching og's routes.
    //
    // The test account had nothing shared, so the list endpoints were verified
    // answering 200 with empty collections, and the per-item ones through their
    // error paths (`404 Item is not being shared`). Only `get_sharing_roles`
    // and `get_share_domains` returned real data, and they are the only two
    // given typed results here — the rest hand back raw [`Value`] rather than a
    // schema-derived guess.

    /// GET /sharings/roles -> the roles a share recipient can be given.
    /// Observed live: `EDITOR`, `READER`, `TEAM_MANAGER`.
    pub async fn get_sharing_roles(&self, token: &str) -> Result<Vec<SharingRole>> {
        let resp = self
            .client
            .get(self.url("/sharings/roles"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getSharingRoles").await?;
        Ok(serde_json::from_value(v)?)
    }

    /// GET /storage/share/domains -> the domains public share links may use.
    /// Returns the bare list (the wire shape wraps it in `{ "list": [...] }`).
    pub async fn get_share_domains(&self, token: &str) -> Result<Vec<String>> {
        let resp = self
            .client
            .get(self.url("/storage/share/domains"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "getShareDomains").await?;
        Ok(required_array(&v, "list", "getShareDomains")?
            .iter()
            .filter_map(|d| d.as_str().map(|s| s.to_string()))
            .collect())
    }

    /// GET /sharings/files -> files the caller has shared. Paginated.
    /// `order_by` takes og's `field:DIRECTION` form, e.g. `createdAt:DESC`.
    pub async fn get_shared_files(
        &self,
        token: &str,
        page: u32,
        per_page: u32,
        order_by: &str,
    ) -> Result<Value> {
        self.sharings_page(token, "files", page, per_page, order_by)
            .await
    }

    /// GET /sharings/folders -> folders the caller has shared. Paginated.
    /// See [`Self::get_shared_files`] for `order_by`.
    pub async fn get_shared_folders(
        &self,
        token: &str,
        page: u32,
        per_page: u32,
        order_by: &str,
    ) -> Result<Value> {
        self.sharings_page(token, "folders", page, per_page, order_by)
            .await
    }

    async fn sharings_page(
        &self,
        token: &str,
        kind: &str,
        page: u32,
        per_page: u32,
        order_by: &str,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!(
                "/sharings/{kind}?page={page}&perPage={per_page}&orderBy={}",
                encode_path(order_by)
            )))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getSharings").await
    }

    /// GET /sharings/shared-with-me/folders -> folders other people shared with
    /// the caller. Paginated.
    pub async fn get_shared_with_me_folders(
        &self,
        token: &str,
        page: u32,
        per_page: u32,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!(
                "/sharings/shared-with-me/folders?page={page}&perPage={per_page}"
            )))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getSharedWithMeFolders").await
    }

    /// GET /sharings/shared-by-me/folders -> folders the caller has shared out.
    /// Paginated.
    pub async fn get_shared_by_me_folders(
        &self,
        token: &str,
        page: u32,
        per_page: u32,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!(
                "/sharings/shared-by-me/folders?page={page}&perPage={per_page}"
            )))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getSharedByMeFolders").await
    }

    /// GET /sharings/invites -> sharing invitations awaiting the caller.
    pub async fn get_sharing_invites(
        &self,
        token: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!(
                "/sharings/invites?limit={limit}&offset={offset}"
            )))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getSharingInvites").await
    }

    /// GET /sharings/{item_type}/{item_id}/info -> details of how one item is
    /// shared. An item that isn't shared answers `404 Item is not being
    /// shared`, surfaced here as an `Err` — that's the normal "not shared"
    /// signal, not a transport failure.
    pub async fn get_item_sharing_info(
        &self,
        token: &str,
        item_type: &str,
        item_id: &str,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/sharings/{item_type}/{item_id}/info")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getItemSharingInfo").await
    }

    /// GET /sharings/{item_type}/{item_id}/type -> whether the item is shared
    /// publicly or privately. Same `404` behaviour as
    /// [`Self::get_item_sharing_info`].
    pub async fn get_item_sharing_type(
        &self,
        token: &str,
        item_type: &str,
        item_id: &str,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/sharings/{item_type}/{item_id}/type")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getItemSharingType").await
    }

    /// GET /sharings/{item_type}/{item_id}/invites -> people invited to this
    /// item. Unlike `info`/`type`, an unshared item answers `200 []` rather
    /// than 404.
    pub async fn get_item_sharing_invites(
        &self,
        token: &str,
        item_type: &str,
        item_id: &str,
    ) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/sharings/{item_type}/{item_id}/invites")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getItemSharingInvites").await
    }

    /// DELETE /sharings/{item_type}/{item_id} -> stop sharing an item.
    ///
    /// **Idempotent**: revoking an item that isn't shared succeeds rather than
    /// erroring — verified live against an unshared folder. So an `Ok` here
    /// means "not shared any more", not "a share was actually removed"; check
    /// [`Self::get_item_sharing_info`] first if you need to tell those apart.
    ///
    /// Only that no-op path was exercised. Revoking a *real* share was not
    /// tested, since creating one needs the crypto this change deliberately
    /// leaves out.
    pub async fn stop_sharing(&self, token: &str, item_type: &str, item_id: &str) -> Result<()> {
        let resp = self
            .client
            .delete(self.url(&format!("/sharings/{item_type}/{item_id}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "stopSharing").await?;
        Ok(())
    }

    /// GET /auth/logout (best effort; invalidates the session token server-side).
    pub async fn logout(&self, token: &str) -> Result<()> {
        let resp = self
            .client
            .get(self.url("/auth/logout"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "logout").await?;
        Ok(())
    }

    /// GET /folders/{uuid}/meta
    pub async fn get_folder_meta(&self, token: &str, uuid: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url(&format!("/folders/{uuid}/meta")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check_body(resp, "getFolderMeta").await
    }

    /// One page of subfolders (returns `.folders`/`.result`). Personal endpoint is
    /// `/folders/content/{uuid}/folders/`; workspace is `/workspaces/{id}/folders/{uuid}/folders/`.
    #[deprecated(
        since = "0.2.0",
        note = "the personal offset endpoint is deprecated upstream; use `folder_subfolders_page` or `list_folder_subfolders`"
    )]
    pub async fn get_folder_subfolders(
        &self,
        token: &str,
        uuid: &str,
        offset: u32,
    ) -> Result<Value> {
        let path = match &self.workspace {
            Some((id, _)) => {
                format!("/workspaces/{id}/folders/{uuid}/folders/?offset={offset}&limit=50")
            }
            None => format!(
                "/folders/content/{uuid}/folders/?offset={offset}&limit=50&sort=plainName&order=ASC"
            ),
        };
        let resp = self
            .client
            .get(self.url(&path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getFolderFolders").await
    }

    /// One page of files (returns `.files`/`.result`). Personal endpoint is
    /// `/folders/content/{uuid}/files/`; workspace is `/workspaces/{id}/folders/{uuid}/files/`.
    #[deprecated(
        since = "0.2.0",
        note = "the personal offset endpoint is deprecated upstream; use `folder_subfiles_page` or `list_folder_subfiles`"
    )]
    pub async fn get_folder_subfiles(
        &self,
        token: &str,
        uuid: &str,
        offset: u32,
    ) -> Result<Value> {
        let path = match &self.workspace {
            Some((id, _)) => {
                format!("/workspaces/{id}/folders/{uuid}/files/?offset={offset}&limit=50")
            }
            None => format!(
                "/folders/content/{uuid}/files/?offset={offset}&limit=50&sort=plainName&order=ASC"
            ),
        };
        let resp = self
            .client
            .get(self.url(&path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getFolderFiles").await
    }

    /// One page of a folder's subfolders. Start with `from = None`, then pass
    /// back [`ListingPage::next`] until it is `None`.
    ///
    /// Personal drive: `GET /folders/v2/content/{uuid}/folders` (cursor, up to
    /// [`CURSOR_PAGE_LIMIT`] per page, sorted by plainName, only `EXISTS` items),
    /// as og's `getFolderFoldersByUuidWithCursor`. Workspace: the offset endpoint
    /// `/workspaces/{id}/folders/{uuid}/folders/` (no cursor variant exists), with
    /// non-`EXISTS` items dropped so both contexts return the same thing.
    pub async fn folder_subfolders_page(
        &self,
        token: &str,
        uuid: &str,
        from: Option<&PageCursor>,
    ) -> Result<ListingPage> {
        self.folder_content_page(token, uuid, ContentKind::Folders, from)
            .await
    }

    /// One page of a folder's files; see [`DriveApi::folder_subfolders_page`].
    /// Personal drive: `GET /folders/v2/content/{uuid}/files` with
    /// `withThumbnails=true`, so `thumbnails[]` stays populated as it was on the
    /// old offset endpoint.
    pub async fn folder_subfiles_page(
        &self,
        token: &str,
        uuid: &str,
        from: Option<&PageCursor>,
    ) -> Result<ListingPage> {
        self.folder_content_page(token, uuid, ContentKind::Files, from)
            .await
    }

    /// Every subfolder of a folder (all pages of [`DriveApi::folder_subfolders_page`]).
    pub async fn list_folder_subfolders(&self, token: &str, uuid: &str) -> Result<Vec<Value>> {
        self.collect_content(token, uuid, ContentKind::Folders).await
    }

    /// Every file in a folder (all pages of [`DriveApi::folder_subfiles_page`]).
    pub async fn list_folder_subfiles(&self, token: &str, uuid: &str) -> Result<Vec<Value>> {
        self.collect_content(token, uuid, ContentKind::Files).await
    }

    async fn collect_content(&self, token: &str, uuid: &str, kind: ContentKind) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut from: Option<PageCursor> = None;
        let mut guard = PageGuard::default();
        loop {
            let page = self
                .folder_content_page(token, uuid, kind, from.as_ref())
                .await?;
            out.extend(page.items);
            match page.next {
                Some(next) => {
                    guard.advance("folder listing", &next)?;
                    from = Some(next);
                }
                None => return Ok(out),
            }
        }
    }

    async fn folder_content_page(
        &self,
        token: &str,
        uuid: &str,
        kind: ContentKind,
        from: Option<&PageCursor>,
    ) -> Result<ListingPage> {
        let key = kind.key();
        let ctx = match kind {
            ContentKind::Files => "getFolderFiles",
            ContentKind::Folders => "getFolderFolders",
        };
        match &self.workspace {
            Some((id, _)) => {
                let offset = match from {
                    None => 0,
                    Some(PageCursor::Offset(o)) => *o,
                    Some(PageCursor::Cursor(_)) => {
                        return Err(anyhow!("workspace listings are offset-paginated, got a cursor"))
                    }
                };
                let path = format!(
                    "/workspaces/{id}/folders/{uuid}/{key}/?offset={offset}&limit={OFFSET_PAGE_LIMIT}"
                );
                let resp = self
                    .client
                    .get(self.url(&path))
                    .headers(self.auth_headers(token)?)
                    .send_retry()
                    .await?;
                let page = Self::check_body(resp, ctx).await?;
                let raw = page_items(&page, key)?;
                let got = raw.len() as u32;
                let next = (got >= OFFSET_PAGE_LIMIT).then(|| PageCursor::Offset(offset + got));
                Ok(ListingPage {
                    items: raw.into_iter().filter(item_is_live).collect(),
                    next,
                })
            }
            None => {
                let cursor = match from {
                    None => None,
                    Some(PageCursor::Cursor(c)) => Some(c.as_str()),
                    Some(PageCursor::Offset(_)) => {
                        return Err(anyhow!("personal listings are cursor-paginated, got an offset"))
                    }
                };
                let limit = CURSOR_PAGE_LIMIT.to_string();
                let mut query: Vec<(&str, &str)> = vec![("limit", &limit), ("order", "ASC")];
                if kind == ContentKind::Files {
                    query.push(("withThumbnails", "true"));
                }
                if let Some(c) = cursor {
                    query.push(("cursor", c));
                }
                let resp = self
                    .client
                    .get(self.url(&format!(
                        "/folders/v2/content/{uuid}/{key}{}",
                        query_string(&query)
                    )))
                    .headers(self.auth_headers(token)?)
                    .send_retry()
                    .await?;
                let page = Self::check_body(resp, ctx).await?;
                Ok(ListingPage {
                    items: cursor_page_items(&page, key)?
                        .into_iter()
                        .filter(item_is_live)
                        .collect(),
                    next: next_cursor(&page)?,
                })
            }
        }
    }

    /// Create a folder by parent uuid. Routes to `/workspaces/{id}/folders` when
    /// a workspace is active (payload uses `name` instead of `plainName`).
    pub async fn create_folder(
        &self,
        token: &str,
        plain_name: &str,
        parent_folder_uuid: &str,
    ) -> Result<Value> {
        let (path, body) = match &self.workspace {
            Some((id, _)) => (
                format!("/workspaces/{id}/folders"),
                json!({ "name": plain_name, "parentFolderUuid": parent_folder_uuid }),
            ),
            None => (
                "/folders".to_string(),
                json!({ "plainName": plain_name, "parentFolderUuid": parent_folder_uuid }),
            ),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .headers(self.auth_headers(token)?)
            .json(&body)
            .send_retry()
            .await?;
        let v = Self::check_body(resp, "createFolder").await?;
        // The new uuid is what callers build on (as the parent of the next
        // create); never let a reply without one pass as success.
        match v.get("uuid").and_then(Value::as_str) {
            Some(uuid) if !uuid.is_empty() => Ok(v),
            _ => Err(anyhow!("createFolder: no folder uuid in the response")),
        }
    }

    /// PATCH /folders/{uuid} — move folder into a destination folder.
    pub async fn move_folder(&self, token: &str, uuid: &str, destination: &str) -> Result<Value> {
        let resp = self
            .client
            .patch(self.url(&format!("/folders/{uuid}")))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "destinationFolder": destination }))
            .send_retry()
            .await?;
        Self::check(resp, "moveFolder").await
    }

    /// PATCH /files/{uuid} — move file into a destination folder.
    pub async fn move_file(&self, token: &str, uuid: &str, destination: &str) -> Result<Value> {
        let resp = self
            .client
            .patch(self.url(&format!("/files/{uuid}")))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "destinationFolder": destination }))
            .send_retry()
            .await?;
        Self::check(resp, "moveFile").await
    }

    /// PUT /folders/{uuid}/meta — rename folder.
    pub async fn rename_folder(&self, token: &str, uuid: &str, plain_name: &str) -> Result<()> {
        let resp = self
            .client
            .put(self.url(&format!("/folders/{uuid}/meta")))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "plainName": plain_name }))
            .send_retry()
            .await?;
        Self::check(resp, "renameFolder").await?;
        Ok(())
    }

    /// PUT /files/{uuid}/meta — rename file (plainName + type).
    pub async fn rename_file(
        &self,
        token: &str,
        uuid: &str,
        plain_name: &str,
        file_type: &str,
    ) -> Result<()> {
        let resp = self
            .client
            .put(self.url(&format!("/files/{uuid}/meta")))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "plainName": plain_name, "type": file_type }))
            .send_retry()
            .await?;
        Self::check(resp, "renameFile").await?;
        Ok(())
    }

    /// POST /storage/trash/add — move items to trash. `items` = [{uuid,type}].
    pub async fn trash_items(&self, token: &str, items: Value) -> Result<()> {
        let resp = self
            .client
            .post(self.url("/storage/trash/add"))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "items": items }))
            .send_retry()
            .await?;
        Self::check(resp, "trashItems").await?;
        Ok(())
    }

    /// One page of trash; `kind` is "files" or "folders". Personal uses
    /// `/storage/trash/paginated`; workspace uses `/workspaces/{id}/trash` with a
    /// singular `type` (`file`/`folder`).
    #[deprecated(
        since = "0.2.0",
        note = "og moved trash listing to the cursor sync endpoints; use `trash_page` or `list_trash`"
    )]
    pub async fn trash_paginated(&self, token: &str, kind: &str, offset: u32) -> Result<Value> {
        let path = match &self.workspace {
            Some((id, _)) => {
                let ws_type = if kind == "folders" { "folder" } else { "file" };
                format!("/workspaces/{id}/trash?offset={offset}&limit=50&type={ws_type}")
            }
            None => {
                format!("/storage/trash/paginated?limit=50&offset={offset}&type={kind}&root=true")
            }
        };
        let resp = self
            .client
            .get(self.url(&path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getTrashPaginated").await
    }

    /// One page of trashed `kind` items (`"files"` or `"folders"`). Start with
    /// `from = None`, then pass back [`ListingPage::next`] until it is `None`.
    ///
    /// Personal drive: `GET /files/sync` / `GET /folders/sync` with
    /// `status=TRASHED`, starting at `updatedAt=1970-01-01T00:00:00.000Z`, then
    /// following `nextCursor` (og `TrashService.getTrashedFiles/Folders`, which
    /// replaced `/storage/trash/paginated`). Workspace: the offset endpoint
    /// `/workspaces/{id}/trash` (no cursor variant exists).
    pub async fn trash_page(
        &self,
        token: &str,
        kind: &str,
        from: Option<&PageCursor>,
    ) -> Result<ListingPage> {
        let key = match kind {
            "files" => "files",
            "folders" => "folders",
            other => return Err(anyhow!("unknown trash kind {other:?} (expected files or folders)")),
        };
        match &self.workspace {
            Some((id, _)) => {
                let offset = match from {
                    None => 0,
                    Some(PageCursor::Offset(o)) => *o,
                    Some(PageCursor::Cursor(_)) => {
                        return Err(anyhow!("workspace trash is offset-paginated, got a cursor"))
                    }
                };
                let ws_type = if key == "folders" { "folder" } else { "file" };
                let path = format!(
                    "/workspaces/{id}/trash?offset={offset}&limit={OFFSET_PAGE_LIMIT}&type={ws_type}"
                );
                let resp = self
                    .client
                    .get(self.url(&path))
                    .headers(self.auth_headers(token)?)
                    .send_retry()
                    .await?;
                let page = Self::check_body(resp, "getTrashPaginated").await?;
                let items = page_items(&page, key)?;
                let got = items.len() as u32;
                // The workspace trash endpoint has been seen to return short
                // pages mid-listing, so only an empty page ends it (as before).
                let next = (got > 0).then(|| PageCursor::Offset(offset + got));
                Ok(ListingPage { items, next })
            }
            None => {
                let limit = CURSOR_PAGE_LIMIT.to_string();
                let mut query: Vec<(&str, &str)> =
                    vec![("status", "TRASHED"), ("limit", &limit)];
                match from {
                    None => query.push(("updatedAt", TRASH_SCAN_FROM)),
                    Some(PageCursor::Cursor(c)) => query.push(("cursor", c)),
                    Some(PageCursor::Offset(_)) => {
                        return Err(anyhow!("personal trash is cursor-paginated, got an offset"))
                    }
                }
                let resp = self
                    .client
                    .get(self.url(&format!("/{key}/sync{}", query_string(&query))))
                    .headers(self.auth_headers(token)?)
                    .send_retry()
                    .await?;
                let page = Self::check_body(resp, "getTrashSync").await?;
                Ok(ListingPage {
                    items: cursor_page_items(&page, key)?,
                    next: next_cursor(&page)?,
                })
            }
        }
    }

    /// Every trashed `kind` item (`"files"` or `"folders"`): all pages of
    /// [`DriveApi::trash_page`].
    pub async fn list_trash(&self, token: &str, kind: &str) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut from: Option<PageCursor> = None;
        let mut guard = PageGuard::default();
        loop {
            let page = self.trash_page(token, kind, from.as_ref()).await?;
            out.extend(page.items);
            match page.next {
                Some(next) => {
                    guard.advance("trash listing", &next)?;
                    from = Some(next);
                }
                None => return Ok(out),
            }
        }
    }

    /// Empty the trash permanently. Personal: DELETE /storage/trash/all;
    /// workspace: DELETE /workspaces/{id}/trash.
    pub async fn clear_trash(&self, token: &str) -> Result<()> {
        let path = match &self.workspace {
            Some((id, _)) => format!("/workspaces/{id}/trash"),
            None => "/storage/trash/all".to_string(),
        };
        let resp = self
            .client
            .delete(self.url(&path))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "clearTrash").await?;
        Ok(())
    }

    /// DELETE /files/{uuid} — permanently delete a file.
    pub async fn delete_file(&self, token: &str, uuid: &str) -> Result<()> {
        let resp = self
            .client
            .delete(self.url(&format!("/files/{uuid}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "deleteFile").await?;
        Ok(())
    }

    /// DELETE /folders/{uuid} — permanently delete a folder.
    pub async fn delete_folder(&self, token: &str, uuid: &str) -> Result<()> {
        let resp = self
            .client
            .delete(self.url(&format!("/folders/{uuid}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "deleteFolder").await?;
        Ok(())
    }

    // ---- backups ----
    //
    // The desktop app represents each backed-up device as a special Drive
    // folder ("device as folder"): `GET /backup/deviceAsFolder` lists them,
    // and browsing/downloading what's backed up is just ordinary folder
    // listing/download against that folder's uuid — no dedicated endpoints or
    // client-side decryption needed beyond what folders already require
    // (names are stored server-side plaintext, like other Drive folders).
    // Personal-account only: backups have no workspace-scoped variant.

    /// GET /backup/deviceAsFolder — list backup devices (each a Drive folder).
    pub async fn get_backup_devices(&self, token: &str) -> Result<Value> {
        let resp = self
            .client
            .get(self.url("/backup/deviceAsFolder"))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "getBackupDevices").await
    }

    /// POST /backup/deviceAsFolder — create a backup device (a new Drive
    /// folder registered as a device). Lets a headless/scripted `ixr` upload
    /// register itself as a backup device without the desktop app.
    pub async fn create_backup_device(&self, token: &str, name: &str) -> Result<Value> {
        let resp = self
            .client
            .post(self.url("/backup/deviceAsFolder"))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "deviceName": name }))
            .send_retry()
            .await?;
        Self::check_body(resp, "createBackupDevice").await
    }

    /// PATCH /backup/deviceAsFolder/{uuid} — rename a backup device.
    pub async fn rename_backup_device(&self, token: &str, uuid: &str, name: &str) -> Result<Value> {
        let resp = self
            .client
            .patch(self.url(&format!("/backup/deviceAsFolder/{uuid}")))
            .headers(self.auth_headers(token)?)
            .json(&json!({ "deviceName": name }))
            .send_retry()
            .await?;
        Self::check(resp, "renameBackupDevice").await
    }

    /// DELETE /backup/deviceAsFolder/{uuid} — delete a backup device and
    /// everything backed up to it. Same call the desktop app's own "delete
    /// device" action makes; unlike Drive files/folders, backups have no
    /// trash to recover from, so this is effectively permanent.
    pub async fn delete_backup_device(&self, token: &str, uuid: &str) -> Result<()> {
        let resp = self
            .client
            .delete(self.url(&format!("/backup/deviceAsFolder/{uuid}")))
            .headers(self.auth_headers(token)?)
            .send_retry()
            .await?;
        Self::check(resp, "deleteBackupDevice").await?;
        Ok(())
    }
}

/// Backoff for re-creating an emptied file while its trashed predecessor still
/// holds the name (~3.5 s in total).
const EMPTY_RECREATE_RETRY_MS: [u64; 4] = [250, 500, 1000, 2000];

/// The upstream HTTP status of an engine error, when it came from the API.
pub fn api_status(err: &anyhow::Error) -> Option<u16> {
    err.chain()
        .find_map(|c| c.downcast_ref::<ApiError>())
        .map(ApiError::status_code)
}

#[cfg(test)]
mod tests {
    use super::{encode_path, encode_segment, query_string, DriveApi, ListingPage, PageCursor};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Serves `bodies` (all 200 JSON) on sequential connections and records each
    /// request line (`GET /path?query HTTP/1.1`).
    fn recording_server(bodies: Vec<&'static str>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for body in bodies {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&buf);
                seen2.lock().unwrap().push(req.lines().next().unwrap_or_default().to_string());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn api_at(base: String, workspace: Option<(&str, &str)>) -> DriveApi {
        DriveApi {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            base,
            workspace: workspace.map(|(a, b)| (a.to_string(), b.to_string())),
        }
    }

    #[test]
    fn query_string_percent_encodes_values() {
        assert_eq!(
            query_string(&[("limit", "1000"), ("cursor", "ab+c/d==")]),
            "?limit=1000&cursor=ab%2Bc%2Fd%3D%3D"
        );
    }

    #[tokio::test]
    async fn personal_listing_follows_cursor_and_drops_non_exists() {
        let (base, seen) = recording_server(vec![
            r#"{"files":[{"uuid":"a","status":"EXISTS"},{"uuid":"t","status":"TRASHED"}],"nextCursor":"c+1"}"#,
            r#"{"files":[{"uuid":"b","status":"EXISTS"}],"nextCursor":null}"#,
        ]);
        let api = api_at(base, None);
        let items = api.list_folder_subfiles("tok", "parent").await.unwrap();
        let uuids: Vec<_> = items.iter().map(|i| i["uuid"].as_str().unwrap()).collect();
        assert_eq!(uuids, ["a", "b"]);
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[0],
            "GET /folders/v2/content/parent/files?limit=1000&order=ASC&withThumbnails=true HTTP/1.1"
        );
        assert_eq!(
            seen[1],
            "GET /folders/v2/content/parent/files?limit=1000&order=ASC&withThumbnails=true&cursor=c%2B1 HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn personal_folder_page_has_no_thumbnail_flag() {
        let (base, seen) = recording_server(vec![r#"{"folders":[],"nextCursor":null}"#]);
        let page: ListingPage = api_at(base, None)
            .folder_subfolders_page("tok", "p", None)
            .await
            .unwrap();
        assert!(page.items.is_empty() && page.next.is_none());
        assert_eq!(
            seen.lock().unwrap()[0],
            "GET /folders/v2/content/p/folders?limit=1000&order=ASC HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn workspace_listing_stays_offset_paginated() {
        let full: String = format!(
            r#"{{"result":[{}]}}"#,
            (0..50)
                .map(|i| format!(r#"{{"uuid":"f{i}","status":"EXISTS"}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let full: &'static str = Box::leak(full.into_boxed_str());
        let (base, seen) = recording_server(vec![full, r#"{"result":[{"uuid":"last"}]}"#]);
        let items = api_at(base, Some(("ws", "wstok")))
            .list_folder_subfolders("tok", "p")
            .await
            .unwrap();
        assert_eq!(items.len(), 51);
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], "GET /workspaces/ws/folders/p/folders/?offset=0&limit=50 HTTP/1.1");
        assert_eq!(seen[1], "GET /workspaces/ws/folders/p/folders/?offset=50&limit=50 HTTP/1.1");
    }

    #[tokio::test]
    async fn personal_trash_uses_sync_endpoint() {
        let (base, seen) = recording_server(vec![
            r#"{"folders":[{"uuid":"x","status":"TRASHED"}],"nextCursor":"n1"}"#,
            r#"{"folders":[],"nextCursor":null}"#,
        ]);
        let items = api_at(base, None).list_trash("tok", "folders").await.unwrap();
        assert_eq!(items.len(), 1);
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[0],
            "GET /folders/sync?status=TRASHED&limit=1000&updatedAt=1970-01-01T00%3A00%3A00.000Z HTTP/1.1"
        );
        assert_eq!(seen[1], "GET /folders/sync?status=TRASHED&limit=1000&cursor=n1 HTTP/1.1");
    }

    #[tokio::test]
    async fn repeated_cursor_is_an_error_not_a_hang() {
        let (base, _) = recording_server(vec![
            r#"{"files":[],"nextCursor":"same"}"#,
            r#"{"files":[],"nextCursor":"same"}"#,
        ]);
        let err = api_at(base, None)
            .list_folder_subfiles("tok", "p")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not advance"));
    }

    #[tokio::test]
    async fn trash_rejects_unknown_kind() {
        let api = api_at("http://127.0.0.1:9".into(), None);
        assert!(api.trash_page("tok", "items", None).await.is_err());
    }

    #[tokio::test]
    async fn cursor_cycle_is_an_error() {
        let (base, _) = recording_server(vec![
            r#"{"files":[],"nextCursor":"A"}"#,
            r#"{"files":[],"nextCursor":"B"}"#,
            r#"{"files":[],"nextCursor":"A"}"#,
        ]);
        let err = api_at(base, None)
            .list_folder_subfiles("tok", "p")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not advance"), "{err}");
    }

    #[tokio::test]
    async fn malformed_cursor_page_is_an_error_not_empty() {
        for body in [
            r#"{"result":[]}"#,
            r#"{"files":null,"nextCursor":null}"#,
            r#"{"files":[],"nextCursor":42}"#,
        ] {
            let (base, _) = recording_server(vec![body]);
            let err = api_at(base, None)
                .list_folder_subfiles("tok", "p")
                .await
                .unwrap_err();
            assert!(err.to_string().contains("unusable page"), "{body}: {err}");
        }
    }

    #[tokio::test]
    async fn personal_file_trash_uses_files_sync() {
        let (base, seen) = recording_server(vec![r#"{"files":[{"uuid":"f"}],"nextCursor":""}"#]);
        let items = api_at(base, None).list_trash("tok", "files").await.unwrap();
        assert_eq!(items.len(), 1);
        assert!(seen.lock().unwrap()[0].starts_with("GET /files/sync?status=TRASHED&limit=1000&updatedAt="));
    }

    #[tokio::test]
    async fn workspace_trash_pages_until_empty() {
        let (base, seen) = recording_server(vec![
            r#"{"result":[{"uuid":"a"},{"uuid":"b"}]}"#,
            r#"{"result":[]}"#,
        ]);
        let items = api_at(base, Some(("ws", "wstok")))
            .list_trash("tok", "files")
            .await
            .unwrap();
        assert_eq!(items.len(), 2);
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], "GET /workspaces/ws/trash?offset=0&limit=50&type=file HTTP/1.1");
        assert_eq!(seen[1], "GET /workspaces/ws/trash?offset=2&limit=50&type=file HTTP/1.1");
    }

    /// Workspace pages (never verified against a live workspace) accept every
    /// plausible shape, but garbage is still an error naming the keys seen.
    #[tokio::test]
    async fn workspace_page_shapes() {
        let item = r#"{"uuid":"a","status":"EXISTS"}"#;
        for (body, want) in [
            (format!(r#"{{"files":[{item}]}}"#), 1),
            (format!(r#"{{"result":[{item}]}}"#), 1),
            (format!("[{item}]"), 1),
            (r#"{"files":null}"#.to_string(), 0),
        ] {
            let body: &'static str = Box::leak(body.into_boxed_str());
            let (base, _) = recording_server(vec![body]);
            let items = api_at(base, Some(("ws", "t")))
                .list_folder_subfiles("tok", "p")
                .await
                .unwrap_or_else(|e| panic!("{body}: {e:#}"));
            assert_eq!(items.len(), want, "{body}");
        }
        for (body, keys) in [
            (r#"{"files":"x","other":"value-not-key"}"#, Some("[files, other]")),
            (r#"{"result":null}"#, Some("[result]")),
            ("42", None),
        ] {
            let (base, _) = recording_server(vec![body]);
            let err = api_at(base, Some(("ws", "t")))
                .list_folder_subfiles("tok", "p")
                .await
                .unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("unusable page"), "{body}: {msg}");
            assert!(!msg.contains("value-not-key"), "{body}: values leaked: {msg}");
            if let Some(keys) = keys {
                assert!(msg.contains(keys), "{body}: {msg}");
            }
        }
        // The trash pages take the same shapes.
        let (base, _) = recording_server(vec![r#"[{"uuid":"a"}]"#, r#"{"files":null}"#]);
        let items = api_at(base, Some(("ws", "t"))).list_trash("tok", "files").await.unwrap();
        assert_eq!(items.len(), 1);
    }

    /// `maxSpaceBytes` may be a number or a numeric string; absent, null or
    /// non-numeric is an error, never a 0-byte plan.
    #[tokio::test]
    async fn space_limit_accepts_number_or_numeric_string() {
        for (body, want) in [
            (r#"{"maxSpaceBytes":1099511627776}"#, 1099511627776u64),
            (r#"{"maxSpaceBytes":"1099511627776"}"#, 1099511627776),
            (r#"{"maxSpaceBytes":2.0e9}"#, 2_000_000_000),
        ] {
            let (base, _) = recording_server(vec![body]);
            let got = api_at(base, None).space_limit("tok").await;
            assert_eq!(got.unwrap_or_else(|e| panic!("{body}: {e:#}")), want, "{body}");
        }
        for (body, needle) in [
            ("{}", "no `maxSpaceBytes`"),
            (r#"{"maxSpaceBytes":null}"#, "is null"),
            (r#"{"maxSpaceBytes":"lots"}"#, "not a byte count"),
            (r#"{"maxSpaceBytes":-1}"#, "not a byte count"),
            (r#"{"maxSpaceBytes":true}"#, "not a byte count"),
        ] {
            let (base, _) = recording_server(vec![body]);
            let err = api_at(base, None).space_limit("tok").await.unwrap_err();
            assert!(err.to_string().contains(needle), "{body}: {err:#}");
        }
    }

    #[tokio::test]
    async fn mismatched_page_cursor_kind_is_rejected() {
        let api = api_at("http://127.0.0.1:9".into(), None);
        assert!(api
            .folder_subfiles_page("tok", "p", Some(&PageCursor::Offset(50)))
            .await
            .is_err());
        let ws = api_at("http://127.0.0.1:9".into(), Some(("ws", "t")));
        assert!(ws
            .folder_subfiles_page("tok", "p", Some(&PageCursor::Cursor("c".into())))
            .await
            .is_err());
    }
    use crate::models::{SearchFilters, SearchResult};

    #[test]
    fn encode_path_keeps_separators_and_unreserved() {
        assert_eq!(encode_path("/dir/notes.txt"), "/dir/notes.txt");
        assert_eq!(encode_path("/a-b_c.d~e/f"), "/a-b_c.d~e/f");
    }

    #[test]
    fn encode_path_escapes_space_as_percent_20_not_plus() {
        assert_eq!(
            encode_path("/TestingZone/Untitled design.zip"),
            "/TestingZone/Untitled%20design.zip"
        );
    }

    #[test]
    fn encode_path_escapes_query_breaking_characters() {
        // These are legal in a Drive filename and would otherwise truncate or
        // corrupt the query string — the bug og's raw interpolation has.
        assert_eq!(encode_path("/a&b"), "/a%26b");
        assert_eq!(encode_path("/a?b"), "/a%3Fb");
        assert_eq!(encode_path("/a#b"), "/a%23b");
        assert_eq!(encode_path("/100%"), "/100%25");
        assert_eq!(encode_path("/a+b"), "/a%2Bb");
    }

    #[test]
    fn encode_path_escapes_non_ascii_as_utf8_bytes() {
        assert_eq!(encode_path("/café"), "/caf%C3%A9");
    }

    #[test]
    fn encode_segment_escapes_slashes_too() {
        // A search term is one path segment: a `/` in it must not split the URL.
        assert_eq!(encode_segment("a/b"), "a%2Fb");
        assert_eq!(encode_segment("q1 report?"), "q1%20report%3F");
    }

    #[test]
    fn search_filters_omit_unset_fields() {
        let empty = serde_json::to_value(SearchFilters::default()).unwrap();
        assert_eq!(empty, serde_json::json!({}));

        let filters = SearchFilters {
            offset: Some(20),
            types: vec!["jpg".into(), "folder".into()],
            max_size: Some(1073741824),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(filters).unwrap(),
            serde_json::json!({
                "offset": 20,
                "type": ["jpg", "folder"],
                "maxSize": 1073741824u64,
            })
        );
    }

    #[test]
    fn search_result_tolerates_null_rank_and_missing_item() {
        let hit: SearchResult = serde_json::from_value(serde_json::json!({
            "id": "1",
            "itemId": "9c3f-…",
            "itemType": "folder",
            "name": "Invoices",
            "rank": null,
            "similarity": 0.42,
        }))
        .unwrap();
        assert_eq!(hit.rank, None);
        assert!(hit.item.is_none());
        assert_eq!(hit.item_type, "folder");
    }

    /// Serves raw HTTP responses (status line onwards, written verbatim) on
    /// sequential connections and records each request as (request line, body).
    #[allow(clippy::type_complexity)]
    fn raw_server(responses: Vec<String>) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for resp in responses {
                let Ok((mut stream, _)) = listener.accept() else { return };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_millis(1000)))
                    .ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            let line = String::from_utf8_lossy(&buf[..pos])
                                .lines()
                                .next()
                                .unwrap_or_default()
                                .to_string();
                            let body = String::from_utf8_lossy(&buf[pos + 4..pos + 4 + cl]).to_string();
                            seen2.lock().unwrap().push((line, body));
                            break;
                        }
                    }
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn ok_json(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// A 200 that promises more bytes than it sends, then closes: the body
    /// read fails part-way.
    fn truncated(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len() + 50
        )
    }

    fn no_content() -> String {
        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
    }

    #[tokio::test]
    async fn truncated_2xx_body_is_an_error_not_empty_success() {
        let (base, _) = raw_server(vec![truncated(r#"{"existentFiles":[{"uuid""#)]);
        let r = api_at(base, None)
            .check_duplicate_files("tok", "p", &[("notes", "txt")])
            .await;
        assert!(r.is_err(), "{r:?}");

        let (base, _) = raw_server(vec![truncated(r#"{"uuid":"abc"#)]);
        let r = api_at(base, None).create_folder("tok", "docs", "p").await;
        assert!(r.is_err(), "{r:?}");
    }

    #[tokio::test]
    async fn empty_or_incomplete_2xx_body_is_an_error_where_a_body_is_required() {
        let api = |base| api_at(base, None);
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api(b).check_duplicate_files("tok", "p", &[("n", "txt")]).await.is_err());
        let (b, _) = raw_server(vec![ok_json("{}")]);
        assert!(api(b).check_duplicate_files("tok", "p", &[("n", "txt")]).await.is_err());
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api(b).check_duplicate_folders("tok", "p", &["n"]).await.is_err());
        for body in ["", "{}", r#"{"uuid":""}"#, r#"{"uuid":null}"#, "not json"] {
            let (b, _) = raw_server(vec![ok_json(body)]);
            let r = api(b).create_folder("tok", "docs", "p").await;
            assert!(r.is_err(), "create_folder {body:?}: {r:?}");
        }
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api(b).space_limit("tok").await.is_err());
        let (b, _) = raw_server(vec![ok_json("{}")]);
        assert!(api(b).has_uploaded_files("tok").await.is_err());
        let (b, _) = raw_server(vec![ok_json("{}")]);
        assert!(api(b).global_search("tok", "q", &SearchFilters::default()).await.is_err());
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api(b).get_folder_meta("tok", "u").await.is_err());
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api(b).get_favorites("tok", "file", 50, 0, None, None).await.is_err());
        let (b, _) = raw_server(vec![ok_json("{}")]);
        assert!(api(b).get_share_domains("tok").await.is_err());
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api(b).refresh_user_credentials("tok").await.is_err());
        // Workspace listings: an empty page body must not read as "folder empty".
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api_at(b, Some(("ws", "t"))).list_folder_subfiles("tok", "p").await.is_err());
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api_at(b, Some(("ws", "t"))).list_trash("tok", "files").await.is_err());
    }

    #[tokio::test]
    async fn create_folder_returns_the_record_with_its_uuid() {
        let (b, _) = raw_server(vec![ok_json(r#"{"uuid":"new","plainName":"docs"}"#)]);
        let v = api_at(b, None).create_folder("tok", "docs", "p").await.unwrap();
        assert_eq!(v["uuid"], "new");
    }

    #[tokio::test]
    async fn bodiless_success_still_works() {
        let api = |base| api_at(base, None);
        let (b, _) = raw_server(vec![ok_json(""), no_content()]);
        let a = api(b);
        a.trash_items("tok", serde_json::json!([])).await.unwrap();
        a.rename_file("tok", "u", "n", "txt").await.unwrap();
        let (b, _) = raw_server(vec![no_content(), ok_json(""), no_content(), ok_json("")]);
        let a = api(b);
        a.delete_file("tok", "u").await.unwrap();
        a.rename_folder("tok", "u", "n").await.unwrap();
        assert!(a.mark_favorite("tok", "file", "u").await.unwrap());
        assert!(!a.unmark_favorite("tok", "file", "u").await.unwrap());
        // Documented as answering 200 with an empty body on an account with no workspace.
        let (b, _) = raw_server(vec![ok_json("")]);
        assert!(api(b).get_workspaces("tok").await.unwrap().is_null());
    }

    #[tokio::test]
    async fn search_rejects_dot_segment_terms_before_sending() {
        for term in [".", "..", ""] {
            let (b, seen) = raw_server(vec![ok_json(r#"{"data":[]}"#)]);
            let err = api_at(b, None)
                .global_search("tok", term, &SearchFilters::default())
                .await
                .unwrap_err();
            assert!(err.to_string().contains("search term"), "{term:?}: {err}");
            assert!(seen.lock().unwrap().is_empty(), "{term:?} reached the server");
        }
    }

    #[tokio::test]
    async fn search_term_arrives_as_one_intact_segment() {
        let term = "a/b?c#d%e\\f g é... %2E ..";
        for ws in [None, Some(("ws", "t"))] {
            let (b, seen) = raw_server(vec![ok_json(r#"{"data":[]}"#)]);
            api_at(b, ws)
                .global_search("tok", term, &SearchFilters::default())
                .await
                .unwrap();
            let line = seen.lock().unwrap()[0].0.clone();
            let prefix = if ws.is_some() { "POST /workspaces/ws/fuzzy/" } else { "POST /fuzzy/" };
            let seg = line
                .strip_prefix(prefix)
                .and_then(|r| r.strip_suffix(" HTTP/1.1"))
                .unwrap_or_else(|| panic!("{line}"));
            assert!(!seg.contains('/') && !seg.contains('?') && !seg.contains('#'), "{seg}");
            // Percent-decode the segment and compare with the original term.
            let bytes = seg.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    out.push(u8::from_str_radix(&seg[i + 1..i + 3], 16).unwrap());
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            assert_eq!(String::from_utf8(out).unwrap(), term);
        }
    }

    #[tokio::test]
    async fn replace_sends_modification_time_like_create_and_omits_it_when_none() {
        let mtime = "2026-02-03T04:05:06.000Z";
        let file = r#"{"uuid":"u","fileId":"f","size":3}"#;
        let (b, seen) = raw_server(vec![ok_json(file), ok_json(file), ok_json(file)]);
        let api = api_at(b, None);
        api.create_file_entry("tok", "n", "txt", 3, "p", "f", "bkt", mtime, mtime)
            .await
            .unwrap();
        api.replace_file_with_mtime("tok", "u", "f2", 3, Some(mtime)).await.unwrap();
        api.replace_file_with_mtime("tok", "u", "f3", 3, None).await.unwrap();
        let seen = seen.lock().unwrap().clone();
        let body = |i: usize| serde_json::from_str::<serde_json::Value>(&seen[i].1).unwrap();
        assert_eq!(seen[1].0, "PUT /files/u HTTP/1.1");
        assert_eq!(body(1)["modificationTime"], body(0)["modificationTime"]);
        assert_eq!(body(1)["modificationTime"], mtime);
        assert_eq!(body(1)["fileId"], "f2");
        assert!(body(2).get("modificationTime").is_none(), "{}", seen[2].1);

        // The old method is unchanged on the wire.
        let (b, seen) = raw_server(vec![ok_json(file)]);
        api_at(b, None).replace_file("tok", "u", "f", 3).await.unwrap();
        assert!(!seen.lock().unwrap()[0].1.contains("modificationTime"));
    }

    #[tokio::test]
    async fn replace_or_recreate_with_mtime_sends_it_on_both_branches() {
        let mtime = "2026-02-03T04:05:06.000Z";
        let file = r#"{"uuid":"u","fileId":"f","size":3}"#;
        // In place.
        let (b, seen) = raw_server(vec![ok_json(file)]);
        api_at(b, None)
            .replace_file_or_recreate_with_mtime("tok", "u", "f", 3, "n", "txt", "p", "bkt", mtime, mtime)
            .await
            .unwrap();
        let put = seen.lock().unwrap()[0].clone();
        assert_eq!(put.0, "PUT /files/u HTTP/1.1");
        assert!(put.1.contains(&format!(r#""modificationTime":"{mtime}""#)), "{}", put.1);
        // Zero-byte: trash, then create carrying the mtime.
        let (b, seen) = raw_server(vec![ok_json(""), ok_json(r#"{"uuid":"new","size":0}"#)]);
        let d = api_at(b, None)
            .replace_file_or_recreate_with_mtime("tok", "u", "", 0, "n", "txt", "p", "bkt", mtime, mtime)
            .await
            .unwrap();
        assert_eq!(d.uuid, "new");
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1].0, "POST /files HTTP/1.1");
        assert!(seen[1].1.contains(&format!(r#""modificationTime":"{mtime}""#)), "{}", seen[1].1);
    }
}
