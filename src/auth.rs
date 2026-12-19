//! Login flow + credential refresh. Mirrors og/cli auth.service. Persistence is
//! the front-end's concern — nothing here touches the filesystem.

use anyhow::{anyhow, Result};
use serde_json::Value;

use crate::api::DriveApi;
use crate::crypto;
use crate::error::SessionDead;
use crate::models::{Credentials, UserInfo};

/// Performs legacy email/password login and returns credentials.
///
/// `tfa` is a ready-to-use TOTP code; `tfa_token` is a TOTP *secret* from which
/// a code is generated and which takes priority over `tfa` (mirrors the node
/// CLI `--twofactortoken` flag).
///
/// `on_need_2fa` is invoked only when the account requires 2FA and no code was
/// supplied — the caller decides how to obtain it (prompt the user, error out in
/// non-interactive mode, …). Core never touches the terminal.
pub async fn login(
    email: &str,
    password: &str,
    tfa: Option<&str>,
    tfa_token: Option<&str>,
    on_need_2fa: impl FnOnce() -> Result<String>,
) -> Result<Credentials> {
    let email = email.to_lowercase();
    let api = DriveApi::new();

    // 1. security details -> encrypted salt + whether 2FA is required
    let (encrypted_salt, tfa_enabled) = api.security_details(&email).await?;

    // 2. decrypt salt, hash password, re-encrypt hash
    let salt = crypto::decrypt_text(&encrypted_salt)?;
    let (_, hash) = crypto::pass_to_hash(password, Some(&salt))?;
    let encrypted_password_hash = crypto::encrypt_text(&hash);

    // 2b. obtain 2FA code if the account requires it. A TOTP secret token takes
    // priority over a literal code; otherwise ask the caller (`on_need_2fa`).
    let tfa_owned: Option<String> = if !tfa_enabled {
        None
    } else if let Some(token) = tfa_token.filter(|t| !t.trim().is_empty()) {
        Some(crypto::totp_now(token.trim())?)
    } else if let Some(code) = tfa.filter(|t| !t.trim().is_empty()) {
        Some(code.to_string())
    } else {
        Some(on_need_2fa()?)
    };

    // 3. login access (without keys)
    let data = api
        .login_access(&email, &encrypted_password_hash, tfa_owned.as_deref())
        .await?;

    let token = data["newToken"]
        .as_str()
        .ok_or_else(|| anyhow!("no newToken in login response: {data}"))?
        .to_string();
    let user = &data["user"];

    let enc_mnemonic = field(user, "mnemonic")?;
    let mnemonic = crypto::decrypt_text_with_key(&enc_mnemonic, password)?;

    if !crypto::validate_mnemonic(&mnemonic) {
        return Err(anyhow!("decrypted mnemonic is invalid"));
    }

    let creds = Credentials {
        token,
        user: UserInfo {
            email: field(user, "email").unwrap_or(email),
            mnemonic,
            bucket: field(user, "bucket")?,
            bridge_user: field(user, "bridgeUser")?,
            user_id: field(user, "userId")?,
            root_folder_id: field(user, "rootFolderId")?,
        },
    };
    Ok(creds)
}

/// Builds credentials from a completed web-based (universal-link) SSO login.
///
/// The web app has already decrypted everything client-side and delivered the
/// clear `mnemonic` and session `token` via the callback. We only need to fetch
/// the rest of the user identity from `refreshUserCredentials`. Mirrors og/cli
/// universal-link.service.ts.
pub async fn build_sso_credentials(mnemonic: &str, token: &str) -> Result<Credentials> {
    if !crypto::validate_mnemonic(mnemonic) {
        return Err(anyhow!("decrypted mnemonic is invalid"));
    }

    let data = DriveApi::new().refresh_user_credentials(token).await?;
    let new_token = data["newToken"]
        .as_str()
        .ok_or_else(|| anyhow!("no newToken in refresh response: {data}"))?
        .to_string();
    let user = &data["user"];

    let creds = Credentials {
        token: new_token,
        user: UserInfo {
            email: field(user, "email")?,
            mnemonic: mnemonic.to_string(),
            bucket: field(user, "bucket")?,
            bridge_user: field(user, "bridgeUser")?,
            user_id: field(user, "userId")?,
            root_folder_id: field(user, "rootFolderId")?,
        },
    };
    Ok(creds)
}

/// Parses the `exp`/`iat` claims (unix seconds) from a JWT without verifying
/// the signature, after checking the header carries an `alg`. Mirrors node
/// `@internxt/lib` `validateJwtAndCheckExpiration`.
fn jwt_claims(token: &str) -> Option<(i64, Option<i64>)> {
    use base64::Engine;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .ok()?;
    let header: Value = serde_json::from_slice(&header).ok()?;
    header["alg"].as_str()?;

    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .ok()?;
    let v: Value = serde_json::from_slice(&payload).ok()?;
    let exp = v["exp"].as_i64()?;
    if exp < 0 {
        return None;
    }
    Some((exp, v["iat"].as_i64()))
}

const SIX_HOURS_SECS: i64 = 6 * 60 * 60;

/// Whether a token needs refreshing: once the remaining lifetime drops to 50%
/// of the token's total lifetime (exp - iat), falling back to a fixed 6-hour
/// margin when `iat` is absent. Mirrors node `@internxt/lib`
/// `isTokenRefreshRequired`. Returns `false` for an already-expired token.
fn refresh_required(exp: i64, iat: Option<i64>, now: i64) -> bool {
    let remaining = exp - now;
    if remaining <= 0 {
        return false;
    }
    let threshold = match iat {
        Some(iat) => (exp - iat) / 2,
        None => SIX_HOURS_SECS,
    };
    remaining <= threshold
}

/// Validates and, mirroring node's `getAuthDetails`, refreshes credentials when
/// the token is within two days of expiry. Pure: takes the current credentials
/// and returns the (possibly-updated) ones plus a `changed` flag — persistence is
/// the front-end's job (core does no filesystem I/O). The front-end reads the
/// stored creds, calls this, and re-saves when `changed`.
///
/// `on_warn` receives best-effort diagnostic messages (a token refresh
/// that failed but left a still-valid session); core never prints them itself.
///
/// A session that can't be used at all (expired token, malformed token or
/// mnemonic) fails with a [`SessionDead`] in the error, so front-ends can tell
/// it apart from a transient failure: see [`crate::error::is_session_dead`].
pub async fn refresh_credentials(
    mut creds: Credentials,
    on_warn: impl Fn(&str),
) -> Result<(Credentials, bool)> {
    let (exp, iat) = jwt_claims(&creds.token).ok_or(SessionDead::Invalid)?;
    if !crypto::validate_mnemonic(&creds.user.mnemonic) {
        return Err(SessionDead::Invalid.into());
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    if exp - now <= 0 {
        return Err(SessionDead::Expired.into());
    }

    let mut changed = false;
    if refresh_required(exp, iat, now) {
        match DriveApi::new().refresh_user_token(&creds.token).await {
            Ok(new_token) => {
                creds.token = new_token;
                changed = true;
            }
            // Refresh is best-effort: the current token is still valid (not yet
            // expired), so keep using it rather than failing the command.
            Err(e) => {
                on_warn(&format!("token refresh failed: {e}"));
            }
        }
    }

    Ok((creds, changed))
}

fn field(user: &Value, key: &str) -> Result<String> {
    user[key]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow!("missing user.{key}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_expiration_parses_exp() {
        // header.payload.signature where payload = {"exp":1700000000}
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDAwMDAwMDB9.sig";
        assert_eq!(jwt_claims(token).map(|(exp, _)| exp), Some(1_700_000_000));
    }

    #[test]
    fn jwt_expiration_rejects_malformed() {
        assert_eq!(jwt_claims("not-a-jwt"), None);
        assert_eq!(jwt_claims("a.b"), None);
        // valid structure but payload has no exp
        assert_eq!(jwt_claims("h.e30.s"), None);
    }

    fn make_jwt(header: &str, payload: &str) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.sig",
            b64.encode(header.as_bytes()),
            b64.encode(payload.as_bytes())
        )
    }

    #[test]
    fn jwt_claims_rejects_missing_alg() {
        let token = make_jwt(r#"{"typ":"JWT"}"#, r#"{"exp":1700000000}"#);
        assert_eq!(jwt_claims(&token), None);
    }

    #[test]
    fn jwt_claims_rejects_negative_exp() {
        let token = make_jwt(r#"{"alg":"HS256"}"#, r#"{"exp":-1}"#);
        assert_eq!(jwt_claims(&token), None);
    }

    #[test]
    fn jwt_claims_parses_exp_and_iat() {
        let token = make_jwt(r#"{"alg":"HS256"}"#, r#"{"exp":1700000000,"iat":1699990000}"#);
        assert_eq!(jwt_claims(&token), Some((1_700_000_000, Some(1_699_990_000))));
    }

    #[test]
    fn refresh_required_uses_half_lifetime_with_iat() {
        let iat = 1_000_000;
        let exp = 1_000_000 + 1000; // 1000s lifetime -> 500s threshold
        assert!(!refresh_required(exp, Some(iat), exp - 501));
        assert!(refresh_required(exp, Some(iat), exp - 500));
        assert!(refresh_required(exp, Some(iat), exp - 1));
        assert!(!refresh_required(exp, Some(iat), exp)); // already expired -> false
    }

    #[tokio::test]
    async fn refresh_credentials_marks_dead_sessions_as_such() {
        let creds = |token: String, mnemonic: &str| Credentials {
            token,
            user: UserInfo {
                email: "a@example.com".into(),
                mnemonic: mnemonic.into(),
                bucket: "b".into(),
                bridge_user: "a@example.com".into(),
                user_id: "u".into(),
                root_folder_id: "r".into(),
            },
        };
        let valid = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let expired = make_jwt(r#"{"alg":"HS256"}"#, r#"{"exp":1000,"iat":500}"#);
        let cases = [
            (creds("not-a-jwt".into(), valid), "Stored credentials are invalid."),
            (creds(expired.clone(), "not a mnemonic"), "Stored credentials are invalid."),
            (creds(expired, valid), "Your session has expired."),
        ];
        for (c, msg) in cases {
            let err = refresh_credentials(c, |_| {}).await.unwrap_err();
            assert_eq!(err.to_string(), msg);
            assert!(crate::error::is_session_dead(&err), "{err}");
        }
    }

    #[test]
    fn refresh_required_falls_back_to_six_hours_without_iat() {
        let exp = 2_000_000;
        assert!(!refresh_required(exp, None, exp - SIX_HOURS_SECS - 1));
        assert!(refresh_required(exp, None, exp - SIX_HOURS_SECS));
    }
}
