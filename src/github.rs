//! GitHub sign-in with the OAuth device flow, run by the edge so the `kiri`
//! client's `login start` / `login poll` calls work unchanged. Needs a GitHub
//! OAuth app's client id with "Enable Device Flow" ticked; no secret.
//!
//!   start: POST github.com/login/device/code          -> code to type
//!   poll:  POST github.com/login/oauth/access_token   -> token once approved
//!          GET  api.github.com/user                    -> the account's login
//!
//! The GitHub token is used once, to learn the login, and never stored.

use serde_json::{json, Value};

pub enum Poll {
    Pending { slow_down: bool },
    Done { login: String },
}

async fn post_form(http: &reqwest::Client, url: &str, form: &[(&str, &str)]) -> Result<Value, String> {
    let body: String = form.iter().map(|(k, v)| format!("{k}={}", urlencode(v))).collect::<Vec<_>>().join("&");
    http.post(url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("could not reach GitHub: {e}"))?
        .json()
        .await
        .map_err(|e| format!("GitHub sent an unexpected answer: {e}"))
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Step one: the code the person types at github.com/login/device.
pub async fn start(http: &reqwest::Client, client_id: &str) -> (u16, Value) {
    match post_form(http, "https://github.com/login/device/code", &[("client_id", client_id), ("scope", "read:user")]).await {
        Ok(v) if v["device_code"].is_string() => (
            200,
            json!({
                "device_code": v["device_code"],
                "user_code": v["user_code"],
                "verification_uri": v["verification_uri"],
                "interval": v["interval"].as_u64().unwrap_or(5),
                "expires_in": v["expires_in"].as_u64().unwrap_or(900),
            }),
        ),
        Ok(v) => {
            let why = v["error_description"].as_str().or(v["error"].as_str()).unwrap_or("no reason given");
            tracing::warn!("GitHub refused the device-code request: {why} (check auth.github_client_id and that Device Flow is enabled)");
            (400, json!({ "error": format!("GitHub refused the sign-in: {why}") }))
        }
        Err(e) => (502, json!({ "error": e })),
    }
}

/// Step two: still waiting, approved (with the GitHub login), or failed.
pub async fn poll(http: &reqwest::Client, client_id: &str, device_code: &str) -> Result<Poll, String> {
    let v = post_form(
        http,
        "https://github.com/login/oauth/access_token",
        &[("client_id", client_id), ("device_code", device_code), ("grant_type", "urn:ietf:params:oauth:grant-type:device_code")],
    )
    .await?;
    match v["error"].as_str() {
        Some("authorization_pending") => return Ok(Poll::Pending { slow_down: false }),
        Some("slow_down") => return Ok(Poll::Pending { slow_down: true }),
        Some(e) => return Err(v["error_description"].as_str().unwrap_or(e).to_owned()),
        None => {}
    }
    let token = v["access_token"].as_str().ok_or("GitHub sent no token")?;
    let user: Value = http
        .get("https://api.github.com/user")
        .header("Accept", "application/json")
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("could not reach GitHub: {e}"))?
        .json()
        .await
        .map_err(|e| format!("GitHub sent an unexpected answer: {e}"))?;
    match user["login"].as_str() {
        Some(l) => Ok(Poll::Done { login: l.to_ascii_lowercase() }),
        None => Err("GitHub did not name the account".into()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn form_values_are_encoded() {
        assert_eq!(super::urlencode("urn:ietf:x y"), "urn%3Aietf%3Ax%20y");
        assert_eq!(super::urlencode("read:user"), "read%3Auser");
    }
}
