pub use rex_auth::outbound::is_blocked_ip;
use rex_auth::outbound::{CheckedResolver, host_allowlisted, permitted_ip};
use std::net::IpAddr;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use url::Url;

use crate::webhooks::WebhookConfig;

type HmacSha256 = Hmac<Sha256>;

pub(crate) fn build_webhook_client(config: &WebhookConfig) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .dns_resolver(Arc::new(CheckedResolver::new(config.allowed_hosts.clone())))
        .timeout(config.post_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("rex-mcp/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("reqwest client builds with static TLS config")
}

pub(crate) async fn deliver_webhook(
    http: &reqwest::Client,
    url: &Url,
    sub_id: &str,
    delivery_id: &str,
    event_type: &str,
    secret: &str,
    raw_body: Vec<u8>,
) -> bool {
    let signature = sign_webhook_body(secret, &raw_body);
    let res = http
        .post(url.clone())
        .header("Content-Type", "application/json")
        .header("X-Rex-Event", event_type)
        .header("X-Rex-Subscription-Id", sub_id)
        .header("X-Rex-Delivery-Id", delivery_id)
        .header("X-Rex-Signature-256", signature)
        .body(raw_body)
        .send()
        .await;

    match res {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            tracing::warn!(
                subscription = sub_id,
                status = %resp.status(),
                "webhook receiver returned non-2xx status"
            );
            false
        }
        Err(err) => {
            tracing::warn!(subscription = sub_id, error = %err.without_url(), "webhook POST failed");
            false
        }
    }
}

/// Computes `sha256=<lowercase-hex>` HMAC-SHA256 over the raw JSON webhook payload.
pub fn sign_webhook_body(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Validates a webhook target URL against SSRF and scheme rules.
///
/// Requires `https://` and globally routable hosts by default; operators may explicitly opt in
/// specific hosts (such as local dev receivers or Tailscale hosts) via `allowed_hosts`.
pub fn validate_webhook_url(raw: &str, allowed_hosts: &[String]) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("RexInvalidInput: invalid webhook URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("RexInvalidInput: webhook URL must not contain credentials".to_owned());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "RexInvalidInput: webhook URL missing host".to_owned())?;
    let allowlisted = host_allowlisted(host, allowed_hosts);
    let ip = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    let local = host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback());
    let plaintext = allowed_hosts
        .iter()
        .filter_map(|h| h.strip_prefix("http://"))
        .any(|h| h.eq_ignore_ascii_case(host));
    if ip.is_some_and(|ip| !permitted_ip(ip, host, allowlisted)) {
        return Err("RexRefused: webhook IP is not a permitted destination".into());
    }

    match url.scheme() {
        "https" => {}
        "http" if (allowlisted && local) || plaintext => {}
        "http" => {
            return Err(
                "RexRefused: webhook URL must use https:// (or have an explicit HTTP allowlist entry)"
                    .to_owned(),
            );
        }
        other => {
            return Err(format!(
                "RexInvalidInput: unsupported webhook scheme `{other}`"
            ));
        }
    }

    if !allowlisted {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
            return Err(format!(
                "RexRefused: webhook host `{host}` is local/private (allow explicitly with --webhook-allow-hosts)"
            ));
        }
    }

    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_only_receives_checked_addresses() {
        assert!(permitted_ip(
            "100.100.0.1".parse().unwrap(),
            "hook.ts.net",
            true
        ));
        assert!(!permitted_ip(
            "127.0.0.1".parse().unwrap(),
            "hook.ts.net",
            true
        ));
        assert!(!permitted_ip(
            "169.254.169.254".parse().unwrap(),
            "hook.ts.net",
            true
        ));
        assert!(!permitted_ip(
            "2001:db8::7".parse().unwrap(),
            "hook.ts.net",
            true
        ));
    }

    #[test]
    fn ssrf_rejects_http_loopback_private_and_metadata_urls() {
        let none: Vec<String> = Vec::new();
        for bad in [
            "http://hooks.example.com/rex",
            "https://localhost/hook",
            "https://foo.localhost/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/hook",
            "https://192.168.1.2/hook",
            "https://100.64.0.1/hook",
            "https://[::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://user:pass@hooks.example.com/rex",
        ] {
            assert!(
                validate_webhook_url(bad, &none).is_err(),
                "expected {bad} to be rejected"
            );
        }

        assert!(validate_webhook_url("https://hooks.example.com/rex", &none).is_ok());

        let allowed = vec!["127.0.0.1".to_owned(), "bot.tailnet.ts.net".to_owned()];
        assert!(validate_webhook_url("http://127.0.0.1:8787/hook", &allowed).is_ok());
        assert!(validate_webhook_url("https://bot.tailnet.ts.net/hook", &allowed).is_ok());
    }

    #[test]
    fn hmac_signature_is_deterministic_sha256_hex() {
        let sig = sign_webhook_body(
            "super-secret-signing-key",
            br#"{"eventType":"child_exited"}"#,
        );
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), "sha256=".len() + 64);
        assert_eq!(
            sig,
            sign_webhook_body(
                "super-secret-signing-key",
                br#"{"eventType":"child_exited"}"#
            )
        );
        assert_ne!(
            sig,
            sign_webhook_body(
                "different-secret-signing-key",
                br#"{"eventType":"child_exited"}"#
            )
        );
    }
}
