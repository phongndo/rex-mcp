//! Single-user OAuth 2.1 Authorization Server, T3-style pairing codes, and scoped Bearer tokens.

mod http_routes;
pub mod outbound;
mod store;

use std::path::PathBuf;

pub use http_routes::{
    OAuthConfig, oauth_router, www_authenticate_insufficient_scope, www_authenticate_unauthorized,
};
pub use store::{
    APPROVAL_TTL, ApprovalClaim, ApprovalRecord, ApprovalStatus, AuthError, AuthStore,
    IssuedPairingCode, IssuedToken, MAX_APPROVAL_ARGUMENT_BYTES, MAX_PENDING_APPROVALS_PER_GRANT,
    NewApproval, OAuthClient, OAuthTokenPair, TokenKind, TokenSummary, VerifiedCredential,
    sha256_hex, verify_pkce_s256,
};

/// Default state path for auth store (`$XDG_STATE_HOME/rex-mcp/auth.json` or `~/.local/state/rex-mcp/auth.json`).
pub fn default_auth_store_path() -> PathBuf {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(state).join("rex-mcp/auth.json");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".local/state/rex-mcp/auth.json")
}
