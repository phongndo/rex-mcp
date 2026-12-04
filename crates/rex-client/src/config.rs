use std::env;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::RexError;

/// Supported Rex control API revision range (`preview.21` speaks 18; `preview.25` speaks 24).
pub const REX_API_MIN_REVISION: u32 = 18;
pub const REX_API_MAX_REVISION: u32 = 24;

/// Where a Rex server listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RexEndpoint {
    Socket(PathBuf),
    /// Base `ws://host:port` or `wss://host:port` (without trailing slash or path).
    Url(String),
}

impl RexEndpoint {
    pub fn display(&self) -> String {
        match self {
            Self::Socket(path) => format!("unix://{}", path.display()),
            Self::Url(base) => base.clone(),
        }
    }

    pub fn ws_url(&self, path: &str) -> String {
        match self {
            Self::Socket(_) => format!("ws://localhost{path}"),
            Self::Url(base) => format!("{base}{path}"),
        }
    }
}

/// Ambient IDs injected by Rex when running inside a Rex terminal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmbientContext {
    pub server: Option<String>,
    pub session_id: Option<String>,
    pub block_id: Option<String>,
    pub client: Option<String>,
}

impl AmbientContext {
    pub fn from_env() -> Self {
        let var = |k: &str| env::var(k).ok().and_then(ambient_value);
        Self {
            server: var("REX_SERVER"),
            session_id: var("REX_SESSION"),
            block_id: var("REX_BLOCK"),
            client: var("REX_CLIENT"),
        }
    }
}

/// Treats blank values and placeholders an agent passed through unexpanded, such as
/// `${REX_BLOCK:-}` or `{env:REX_BLOCK}`, as unset. Rex never puts `$` or `{` in these values.
fn ambient_value(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.contains("${") || trimmed.starts_with("{env:") {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('$')
        && rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
    {
        return None;
    }
    Some(value)
}

/// Client identity sent in the Rex `hello` handshake.
#[derive(Clone, Debug, Serialize)]
pub struct RexClientInfo {
    pub kind: String,
    pub platform: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Default for RexClientInfo {
    fn default() -> Self {
        let platform = match env::consts::OS {
            "macos" => "macos",
            "linux" => "linux",
            "windows" => "windows",
            "freebsd" => "freebsd",
            _ => "other",
        };
        Self {
            kind: "agent".to_owned(),
            platform: platform.to_owned(),
            name: "rex-mcp".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            label: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RexConfig {
    pub endpoint: RexEndpoint,
    pub client: RexClientInfo,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub ambient: AmbientContext,
}

impl RexConfig {
    pub fn from_env() -> Result<Self, RexError> {
        let ambient = AmbientContext::from_env();
        let endpoint = match &ambient.server {
            Some(addr) => parse_server_address(addr)?,
            None => RexEndpoint::Socket(default_socket_path()?),
        };
        Ok(Self {
            endpoint,
            client: RexClientInfo::default(),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            ambient,
        })
    }

    pub fn with_address(address: &str) -> Result<Self, RexError> {
        let mut cfg = Self::from_env()?;
        cfg.endpoint = parse_server_address(address)?;
        Ok(cfg)
    }
}

/// Platform default personal-server Unix socket path matching Rex's documented convention.
pub fn default_socket_path() -> Result<PathBuf, RexError> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| RexError::Configuration("HOME is not set".to_owned()))?;
    let runtime = env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty());
    // Agents such as Codex start MCP servers without XDG_RUNTIME_DIR, though Rex, started
    // with it, listens there. On Linux it is systemd-logind's /run/user/<uid>.
    if env::consts::OS == "linux"
        && runtime.is_none()
        && let Some(socket) = login_socket_path().filter(|socket| socket.exists())
    {
        return Ok(socket);
    }
    Ok(default_socket_path_for(
        env::consts::OS,
        home,
        runtime.map(PathBuf::from),
        env::var_os("XDG_STATE_HOME").map(PathBuf::from),
    ))
}

/// Rex's socket in systemd-logind's runtime directory for this user, `/run/user/<uid>`.
#[cfg(target_os = "linux")]
fn login_socket_path() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    // /proc/self belongs to the user the process runs as.
    let uid = std::fs::metadata("/proc/self").ok()?.uid();
    Some(PathBuf::from(format!("/run/user/{uid}/rex/server.sock")))
}

#[cfg(not(target_os = "linux"))]
fn login_socket_path() -> Option<PathBuf> {
    None
}

pub fn default_socket_path_for(
    os: &str,
    home: PathBuf,
    xdg_runtime_dir: Option<PathBuf>,
    xdg_state_home: Option<PathBuf>,
) -> PathBuf {
    if os == "macos" {
        return home.join("Library/Application Support/rex/server.sock");
    }
    if os == "linux"
        && let Some(runtime) = xdg_runtime_dir.filter(|p| !p.as_os_str().is_empty())
    {
        return runtime.join("rex/server.sock");
    }
    let state = xdg_state_home
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| home.join(".local/state"));
    state.join("rex/run/server.sock")
}

/// Parses a Rex server address (`unix://...`, `/path/to.sock`, `host:port`, `http(s)://`, `ws(s)://`).
pub fn parse_server_address(address: &str) -> Result<RexEndpoint, RexError> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(RexError::Configuration(
            "server address is empty".to_owned(),
        ));
    }
    if trimmed.starts_with("unix://") {
        let parsed = Url::parse(trimmed).map_err(|e| {
            RexError::Configuration(format!("invalid unix:// URL `{trimmed}`: {e}"))
        })?;
        let raw_path = parsed.path();
        let decoded = percent_decode(raw_path)?;
        return Ok(RexEndpoint::Socket(PathBuf::from(decoded)));
    }
    if trimmed.starts_with('/') || trimmed.starts_with("\\\\") {
        return Ok(RexEndpoint::Socket(PathBuf::from(trimmed)));
    }
    let candidate = if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("ws://")
        || trimmed.starts_with("wss://")
    {
        trimmed.to_owned()
    } else if trimmed.contains(':') {
        format!("http://{trimmed}")
    } else {
        return Err(RexError::Configuration(format!(
            "`{trimmed}` is not a socket path or host:port URL"
        )));
    };
    let parsed = Url::parse(&candidate)
        .map_err(|e| RexError::Configuration(format!("invalid server URL `{trimmed}`: {e}")))?;
    let scheme = match parsed.scheme() {
        "https" | "wss" => "wss",
        "http" | "ws" => "ws",
        other => {
            return Err(RexError::Configuration(format!(
                "unsupported scheme `{other}` in `{trimmed}`"
            )));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| RexError::Configuration(format!("missing host in `{trimmed}`")))?;
    let base = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    Ok(RexEndpoint::Url(base))
}

fn percent_decode(input: &str) -> Result<String, RexError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(RexError::Configuration(format!(
                    "truncated percent escape in `{input}`"
                )));
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|e| RexError::Configuration(e.to_string()))?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|e| RexError::Configuration(format!("invalid percent escape: {e}")))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| RexError::Configuration(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::ambient_value;

    /// When an agent drops XDG_RUNTIME_DIR, Rex's socket is looked for in the runtime
    /// directory systemd-logind gives the user running rex-mcp.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_login_socket_is_in_this_users_run_directory() {
        use std::os::unix::fs::MetadataExt;
        // This test binary was built, and runs, as the current user.
        let uid = std::fs::metadata(std::env::current_exe().unwrap())
            .unwrap()
            .uid();
        assert_eq!(
            super::login_socket_path().unwrap(),
            std::path::PathBuf::from(format!("/run/user/{uid}/rex/server.sock"))
        );
    }

    #[test]
    fn unexpanded_placeholders_count_as_unset() {
        for raw in [
            "",
            "  ",
            "${REX_BLOCK}",
            "${REX_BLOCK:-}",
            "${env:REX_BLOCK}",
            "{env:REX_BLOCK}",
            "$REX_BLOCK",
        ] {
            assert_eq!(ambient_value(raw.to_owned()), None, "{raw:?}");
        }
        for raw in [
            "block:01a22937-eef3-73a1-aa89-a6315d0bc611",
            "unix:///Users/me/Library/Application%20Support/rex/server.sock",
            "https://box.example.ts.net:7297",
        ] {
            assert_eq!(ambient_value(raw.to_owned()).as_deref(), Some(raw));
        }
    }
}
