use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Granular capability scopes enforced by `rex-policy` and OAuth 2.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Scope {
    #[serde(rename = "rex:read")]
    RexRead,
    #[serde(rename = "rex:layout")]
    RexLayout,
    #[serde(rename = "rex:write")]
    RexWrite,
    #[serde(rename = "rex:files")]
    RexFiles,
    #[serde(rename = "rex:session:admin")]
    RexSessionAdmin,
    #[serde(rename = "rex:client")]
    RexClient,
    #[serde(rename = "rex:server:admin")]
    RexServerAdmin,
}

impl Scope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Scope::RexRead => "rex:read",
            Scope::RexLayout => "rex:layout",
            Scope::RexWrite => "rex:write",
            Scope::RexFiles => "rex:files",
            Scope::RexSessionAdmin => "rex:session:admin",
            Scope::RexClient => "rex:client",
            Scope::RexServerAdmin => "rex:server:admin",
        }
    }

    pub const fn all() -> [Scope; 7] {
        [
            Scope::RexRead,
            Scope::RexLayout,
            Scope::RexWrite,
            Scope::RexFiles,
            Scope::RexSessionAdmin,
            Scope::RexClient,
            Scope::RexServerAdmin,
        ]
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("unknown scope `{0}`")]
pub struct ScopeParseError(pub String);

impl FromStr for Scope {
    type Err = ScopeParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "rex:read" => Ok(Scope::RexRead),
            "rex:layout" => Ok(Scope::RexLayout),
            "rex:write" => Ok(Scope::RexWrite),
            "rex:files" => Ok(Scope::RexFiles),
            "rex:session:admin" => Ok(Scope::RexSessionAdmin),
            "rex:client" => Ok(Scope::RexClient),
            "rex:server:admin" => Ok(Scope::RexServerAdmin),
            other => Err(ScopeParseError(other.to_owned())),
        }
    }
}

/// High-level permission presets presented on the OAuth consent page and CLI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    /// Inspect sessions, panes, processes, and terminal output on the local host.
    ReadOnly,
    /// Full terminal control confined to sessions created by this principal on the local host.
    Sandboxed,
    /// Workspace and terminal control across all allowed hosts, excluding server admin.
    Operator,
    /// Unrestricted access including server lifecycle and Tailscale/host management.
    Full,
}

impl Preset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Preset::ReadOnly => "readonly",
            Preset::Sandboxed => "sandboxed",
            Preset::Operator => "operator",
            Preset::Full => "full",
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Preset {
    type Err = ScopeParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "readonly" | "read-only" => Ok(Preset::ReadOnly),
            "sandboxed" => Ok(Preset::Sandboxed),
            "operator" => Ok(Preset::Operator),
            "full" => Ok(Preset::Full),
            other => Err(ScopeParseError(other.to_owned())),
        }
    }
}
