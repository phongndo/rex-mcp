//! The commands this server started terminals with, and the working directories it has seen
//! them in. Rex reports a pane's program by name only, and nothing of a program that exited,
//! so `rex_terminals_restart` asks here for the command, the working directory and the rest of
//! how a pane was started.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::tools::TerminalOptions;

/// How many panes are remembered; past it, one is forgotten for each new one.
const MAX_PANES: usize = 256;

/// The grant that started the pane, its host, and its block ID.
type Key = (String, String, String);

#[derive(Clone, Debug, Default)]
pub struct Launched {
    started: Arc<Mutex<HashMap<Key, TerminalOptions>>>,
    /// The last working directory each pane's program was seen in.
    seen: Arc<Mutex<HashMap<Key, String>>>,
}

fn remember<V>(map: &Mutex<HashMap<Key, V>>, key: Key, value: V) {
    let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_PANES && !map.contains_key(&key) {
        let stale = map.keys().next().cloned();
        if let Some(stale) = stale {
            map.remove(&stale);
        }
    }
    map.insert(key, value);
}

impl Launched {
    /// Remembers how `block_id` was started, when it was given a command.
    pub fn record(&self, grant: &str, host: &str, block_id: &str, terminal: &TerminalOptions) {
        if terminal.command.as_ref().is_none_or(Vec::is_empty) {
            return;
        }
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        remember(&self.started, key, terminal.clone());
    }

    /// Remembers that `block_id`'s program was running in `cwd`.
    pub fn saw_cwd(&self, grant: &str, host: &str, block_id: &str, cwd: &str) {
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        remember(&self.seen, key, cwd.to_owned());
    }

    /// The working directory `block_id`'s program was last seen in, or else the one this
    /// server started it in.
    pub fn cwd(&self, grant: &str, host: &str, block_id: &str) -> Option<String> {
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.get(&key)
            .cloned()
            .or_else(|| self.get(grant, host, block_id).and_then(|t| t.cwd))
    }

    /// How `block_id` was started.
    pub fn get(&self, grant: &str, host: &str, block_id: &str) -> Option<TerminalOptions> {
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        let panes = self.started.lock().unwrap_or_else(|e| e.into_inner());
        panes.get(&key).cloned()
    }

    /// Forgets `block_id`, once it is closed.
    pub fn forget(&self, grant: &str, host: &str, block_id: &str) {
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        let mut panes = self.started.lock().unwrap_or_else(|e| e.into_inner());
        panes.remove(&key);
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pane_is_remembered_for_its_grant_and_host_until_forgotten() {
        let launched = Launched::default();
        let server = TerminalOptions {
            command: Some(vec!["python3".into(), "-m".into(), "http.server".into()]),
            cwd: Some("/srv".into()),
            ..Default::default()
        };
        launched.record("me", "local", "block:1", &server);
        launched.record("me", "local", "block:2", &TerminalOptions::default());
        assert!(launched.get("you", "local", "block:1").is_none());
        assert!(launched.get("me", "z", "block:1").is_none());
        assert!(
            launched.get("me", "local", "block:2").is_none(),
            "no command"
        );
        let got = launched.get("me", "local", "block:1").unwrap();
        assert_eq!(got.command, server.command);
        launched.forget("me", "local", "block:1");
        assert!(launched.get("me", "local", "block:1").is_none());
        for i in 0..MAX_PANES + 10 {
            launched.record("me", "local", &format!("block:{i}"), &server);
        }
        assert_eq!(launched.started.lock().unwrap().len(), MAX_PANES);
    }

    #[test]
    fn the_cwd_last_seen_wins_over_the_one_started_in() {
        let launched = Launched::default();
        let server = TerminalOptions {
            command: Some(vec!["make".into()]),
            cwd: Some("/srv".into()),
            ..Default::default()
        };
        assert_eq!(launched.cwd("me", "local", "block:1"), None);
        launched.record("me", "local", "block:1", &server);
        assert_eq!(
            launched.cwd("me", "local", "block:1").as_deref(),
            Some("/srv")
        );
        launched.saw_cwd("me", "local", "block:1", "/srv/app");
        assert_eq!(
            launched.cwd("me", "local", "block:1").as_deref(),
            Some("/srv/app")
        );
        launched.saw_cwd("me", "local", "block:2", "/home");
        assert_eq!(
            launched.cwd("me", "local", "block:2").as_deref(),
            Some("/home")
        );
        assert_eq!(launched.cwd("you", "local", "block:2"), None);
        launched.forget("me", "local", "block:2");
        assert_eq!(launched.cwd("me", "local", "block:2"), None);
    }
}
