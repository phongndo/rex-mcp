//! The commands this server started terminals with. Rex reports a pane's program by name
//! only, so `rex_terminals_restart` asks here for the command, the working directory and the
//! rest of how a pane it didn't get a command for was started.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::tools::TerminalOptions;

/// How many panes are remembered; past it, one is forgotten for each new one.
const MAX_PANES: usize = 256;

/// The grant that started the pane, its host, and its block ID.
type Key = (String, String, String);

#[derive(Clone, Debug, Default)]
pub struct Launched(Arc<Mutex<HashMap<Key, TerminalOptions>>>);

impl Launched {
    /// Remembers how `block_id` was started, when it was given a command.
    pub fn record(&self, grant: &str, host: &str, block_id: &str, terminal: &TerminalOptions) {
        if terminal.command.as_ref().is_none_or(Vec::is_empty) {
            return;
        }
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        let mut panes = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if panes.len() >= MAX_PANES && !panes.contains_key(&key) {
            let stale = panes.keys().next().cloned();
            if let Some(stale) = stale {
                panes.remove(&stale);
            }
        }
        panes.insert(key, terminal.clone());
    }

    /// How `block_id` was started.
    pub fn get(&self, grant: &str, host: &str, block_id: &str) -> Option<TerminalOptions> {
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        let panes = self.0.lock().unwrap_or_else(|e| e.into_inner());
        panes.get(&key).cloned()
    }

    /// Forgets `block_id`, once it is closed.
    pub fn forget(&self, grant: &str, host: &str, block_id: &str) {
        let key = (grant.to_owned(), host.to_owned(), block_id.to_owned());
        let mut panes = self.0.lock().unwrap_or_else(|e| e.into_inner());
        panes.remove(&key);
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
        assert_eq!(launched.0.lock().unwrap().len(), MAX_PANES);
    }
}
