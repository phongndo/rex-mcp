//! The commands this server started terminals with, and the working directories it has seen
//! them in. Rex reports a pane's program by name only, and nothing of a program that exited,
//! so `rex_terminals_restart` asks here for the command, the working directory and the rest of
//! how a pane was started; and a wait or close on a pane that closed when its program exited
//! asks here whether this grant started it, where, and under what label. Rex says nothing of a
//! closed pane's label, so this also keeps the label of every pane this server opened or
//! closed, for any grant, to tell whether a label still names the pane it was given.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::tools::TerminalOptions;

/// How many panes are remembered; past it, one is forgotten for each new one.
const MAX_PANES: usize = 256;

/// How many panes' labels are kept: a pane whose label is forgotten counts as unknown, which
/// only makes naming a closed pane by its label fail.
const MAX_KNOWN: usize = 1024;

/// The grant that started the pane, its host, and its block ID.
type Key = (String, String, String);

/// A pane's host and block ID.
type Block = (String, String);

/// A pane this server opened, or closed knowing its label.
#[derive(Clone, Debug)]
struct Known {
    session: String,
    /// The label it was last given through this server, or had when this server closed it.
    label: Option<String>,
    /// When that was, so the newest of several panes with one label wins.
    order: u64,
}

/// A closed pane a wait or close may be answered for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    pub block: String,
    /// Named by its label rather than its ID's ending: another pane may have had that label
    /// since, and closed.
    pub by_label: bool,
}

/// How a pane was started.
#[derive(Clone, Debug)]
pub struct Launch {
    /// The session it opened in.
    pub session: String,
    /// The label it opened with, by which it can still be named once Rex has closed it.
    pub label: Option<String>,
    pub terminal: TerminalOptions,
    /// Whether this server keeps its session's events, so how it closed can be read back.
    pub watched: bool,
}

impl Launch {
    pub fn new(
        session: &str,
        label: Option<&str>,
        terminal: &TerminalOptions,
        watched: bool,
    ) -> Self {
        Self {
            session: session.to_owned(),
            label: label.map(str::to_owned),
            terminal: terminal.clone(),
            watched,
        }
    }

    /// Whether Rex closes the pane when its program exits.
    pub fn closes_on_exit(&self) -> bool {
        self.terminal.keep_open != Some(true)
    }

    /// Whether a wait or close that finds it gone may be answered from its session's events.
    pub fn answers_after_close(&self) -> bool {
        self.watched && self.closes_on_exit()
    }
}

#[derive(Debug, Default)]
struct Panes {
    started: HashMap<Key, Launch>,
    /// The last working directory each pane's program was seen in.
    seen: HashMap<Key, String>,
    /// Every pane this server opened or closed knowing its label, kept once it is forgotten.
    known: HashMap<Block, Known>,
    /// How many labels have been noted, for `Known::order`.
    noted: u64,
}

/// One lock guards both maps, so no call can wait on one while holding the other.
#[derive(Clone, Debug, Default)]
pub struct Launched {
    panes: Arc<Mutex<Panes>>,
}

fn key(grant: &str, host: &str, block_id: &str) -> Key {
    (grant.to_owned(), host.to_owned(), block_id.to_owned())
}

fn remember<K: Clone + Eq + Hash, V>(map: &mut HashMap<K, V>, limit: usize, key: K, value: V) {
    if map.len() >= limit && !map.contains_key(&key) {
        let stale = map.keys().next().cloned();
        if let Some(stale) = stale {
            map.remove(&stale);
        }
    }
    map.insert(key, value);
}

impl Launched {
    fn lock(&self) -> MutexGuard<'_, Panes> {
        self.panes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remembers how `block_id` was started, when it was given a command, and in any case
    /// the label it opened with.
    pub fn record(&self, grant: &str, host: &str, block_id: &str, launch: Launch) {
        let mut panes = self.lock();
        note(
            &mut panes,
            host,
            &launch.session,
            block_id,
            launch.label.as_deref(),
        );
        if launch.terminal.command.as_ref().is_none_or(Vec::is_empty) {
            return;
        }
        remember(
            &mut panes.started,
            MAX_PANES,
            key(grant, host, block_id),
            launch,
        );
    }

    /// Notes `block_id`'s label (`None` for none): one this server gave it, or that it had when
    /// this server closed it. This server's panes are noted as they open.
    pub fn label(&self, host: &str, session: &str, block_id: &str, label: Option<&str>) {
        note(&mut self.lock(), host, session, block_id, label);
    }

    /// Whether `block_id` may have been labelled `name` when it closed: unless this server
    /// opened or closed it under another label, it may have been.
    pub fn may_have_been(&self, host: &str, block_id: &str, name: &str) -> bool {
        self.lock()
            .known
            .get(&(host.to_owned(), block_id.to_owned()))
            .is_none_or(|known| known.label.as_deref() == Some(name))
    }

    /// Remembers that `block_id`'s program was running in `cwd`.
    pub fn saw_cwd(&self, grant: &str, host: &str, block_id: &str, cwd: &str) {
        remember(
            &mut self.lock().seen,
            MAX_PANES,
            key(grant, host, block_id),
            cwd.to_owned(),
        );
    }

    /// The working directory `block_id`'s program was last seen in, or else the one this
    /// server started it in.
    pub fn cwd(&self, grant: &str, host: &str, block_id: &str) -> Option<String> {
        let key = key(grant, host, block_id);
        let panes = self.lock();
        panes.seen.get(&key).cloned().or_else(|| {
            panes
                .started
                .get(&key)
                .and_then(|launch| launch.terminal.cwd.clone())
        })
    }

    /// How `block_id` was started.
    pub fn get(&self, grant: &str, host: &str, block_id: &str) -> Option<Launch> {
        self.lock()
            .started
            .get(&key(grant, host, block_id))
            .cloned()
    }

    /// A pane this grant started in `session` whose close can be read back, named by its
    /// label (when it is the newest pane this server gave that label) or by the end of its ID
    /// (the only one).
    pub fn closed_by_name(
        &self,
        grant: &str,
        host: &str,
        session: &str,
        name: &str,
    ) -> Option<Named> {
        if name.is_empty() {
            return None;
        }
        let panes = self.lock();
        let newest = panes
            .known
            .iter()
            .filter(|((h, _), known)| {
                h == host && known.session == session && known.label.as_deref() == Some(name)
            })
            .max_by_key(|(_, known)| known.order);
        if let Some(((_, block), _)) = newest {
            return panes
                .started
                .get(&key(grant, host, block))
                .filter(|launch| launch.session == session && launch.answers_after_close())
                .map(|_| Named {
                    block: block.clone(),
                    by_label: true,
                });
        }
        let mine: Vec<(&String, &Launch)> = panes
            .started
            .iter()
            .filter(|((g, h, _), launch)| {
                g == grant && h == host && launch.session == session && launch.answers_after_close()
            })
            .map(|((_, _, block), launch)| (block, launch))
            .collect();
        match mine
            .iter()
            .filter(|(block, _)| block.ends_with(name))
            .collect::<Vec<_>>()
            .as_slice()
        {
            [(block, _)] => Some(Named {
                block: (*block).clone(),
                by_label: false,
            }),
            _ => None,
        }
    }

    /// Forgets how `block_id` was started, once it is closed. Its label is kept.
    pub fn forget(&self, grant: &str, host: &str, block_id: &str) {
        let key = key(grant, host, block_id);
        let mut panes = self.lock();
        panes.started.remove(&key);
        panes.seen.remove(&key);
    }
}

fn note(panes: &mut Panes, host: &str, session: &str, block_id: &str, label: Option<&str>) {
    panes.noted += 1;
    let known = Known {
        session: session.to_owned(),
        label: label.map(str::to_owned),
        order: panes.noted,
    };
    remember(
        &mut panes.known,
        MAX_KNOWN,
        (host.to_owned(), block_id.to_owned()),
        known,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch(terminal: &TerminalOptions) -> Launch {
        Launch::new("session:s", None, terminal, true)
    }

    #[test]
    fn a_pane_is_remembered_for_its_grant_and_host_until_forgotten() {
        let launched = Launched::default();
        let server = TerminalOptions {
            command: Some(vec!["python3".into(), "-m".into(), "http.server".into()]),
            cwd: Some("/srv".into()),
            ..Default::default()
        };
        launched.record("me", "local", "block:1", launch(&server));
        launched.record(
            "me",
            "local",
            "block:2",
            launch(&TerminalOptions::default()),
        );
        assert!(launched.get("you", "local", "block:1").is_none());
        assert!(launched.get("me", "z", "block:1").is_none());
        assert!(
            launched.get("me", "local", "block:2").is_none(),
            "no command"
        );
        let got = launched.get("me", "local", "block:1").unwrap();
        assert_eq!(got.terminal.command, server.command);
        assert_eq!(got.session, "session:s");
        launched.forget("me", "local", "block:1");
        assert!(launched.get("me", "local", "block:1").is_none());
        for i in 0..MAX_PANES + 10 {
            launched.record("me", "local", &format!("block:{i}"), launch(&server));
        }
        assert_eq!(launched.lock().started.len(), MAX_PANES);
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
        launched.record("me", "local", "block:1", launch(&server));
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

    /// Found in review: `cwd` held one lock while taking the other, and `forget` took them in
    /// the opposite order, so two restarts at once could deadlock.
    #[test]
    fn lookups_and_forgetting_at_once_do_not_deadlock() {
        let launched = Launched::default();
        let server = TerminalOptions {
            command: Some(vec!["make".into()]),
            cwd: Some("/srv".into()),
            ..Default::default()
        };
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let launched = launched.clone();
                let server = server.clone();
                std::thread::spawn(move || {
                    for i in 0..2000 {
                        let block = format!("block:{}", i % 8);
                        if t % 2 == 0 {
                            launched.record("me", "local", &block, launch(&server));
                            let _ = launched.cwd("me", "local", &block);
                        } else {
                            launched.saw_cwd("me", "local", &block, "/x");
                            launched.forget("me", "local", &block);
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn a_closed_pane_is_found_by_label_or_id_ending_in_its_own_session() {
        let launched = Launched::default();
        let program = TerminalOptions {
            command: Some(vec!["sh".into(), "-c".into(), "exit 0".into()]),
            ..Default::default()
        };
        let kept = TerminalOptions {
            keep_open: Some(true),
            ..program.clone()
        };
        let named = |label: &str, terminal: &TerminalOptions, watched: bool| {
            Launch::new("session:s", Some(label), terminal, watched)
        };
        launched.record("me", "local", "block:aa12", named("repl", &program, true));
        launched.record("me", "local", "block:bb22", named("repl", &program, true));
        launched.record("me", "local", "block:cc33", named("kept", &kept, true));
        launched.record("me", "local", "block:dd44", named("blind", &program, false));
        let find = |grant: &str, session: &str, name: &str| {
            launched
                .closed_by_name(grant, "local", session, name)
                .map(|named| (named.block, named.by_label))
        };
        let found = |block: &str, by_label: bool| Some((block.to_owned(), by_label));
        assert_eq!(find("me", "session:s", "repl"), found("block:bb22", true));
        assert_eq!(find("me", "session:s", "aa12"), found("block:aa12", false));
        assert_eq!(find("me", "session:s", "kept"), None, "stays open on exit");
        assert_eq!(find("me", "session:s", "blind"), None, "events not kept");
        assert_eq!(find("me", "session:other", "repl"), None);
        assert_eq!(find("you", "session:s", "repl"), None);
        assert_eq!(find("me", "session:s", "12"), found("block:aa12", false));
        assert_eq!(find("me", "session:s", "2"), None, "two IDs end in 2");
        assert_eq!(find("me", "session:s", "44"), None, "events not kept");
        assert_eq!(find("me", "session:s", ""), None);

        // A newer pane took the label: the older one's close no longer answers to it, even
        // when the newer one is a shell, which isn't remembered otherwise.
        let shell = TerminalOptions::default();
        launched.record("me", "local", "block:ee55", named("repl", &shell, true));
        assert_eq!(find("me", "session:s", "repl"), None);
        assert_eq!(find("me", "session:s", "bb22"), found("block:bb22", false));
        assert!(launched.get("me", "local", "block:ee55").is_none());
        launched.record("me", "local", "block:ff66", named("repl", &kept, true));
        assert_eq!(find("me", "session:s", "repl"), None, "stays open on exit");

        // Renamed through this server, a pane answers to its new label, and no longer to its
        // old one; another grant's pane given the label counts too.
        launched.label("local", "session:s", "block:aa12", Some("first"));
        assert_eq!(find("me", "session:s", "first"), found("block:aa12", true));
        launched.label("local", "session:s", "block:aa12", Some("other"));
        assert_eq!(find("me", "session:s", "first"), None);
        launched.record("you", "local", "block:gg77", named("other", &program, true));
        assert_eq!(find("me", "session:s", "other"), None);
    }

    #[test]
    fn only_a_pane_known_by_another_label_cannot_have_had_one() {
        let launched = Launched::default();
        let program = TerminalOptions {
            command: Some(vec!["make".into()]),
            ..Default::default()
        };
        launched.record(
            "me",
            "local",
            "block:1",
            Launch::new("session:s", Some("build"), &program, true),
        );
        launched.label("local", "session:s", "block:2", None);
        launched.label("local", "session:s", "block:3", Some("web"));
        launched.forget("me", "local", "block:1");
        assert!(
            launched.may_have_been("local", "block:1", "build"),
            "kept once forgotten"
        );
        assert!(!launched.may_have_been("local", "block:2", "build"));
        assert!(!launched.may_have_been("local", "block:3", "build"));
        assert!(
            launched.may_have_been("local", "block:4", "build"),
            "not known"
        );
        assert!(
            launched.may_have_been("z", "block:3", "build"),
            "another host's"
        );
    }
}
