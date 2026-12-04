//! Other names for operations: the ones agents reach for first. Rex calls a pane a block and a
//! tab a window, keeps its file tools on terminals, and lists a session's panes on sessions, so
//! `rex_panes_list` or `rex_files_readFile` would otherwise cost a failed call each. An alias
//! is resolved before anything else, so the permission check, the audit log and an approval
//! all see the operation's own name. Aliases aren't listed as tools.

/// Names that mean another operation, without the `rex_` prefix.
const ALIASES: &[(&str, &str)] = &[
    ("blocks_list", "sessions_listBlocks"),
    ("blocks_split", "blocks_splitBeside"),
    ("blocks_new", "blocks_splitBeside"),
    ("blocks_create", "blocks_splitBeside"),
    ("blocks_rename", "blocks_setLabel"),
    ("blocks_info", "blocks_describe"),
    ("blocks_get", "blocks_describe"),
    ("windows_list", "sessions_view"),
    ("windows_new", "windows_create"),
    ("windows_rename", "windows_setLabel"),
    ("sessions_new", "sessions_create"),
    ("sessions_close", "sessions_destroy"),
    ("sessions_delete", "sessions_destroy"),
    ("sessions_rename", "sessions_setLabel"),
    ("sessions_get", "sessions_view"),
    ("files_read", "terminals_readFile"),
    ("files_readFile", "terminals_readFile"),
    ("files_list", "terminals_listDir"),
    ("files_listDir", "terminals_listDir"),
    ("files_upload", "terminals_pasteFiles"),
    ("blocks_restart", "terminals_restart"),
    ("terminals_split", "blocks_splitBeside"),
    ("terminals_close", "blocks_close"),
    ("terminals_exec", "terminals_run"),
    ("terminals_tail", "terminals_readTail"),
    ("agents_run", "agents_start"),
    ("agents_launch", "agents_start"),
    ("agents_send", "agents_act"),
    ("agents_prompt", "agents_act"),
    ("agents_wait", "agents_waitFor"),
];

/// Namespaces under another name: `panes_close` is `blocks_close`, `tabs_focus` is
/// `windows_focus`.
const NAMESPACES: &[(&str, &str)] = &[("panes", "blocks"), ("tabs", "windows")];

/// The operation `name` (without `rex_`) means, when it isn't one itself: an alias, or an
/// operation or alias under another namespace's name. `exists` says whether a name is an
/// operation.
pub fn resolve(name: &str, exists: impl Fn(&str) -> bool) -> Option<String> {
    if exists(name) {
        return None;
    }
    let alias = |name: &str| {
        ALIASES
            .iter()
            .find(|(from, _)| *from == name)
            .map(|(_, to)| (*to).to_owned())
    };
    if let Some(to) = alias(name) {
        return Some(to);
    }
    let (namespace, op) = name.split_once('_')?;
    let (_, renamed) = NAMESPACES.iter().find(|(from, _)| *from == namespace)?;
    let swapped = format!("{renamed}_{op}");
    if exists(&swapped) {
        Some(swapped)
    } else {
        alias(&swapped)
    }
}

/// Every alias with the operation it means.
#[cfg(test)]
fn all() -> impl Iterator<Item = (&'static str, &'static str)> {
    ALIASES.iter().copied()
}

/// The namespace `name` means: `panes` is `blocks` and `tabs` is `windows`.
pub fn namespace(name: &str) -> &str {
    NAMESPACES
        .iter()
        .find(|(from, _)| *from == name)
        .map_or(name, |(_, to)| to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops() -> Vec<&'static str> {
        crate::catalog::build_catalog()
            .iter()
            .map(|op| op.name)
            .collect()
    }

    #[test]
    fn every_alias_names_an_operation_and_none_is_one() {
        let ops = ops();
        for (from, to) in all() {
            assert!(
                ops.contains(&to),
                "{from} -> {to}, which isn't an operation"
            );
            assert!(!ops.contains(&from), "{from} is an operation itself");
        }
        for (from, to) in NAMESPACES {
            assert!(
                !ops.iter().any(|op| op.starts_with(&format!("{from}_"))),
                "{from}"
            );
            assert!(
                ops.iter().any(|op| op.starts_with(&format!("{to}_"))),
                "{to}"
            );
        }
    }

    #[test]
    fn guessed_names_resolve() {
        let ops = ops();
        let exists = |name: &str| ops.contains(&name);
        let resolve = |name| resolve(name, exists);
        assert_eq!(
            resolve("blocks_list").as_deref(),
            Some("sessions_listBlocks")
        );
        assert_eq!(
            resolve("panes_list").as_deref(),
            Some("sessions_listBlocks")
        );
        assert_eq!(resolve("panes_close").as_deref(), Some("blocks_close"));
        assert_eq!(resolve("tabs_new").as_deref(), Some("windows_create"));
        assert_eq!(
            resolve("files_readFile").as_deref(),
            Some("terminals_readFile")
        );
        assert_eq!(
            resolve("terminals_run"),
            None,
            "an operation is its own name"
        );
        assert_eq!(resolve("panes_nothing"), None);
        assert_eq!(resolve("nothing"), None);
    }
}
