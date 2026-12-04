//! "Did you mean" suggestions for a misspelled tool or argument name.

use std::collections::BTreeSet;

use serde_json::Value;

/// The longest name worth suggesting for.
const MAX_NAME: usize = 64;

/// The words of a name, lowercase, split at `_`, `.` and camelCase humps, with a plural `s`
/// dropped, so `blocks_list` and `sessions_listBlocks` share `block` and `list`.
fn words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        let boundary = c == '_' || c == '.' || c == '-' || (c.is_uppercase() && prev_lower);
        if boundary && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if c.is_alphanumeric() {
            word.push(c.to_ascii_lowercase());
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
    }
    if !word.is_empty() {
        words.push(word);
    }
    for w in &mut words {
        if w.len() > 3 && w.ends_with('s') && !w.ends_with("ss") {
            w.pop();
        }
    }
    words
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.to_lowercase().chars().collect();
    let b: Vec<char> = b.to_lowercase().chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut diag = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let next = (diag + usize::from(ca != cb))
                .min(row[j] + 1)
                .min(row[j + 1] + 1);
            diag = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}

/// Up to three of `candidates` that look like `name`: sharing a word, or a few typos away.
pub(crate) fn similar<'a>(
    name: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    // A name this long is no typo, and comparing it with every candidate isn't free.
    if name.len() > MAX_NAME {
        return Vec::new();
    }
    let mine: BTreeSet<String> = words(name).into_iter().collect();
    let close = (name.chars().count() / 3).max(2);
    let mut scored: Vec<(usize, usize, &str)> = candidates
        .into_iter()
        .filter(|c| *c != name)
        .filter_map(|c| {
            let shared = words(c).iter().filter(|w| mine.contains(*w)).count();
            let distance = edit_distance(name, c);
            (shared > 0 || distance <= close).then_some((shared, distance, c))
        })
        .collect();
    // A case slip or a typo or two is the answer on its own.
    if let Some(typo) = scored.iter().filter(|s| s.1 <= 2).min_by_key(|s| s.1) {
        return vec![typo.2];
    }
    // Most shared words first, then fewest edits.
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));
    let best = scored.first().map_or(0, |s| s.0);
    scored
        .into_iter()
        .filter(|s| s.0 == best)
        .take(3)
        .map(|s| s.2)
        .collect()
}

/// Up to three tool names, each `namespace_operation`, that look like `name`. A typo or two is
/// the answer on its own; otherwise the names whose operation shares a word with `name`'s come
/// first, whatever their namespace, so `terminals_split` finds `blocks_splitBeside` rather than
/// `terminals_ports`.
pub(crate) fn similar_tool<'a>(
    name: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    if name.len() > MAX_NAME {
        return Vec::new();
    }
    let candidates: Vec<&str> = candidates.into_iter().filter(|c| *c != name).collect();
    if let Some(typo) = candidates
        .iter()
        .map(|c| (edit_distance(name, c), *c))
        .filter(|(distance, _)| *distance <= 2)
        .min()
    {
        return vec![typo.1];
    }
    let operation = |n: &str| words(n.split_once('_').map_or(n, |(_, op)| op));
    let mine_op: BTreeSet<String> = operation(name).into_iter().collect();
    let mine: BTreeSet<String> = words(name).into_iter().collect();
    let mut scored: Vec<(usize, usize, usize, &str)> = candidates
        .iter()
        .filter_map(|c| {
            let op_shared = operation(c).iter().filter(|w| mine_op.contains(*w)).count();
            let shared = words(c).iter().filter(|w| mine.contains(*w)).count();
            (op_shared > 0).then(|| (op_shared, shared, edit_distance(name, c), *c))
        })
        .collect();
    if scored.is_empty() {
        return similar(name, candidates);
    }
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.cmp(&a.1))
            .then(a.2.cmp(&b.2))
            .then(a.3.cmp(b.3))
    });
    let best = scored[0].0;
    scored
        .into_iter()
        .filter(|s| s.0 == best)
        .take(3)
        .map(|s| s.3)
        .collect()
}

/// `; did you mean `a` or `b`?`, or nothing.
pub(crate) fn did_you_mean(options: &[&str]) -> String {
    match options {
        [] => String::new(),
        [one] => format!("; did you mean `{one}`?"),
        [rest @ .., last] => format!(
            "; did you mean {} or `{last}`?",
            rest.iter()
                .map(|o| format!("`{o}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The argument names an input schema takes, including those of flattened and alternative
/// shapes.
pub(crate) fn schema_keys(schema: &Value) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    collect(schema, &mut keys);
    keys
}

fn collect(schema: &Value, keys: &mut BTreeSet<String>) {
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        keys.extend(props.keys().cloned());
    }
    for group in ["allOf", "anyOf", "oneOf"] {
        for sub in schema
            .get(group)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            collect(sub, keys);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guessed_names_find_the_real_ones() {
        let ops = [
            "sessions_listBlocks",
            "sessions_list",
            "sessions_setLabel",
            "terminals_waitForQuiet",
            "terminals_readTail",
        ];
        assert_eq!(similar("blocks_list", ops)[0], "sessions_listBlocks");
        assert_eq!(similar("terminals_readtail", ops), ["terminals_readTail"]);
        assert!(similar("zzz", ops).is_empty());
        assert!(similar(&"blocks_list".repeat(100), ops).is_empty());
        let args = ["quietForMs", "timeoutMs", "sessionId", "blockId"];
        assert_eq!(similar("quietMs", args)[0], "quietForMs");
        assert_eq!(did_you_mean(&["a", "b"]), "; did you mean `a` or `b`?");
    }

    #[test]
    fn a_tool_is_found_by_its_operation_in_another_namespace() {
        let ops = [
            "blocks_splitBeside",
            "blocks_close",
            "terminals_ports",
            "terminals_pwd",
            "terminals_reset",
            "terminals_readFile",
            "terminals_listDir",
            "sessions_list",
            "windows_close",
        ];
        assert_eq!(similar_tool("terminals_split", ops), ["blocks_splitBeside"]);
        assert_eq!(
            similar_tool("terminals_listFiles", ops),
            ["terminals_listDir", "terminals_readFile", "sessions_list"]
        );
        assert_eq!(similar_tool("terminals_pdw", ops), ["terminals_pwd"]);
        assert_eq!(similar_tool("blocks_destroy", ops)[0], "blocks_close");
        assert!(similar_tool("zzz", ops).is_empty());
        assert_eq!(did_you_mean(&[]), "");
    }
}
