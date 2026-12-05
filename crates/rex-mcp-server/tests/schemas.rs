//! The generated tool schemas keep every argument the hand-written schemas had, and describe
//! results and errors for every tool.

use std::collections::BTreeSet;

use rex_mcp_server::{ErrorCode, build_catalog};
use serde_json::Value;

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

fn strings(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn accepts_null(schema: &Value) -> bool {
    let has_null = |v: &Value| v.as_array().is_some_and(|a| a.iter().any(|t| t == "null"));
    schema["type"] == "null"
        || has_null(&schema["type"])
        || ["anyOf", "oneOf"].iter().any(|k| {
            schema[*k]
                .as_array()
                .is_some_and(|opts| opts.iter().any(accepts_null))
        })
}

/// Every field the old schema let be `null`, at any depth, still accepts `null`.
fn assert_nulls_kept(name: &str, path: &str, old: &Value, new: &Value) {
    if accepts_null(old) {
        assert!(
            accepts_null(new),
            "{name}{path}: null is no longer accepted: {new}"
        );
    }
    if let Some(props) = old["properties"].as_object() {
        for (key, old_prop) in props {
            assert_nulls_kept(
                name,
                &format!("{path}.{key}"),
                old_prop,
                &new["properties"][key],
            );
        }
    }
    if old.get("items").is_some() {
        assert_nulls_kept(name, &format!("{path}[]"), &old["items"], &new["items"]);
    }
}

#[test]
fn generated_input_schemas_keep_nullable_fields() {
    let before: serde_json::Map<String, Value> =
        serde_json::from_str(include_str!("fixtures/input_schemas_v0.json")).unwrap();
    let mut checked = 0;
    for op in build_catalog() {
        let name = op.tool_name();
        // Tools added since v0 have nothing to keep.
        let Some(old) = before.get(&name) else {
            continue;
        };
        assert_nulls_kept(&name, "", old, &op.input_schema);
        checked += before[&name].to_string().matches("\"null\"").count();
    }
    assert!(
        checked >= 9,
        "the fixture has nullable readFile and pasteFiles fields"
    );
}

/// Deliberate breaks of the v0 schemas, each with the reason it was safe to make.
const ALLOWED_BREAKS: &[(&str, &str, &str)] = &[
    // Without it, Rex closed whichever window was active, with every pane in it (0.2.1).
    ("rex_windows_close", "windowId", "required"),
    // Rex always rejected calls without these, so no working call breaks (0.2.1).
    ("rex_windows_setLabel", "windowId", "required"),
    ("rex_blocks_setLabel", "blockId", "required"),
    // The v0 arguments never matched Rex's session.resize_pane: no call ever worked (0.2.1).
    ("rex_blocks_resize", "blockId", "removed"),
    ("rex_blocks_resize", "delta", "removed"),
    ("rex_blocks_resize", "direction", "required"),
    ("rex_blocks_resize", "beforeBlockId", "required"),
    ("rex_blocks_resize", "afterBlockId", "required"),
    ("rex_blocks_resize", "ratio", "required"),
];

fn unexcused(name: &str, arg: &str, change: &str) -> bool {
    !ALLOWED_BREAKS
        .iter()
        .any(|&(tool, a, c)| tool == name && a == arg && c == change)
}

/// Every call that worked against the v0 schemas still validates: no tool or argument was
/// removed, no argument became required, and no enum value was dropped. Tools and optional
/// arguments may be added. `ALLOWED_BREAKS` lists the deliberate exceptions.
#[test]
fn generated_input_schemas_keep_the_original_arguments() {
    let before: serde_json::Map<String, Value> =
        serde_json::from_str(include_str!("fixtures/input_schemas_v0.json")).unwrap();
    let catalog = build_catalog();
    let names = catalog
        .iter()
        .map(|op| op.tool_name())
        .collect::<BTreeSet<_>>();
    let removed: Vec<_> = before.keys().filter(|n| !names.contains(*n)).collect();
    assert!(removed.is_empty(), "tools removed: {removed:?}");
    for op in &catalog {
        let name = op.tool_name();
        let Some(old) = before.get(&name) else {
            continue;
        };
        let new = &op.input_schema;
        assert_eq!(new["type"], "object", "{name}");
        let missing: Vec<_> = keys(&old["properties"])
            .difference(&keys(&new["properties"]))
            .filter(|arg| unexcused(&name, arg, "removed"))
            .cloned()
            .collect();
        assert!(missing.is_empty(), "{name}: arguments removed: {missing:?}");
        let newly_required: Vec<_> = strings(&new["required"])
            .difference(&strings(&old["required"]))
            .filter(|arg| unexcused(&name, arg, "required"))
            .cloned()
            .collect();
        assert!(
            newly_required.is_empty(),
            "{name}: arguments became required: {newly_required:?}"
        );
        for (prop, old_prop) in old["properties"].as_object().unwrap() {
            let new_prop = &new["properties"][prop];
            if old_prop.get("enum").is_some() {
                let dropped: Vec<_> = strings(&old_prop["enum"])
                    .difference(&strings(&new_prop["enum"]))
                    .cloned()
                    .collect();
                assert!(
                    dropped.is_empty(),
                    "{name}.{prop}: enum values dropped: {dropped:?}"
                );
            }
        }
    }
}

#[test]
fn every_tool_documents_its_result_and_errors() {
    for op in build_catalog() {
        let name = op.tool_name();
        let text = op.output_schema.to_string() + &op.input_schema.to_string();
        assert!(
            !text.contains("$ref") && !text.contains("$defs") && !text.contains("$schema"),
            "{name}: schemas must be self-contained"
        );
        assert!(op.output_schema.is_object(), "{name}");
        if op.structured {
            assert_eq!(op.output_schema["type"], "object", "{name}");
        }
        for code in [
            ErrorCode::PolicyDenied,
            ErrorCode::RexInvalidInput,
            ErrorCode::RexConnectionLost,
        ] {
            assert!(op.errors.contains(&code), "{name}: {code}");
        }
    }
}

#[test]
fn wait_for_exit_distinguishes_exit_timeout_and_errors() {
    let catalog = build_catalog();
    let op = catalog
        .iter()
        .find(|op| op.name == "terminals_waitForExit")
        .unwrap();
    assert!(op.structured);
    let variants = op.output_schema["anyOf"].as_array().expect("a union");
    let timed_out: Vec<_> = variants
        .iter()
        .map(|v| v["properties"]["timedOut"]["const"].clone())
        .collect();
    assert_eq!(timed_out, [Value::Bool(false), Value::Bool(true)]);
    let exited = &variants[0];
    assert_eq!(
        exited["properties"]["exit"]["properties"]["exitCode"]["type"],
        "integer"
    );
    for code in [ErrorCode::RexBlockClosed, ErrorCode::RexSessionNotFound] {
        assert!(op.errors.contains(&code), "{code}");
    }
}

/// `rex_describe` lists each tool's own error codes and the shared groups once, so describing
/// every tool costs far less than repeating the shared codes in each one.
#[test]
fn compact_descriptions_list_shared_errors_once() {
    use rex_mcp_server::describe_operation;
    use rex_policy::{Preset, Principal};

    let ops = build_catalog();
    let principal = Principal::local_stdio(Preset::Full);
    let size = |compact: bool| -> usize {
        ops.iter()
            .map(|op| {
                describe_operation(&ops, &principal, op.name, compact)
                    .to_string()
                    .len()
            })
            .sum()
    };
    let (full, compact) = (size(false), size(true));
    // Every tool shares the common codes, so leaving them out of each one saves at least that
    // much per tool. (A ratio of the totals would instead depend on how big the tools are.)
    let common = rex_mcp_server::catalog::shared_error_docs()["common"]
        .to_string()
        .len();
    assert!(
        full - compact >= ops.len() * common,
        "compact descriptions ({compact} bytes) should save at least the {common}-byte common \
         error list in each of the {} tools, compared with the full ones ({full} bytes)",
        ops.len()
    );
    for op in &ops {
        let desc = describe_operation(&ops, &principal, op.name, true);
        let groups = desc["sharedErrors"].as_array().unwrap();
        assert!(groups.iter().any(|g| g == "common"), "{}", op.name);
        assert_eq!(
            groups.iter().any(|g| g == "rexApi"),
            op.rex_api,
            "{}",
            op.name
        );
    }
}

/// Tools that return Rex's response unchanged advertise Rex's schema for it, open to fields a
/// newer Rex adds. Only `api_call`, which can call any method, and `server_help`, whose result
/// Rex doesn't describe, keep the generic description.
#[test]
fn passthrough_results_carry_rex_schemas() {
    fn closed(v: &Value) -> bool {
        match v {
            Value::Object(o) => {
                o.get("additionalProperties") == Some(&Value::Bool(false)) || o.values().any(closed)
            }
            Value::Array(a) => a.iter().any(closed),
            _ => false,
        }
    }
    let catalog = build_catalog();
    for op in &catalog {
        let desc = op.output_schema["description"].as_str().unwrap_or_default();
        if desc.starts_with("Rex's response, unchanged") {
            assert!(
                matches!(op.name, "api_call" | "server_help"),
                "{} has no Rex schema",
                op.name
            );
            continue;
        }
        if desc.starts_with("Rex's `") {
            assert!(!closed(&op.output_schema), "{}: closed schema", op.name);
        }
    }
    let view = catalog
        .iter()
        .find(|op| op.name == "sessions_view")
        .unwrap();
    assert!(
        view.output_schema["properties"]["windows"].is_object(),
        "{}",
        view.output_schema
    );
    let split = catalog
        .iter()
        .find(|op| op.name == "blocks_splitBeside")
        .unwrap();
    assert!(
        split.output_schema["required"]
            .to_string()
            .contains("block_ids")
    );
}

/// Found in review: `blocks_close` advertised Rex's `block.close` schema, which requires
/// `revision`, though closing a pane that closed itself on exit returns
/// `{ block_id, already_closed: true }` without one.
#[test]
fn closing_an_already_closed_pane_is_in_the_close_schema() {
    let catalog = build_catalog();
    let close = catalog.iter().find(|op| op.name == "blocks_close").unwrap();
    let schema = &close.output_schema;
    assert_eq!(
        schema["properties"]["already_closed"]["const"], true,
        "{schema}"
    );
    let required = schema["required"].as_array().unwrap();
    assert!(
        required.contains(&serde_json::json!("block_id")),
        "{schema}"
    );
    assert!(
        !required.contains(&serde_json::json!("revision")),
        "{schema}"
    );
}
