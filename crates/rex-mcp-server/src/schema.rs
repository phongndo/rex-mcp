//! JSON Schemas generated from the Rust tool types, plus small types that shape them.
//!
//! Schemas are inlined (no `$ref`/`$defs`) and stripped of `$schema`, `title` and Rust-specific
//! `format`s, so MCP clients and models read them directly.

use std::borrow::Cow;
use std::fmt;

use schemars::generate::{Contract, SchemaSettings};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value, json};

/// Longest wait or deadline any tool accepts; larger values are clamped.
pub const MAX_WAIT_MS: u64 = 600_000;

fn generate<T: JsonSchema>(contract: Contract) -> Value {
    let drop_null = contract == Contract::Deserialize;
    let mut settings = SchemaSettings::draft2020_12();
    settings.inline_subschemas = true;
    settings.meta_schema = None;
    settings.contract = contract;
    let schema = settings.into_generator().into_root_schema_for::<T>();
    let mut value = schema.to_value();
    if let Some(root) = value.as_object_mut() {
        root.remove("title");
    }
    clean(&mut value, drop_null);
    value
}

/// Input schema: what a tool accepts. Optional fields read as their plain type. The root has no
/// description of its own (the tool has one; a flattened struct's doc would leak here).
pub fn input_schema<T: JsonSchema>() -> Value {
    let mut schema = generate::<T>(Contract::Deserialize);
    if let Some(root) = schema.as_object_mut() {
        root.remove("description");
    }
    schema
}

/// Output schema: what a tool returns.
pub fn output_schema<T: JsonSchema>() -> Value {
    generate::<T>(Contract::Serialize)
}

fn clean(value: &mut Value, drop_null: bool) {
    match value {
        Value::Object(obj) => {
            obj.remove("$schema");
            if obj.get("default").is_some_and(Value::is_null) {
                obj.remove("default");
            }
            // `true` (any JSON) is valid JSON Schema, but some clients only accept objects.
            if let Some(Value::Object(props)) = obj.get_mut("properties") {
                for prop in props.values_mut() {
                    if *prop == Value::Bool(true) {
                        *prop = Value::Object(Map::new());
                    }
                }
            }
            if obj.get("items") == Some(&Value::Bool(true)) {
                obj.insert("items".into(), Value::Object(Map::new()));
            }
            if obj.get("format").and_then(Value::as_str).is_some_and(|f| {
                matches!(
                    f,
                    "int"
                        | "int8"
                        | "int16"
                        | "int32"
                        | "int64"
                        | "uint"
                        | "uint8"
                        | "uint16"
                        | "uint32"
                        | "uint64"
                        | "float"
                        | "double"
                )
            }) {
                obj.remove("format");
            }
            // Fields marked nullable keep `null`, as their hand-written schemas always had it.
            let keep_null = obj.remove("x-nullable") == Some(Value::Bool(true));
            if drop_null && !keep_null {
                if let Some(Value::Array(types)) = obj.get_mut("type") {
                    types.retain(|t| t != "null");
                    if types.len() == 1 {
                        let only = types.remove(0);
                        obj.insert("type".into(), only);
                    }
                }
                for key in ["anyOf", "oneOf"] {
                    if let Some(Value::Array(options)) = obj.get_mut(key) {
                        options.retain(|o| o.get("type").is_none_or(|t| t != "null"));
                        if options.len() == 1 {
                            let Some(Value::Object(only)) = options.pop() else {
                                continue;
                            };
                            obj.remove(key);
                            for (k, v) in only {
                                obj.entry(k).or_insert(v);
                            }
                        }
                    }
                }
                if let Some(Value::Array(options)) = obj.get_mut("enum") {
                    options.retain(|o| !o.is_null());
                }
            }
            for v in obj.values_mut() {
                clean(v, drop_null);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| clean(v, drop_null)),
        _ => {}
    }
}

/// A literal `true` or `false`: discriminates result variants such as `{ timedOut: true }`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bool<const B: bool>;

impl<const B: bool> Serialize for Bool<B> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(B)
    }
}

impl<const B: bool> JsonSchema for Bool<B> {
    fn schema_name() -> Cow<'static, str> {
        if B { "True".into() } else { "False".into() }
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "boolean", "const": B })
    }
}

/// A JSON `null` that is always present, kept where results have always carried one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Null;

impl Serialize for Null {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_unit()
    }
}

impl JsonSchema for Null {
    fn schema_name() -> Cow<'static, str> {
        "Null".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "null" })
    }
}

/// Milliseconds. Accepts any non-negative whole number (including `1000.0`) and clamps it to
/// [`MAX_WAIT_MS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Millis(pub u64);

impl Millis {
    pub fn duration(self) -> std::time::Duration {
        std::time::Duration::from_millis(self.0)
    }
}

impl<'de> Deserialize<'de> for Millis {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = Millis;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative whole number of milliseconds")
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<Millis, E> {
                Ok(Millis(n.min(MAX_WAIT_MS)))
            }
            fn visit_i64<E: de::Error>(self, n: i64) -> Result<Millis, E> {
                u64::try_from(n)
                    .map(|n| Millis(n.min(MAX_WAIT_MS)))
                    .map_err(|_| E::custom("milliseconds must not be negative"))
            }
            fn visit_f64<E: de::Error>(self, n: f64) -> Result<Millis, E> {
                if n.is_finite() && n >= 0.0 && n.fract() == 0.0 {
                    Ok(Millis((n as u64).min(MAX_WAIT_MS)))
                } else {
                    Err(E::custom(
                        "milliseconds must be a non-negative whole number",
                    ))
                }
            }
        }
        d.deserialize_any(V)
    }
}

impl JsonSchema for Millis {
    fn schema_name() -> Cow<'static, str> {
        "Millis".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        // `integer` accepts whole-valued numbers such as `1000.0`, exactly what the parser takes.
        json_schema!({ "type": "integer", "minimum": 0 })
    }
}

/// A string that must not be empty, such as a session or block ID.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct Id(pub String);

impl Id {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for Id {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s.is_empty() {
            return Err(de::Error::custom("must be a non-empty string"));
        }
        Ok(Id(s))
    }
}

impl JsonSchema for Id {
    fn schema_name() -> Cow<'static, str> {
        "Id".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "minLength": 1 })
    }
}

/// A Rex API response passed through unchanged.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(transparent)]
pub struct RexResponse(pub Value);

impl JsonSchema for RexResponse {
    fn schema_name() -> Cow<'static, str> {
        "RexResponse".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Rex's response with snake_case fields such as `block_ids`, plus a camelCase copy of each ID field (`blockIds`) at the top level and in the objects of top-level lists. `rex_server_help` lists each Rex method's output schema."
        })
    }
}

/// An environment variable's value for a new terminal: a string sets it and `null` removes it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnvValue(pub Option<String>);

impl JsonSchema for EnvValue {
    fn schema_name() -> Cow<'static, str> {
        "EnvValue".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": ["string", "null"], "x-nullable": true })
    }
}

/// A list of strings that also takes one string as a list of one, such as the keys
/// `rex_terminals_sendKeys` presses.
pub fn one_or_more<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    match Value::deserialize(d)? {
        Value::String(one) => Ok(vec![one]),
        value @ Value::Array(_) => serde_json::from_value(value).map_err(de::Error::custom),
        _ => Err(de::Error::custom("pass a string or a list of strings")),
    }
}

/// Tool names: a list, one name, or a list written as a JSON string, as some clients send an
/// array argument.
pub fn names<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    match Value::deserialize(d)? {
        Value::Null => Ok(None),
        Value::String(text) => match serde_json::from_str::<Vec<String>>(&text) {
            Ok(list) => Ok(Some(list)),
            Err(_) => Ok(Some(vec![text])),
        },
        value @ Value::Array(_) => serde_json::from_value(value)
            .map(Some)
            .map_err(de::Error::custom),
        _ => Err(de::Error::custom("pass a tool name or a list of them")),
    }
}

/// What a terminal line must match. A plain string is text the line contains, the usual case;
/// the tagged objects choose between that and a regular expression, and `{ regex }` or
/// `{ substring }` are read as the tagged forms they name.
#[derive(Clone, Debug, PartialEq)]
pub struct LinePattern(pub rex_client::OutputPattern);

impl<'de> Deserialize<'de> for LinePattern {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use rex_client::OutputPattern;
        let shapes = "pass a string, which the line must contain, or { type: \"substring\" or \"regex\", value }";
        let pattern = match Value::deserialize(d)? {
            Value::String(value) => OutputPattern::Substring { value },
            Value::Object(mut fields) if !fields.contains_key("type") => {
                let flags = match fields.remove("flags") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(flags)) => Some(flags),
                    Some(_) => {
                        return Err(de::Error::custom("`flags` must be a string, such as \"i\""));
                    }
                };
                match (fields.remove("regex"), fields.remove("substring")) {
                    (Some(Value::String(value)), None) => OutputPattern::Regex { value, flags },
                    (None, Some(Value::String(value))) if flags.is_none() => {
                        OutputPattern::Substring { value }
                    }
                    _ => return Err(de::Error::custom(shapes)),
                }
            }
            value @ Value::Object(_) => OutputPattern::deserialize(value)
                .map_err(|e| de::Error::custom(format!("{e}; {shapes}")))?,
            _ => return Err(de::Error::custom(shapes)),
        };
        Ok(LinePattern(pattern))
    }
}

impl JsonSchema for LinePattern {
    fn schema_name() -> Cow<'static, str> {
        "LinePattern".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let text = json!({ "type": "string", "description": "Text the line contains, verbatim." });
        let tagged = generator
            .subschema_for::<rex_client::OutputPattern>()
            .to_value();
        let mut shapes = vec![text];
        match tagged.get("oneOf").and_then(Value::as_array) {
            Some(variants) => shapes.extend(variants.iter().cloned()),
            None => shapes.push(tagged),
        }
        json_schema!({
            "description": "The pattern a line must match: a string it contains, or a tagged substring or regex.",
            "oneOf": shapes,
        })
    }
}

/// Extra fields forwarded to Rex as-is (camelCase keys are converted to snake_case).
pub type Passthrough = Map<String, Value>;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Deserialize, JsonSchema)]
    #[serde(rename_all = "camelCase")]
    #[allow(dead_code)]
    struct Sample {
        /// The session.
        session_id: Id,
        label: Option<String>,
        count: Option<u32>,
        timeout_ms: Millis,
    }

    #[test]
    fn input_schemas_are_inline_and_plain() {
        let s = input_schema::<Sample>();
        assert!(s.get("$schema").is_none() && s.get("title").is_none());
        assert_eq!(s["properties"]["label"]["type"], "string");
        assert!(s["properties"]["count"].get("format").is_none());
        assert_eq!(s["properties"]["sessionId"]["description"], "The session.");
        assert_eq!(s["required"], json!(["sessionId", "timeoutMs"]));
        assert!(!s.to_string().contains("$ref"));
        let out = output_schema::<crate::tools::ExecuteResult>();
        assert_eq!(
            out["properties"]["value"],
            json!({ "description": "The script's return value." })
        );
    }

    #[test]
    fn keys_and_names_take_a_string_or_a_list() {
        #[derive(Deserialize)]
        struct Keys {
            #[serde(deserialize_with = "one_or_more")]
            keys: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Names {
            #[serde(default, deserialize_with = "names")]
            names: Option<Vec<String>>,
        }
        let keys = |v: Value| serde_json::from_value::<Keys>(v).map(|k| k.keys);
        assert_eq!(keys(json!({ "keys": "ctrl+c" })).unwrap(), ["ctrl+c"]);
        assert_eq!(
            keys(json!({ "keys": ["up", "enter"] })).unwrap(),
            ["up", "enter"]
        );
        assert!(keys(json!({ "keys": 3 })).is_err());
        let names = |v: Value| serde_json::from_value::<Names>(v).unwrap().names;
        assert_eq!(names(json!({})), None);
        assert_eq!(
            names(json!({ "names": "rex_blocks_close" })).unwrap(),
            ["rex_blocks_close"]
        );
        assert_eq!(
            names(json!({ "names": "[\"rex_blocks_close\",\"rex_terminals_run\"]" })).unwrap(),
            ["rex_blocks_close", "rex_terminals_run"]
        );
        assert_eq!(names(json!({ "names": ["a", "b"] })).unwrap(), ["a", "b"]);
    }

    #[test]
    fn a_line_pattern_takes_a_string_or_a_tagged_object() {
        use rex_client::OutputPattern::{Regex, Substring};
        let read = |v: Value| serde_json::from_value::<LinePattern>(v).map(|p| p.0);
        let substring = |s: &str| Substring {
            value: s.to_owned(),
        };
        assert_eq!(read(json!("ready")).unwrap(), substring("ready"));
        assert_eq!(
            read(json!({ "type": "substring", "value": "ready" })).unwrap(),
            substring("ready")
        );
        assert_eq!(
            read(json!({ "substring": "ready" })).unwrap(),
            substring("ready")
        );
        let regex = Regex {
            value: "^ok".into(),
            flags: Some("i".into()),
        };
        assert_eq!(
            read(json!({ "type": "regex", "value": "^ok", "flags": "i" })).unwrap(),
            regex
        );
        assert_eq!(
            read(json!({ "regex": "^ok", "flags": "i" })).unwrap(),
            regex
        );
        for bad in [
            json!(3),
            json!({ "regex": 3 }),
            json!({ "regex": "a", "substring": "b" }),
            json!({ "substring": "a", "flags": "i" }),
            json!({ "type": "glob", "value": "*" }),
        ] {
            let err = read(bad.clone()).expect_err(&bad.to_string()).to_string();
            assert!(err.contains("pass a string"), "{bad}: {err}");
        }
        let schema = input_schema::<LinePattern>();
        let shapes = schema["oneOf"].as_array().unwrap();
        assert_eq!(shapes[0]["type"], "string");
        assert_eq!(shapes.len(), 3, "{schema}");
    }

    #[test]
    fn millis_accepts_whole_floats_and_clamps() {
        let m: Millis = serde_json::from_value(json!(1000.0)).unwrap();
        assert_eq!(m, Millis(1000));
        let m: Millis = serde_json::from_value(json!(10_000_000)).unwrap();
        assert_eq!(m, Millis(MAX_WAIT_MS));
        assert!(serde_json::from_value::<Millis>(json!(1.5)).is_err());
        assert!(serde_json::from_value::<Millis>(json!(-1)).is_err());
        assert!(serde_json::from_value::<Id>(json!("")).is_err());
    }
}
