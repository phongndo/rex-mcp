//! Key names, as `rex send-key` and Rex key bindings write them, turned into Rex key events.
//!
//! A key is a base key with optional modifiers joined by `+`: `enter`, `ctrl+c`, `shift+tab`,
//! `alt+left`, `A`, `?`, `f5`, or a physical key in brackets such as `[KeyQ]`. Like
//! `rex send-key`, printable keys are read with a US keyboard layout.

use serde_json::{Value, json};

/// One key press, ready to send as the payload of a Rex `key` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPress {
    /// The physical key, in Rex's snake_case W3C code, such as `key_c` or `arrow_up`.
    pub key: String,
    /// Modifiers joined with `+` in Rex's order: shift, ctrl, alt, super.
    pub mods: String,
    /// Modifiers the layout used to produce `text`, such as shift for `A`.
    pub consumed_mods: String,
    /// The text the key types, empty for keys that type nothing or carry ctrl, alt or super.
    pub text: String,
    /// The code point the key types without shift, or 0.
    pub unshifted_codepoint: u32,
}

impl KeyPress {
    /// The `key` event payload for `action` (`press` or `release`).
    pub fn event(&self, action: &str) -> Value {
        json!({
            "type": "key",
            "payload": {
                "key": self.key,
                "mods": self.mods,
                "consumed_mods": self.consumed_mods,
                "text": if action == "release" { "" } else { self.text.as_str() },
                "unshifted_codepoint": self.unshifted_codepoint,
                "composing": false,
                "action": action,
            }
        })
    }
}

const MOD_ORDER: [&str; 4] = ["shift", "ctrl", "alt", "super"];

/// Parses one key such as `ctrl+shift+left`. The error names what isn't a key.
pub fn parse(spec: &str) -> Result<KeyPress, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("an empty key".to_owned());
    }
    // `+` itself is a key: `+`, `ctrl++`.
    let (mod_part, base) = if spec == "+" {
        ("", "+")
    } else if let Some(head) = spec.strip_suffix("++") {
        (head, "+")
    } else {
        match spec.rsplit_once('+') {
            Some((head, base)) => (head, base),
            None => ("", spec),
        }
    };
    let mut held = [false; 4];
    for name in mod_part.split('+').filter(|m| !m.is_empty()) {
        let index = match name.to_ascii_lowercase().as_str() {
            "shift" => 0,
            "ctrl" | "control" => 1,
            "alt" | "opt" | "option" | "meta" => 2,
            "super" | "cmd" | "command" | "win" => 3,
            _ => return Err(format!("`{name}` in `{spec}` is not a modifier")),
        };
        held[index] = true;
    }
    let base_key = base_key(base).ok_or_else(|| format!("`{base}` in `{spec}` is not a key"))?;
    // A shifted symbol such as `?` is shift plus its unshifted key.
    if base_key.shifted {
        held[0] = true;
    }
    let mods = join_mods(&held);
    let plain = !held[1] && !held[2] && !held[3];
    let (text, consumed_mods) = match base_key.unshifted {
        Some(unshifted) if plain => {
            if held[0] {
                (shift_char(unshifted).to_string(), "shift".to_owned())
            } else {
                (unshifted.to_string(), String::new())
            }
        }
        _ => (String::new(), String::new()),
    };
    Ok(KeyPress {
        key: base_key.code,
        mods,
        consumed_mods,
        text,
        unshifted_codepoint: base_key.unshifted.map_or(0, u32::from),
    })
}

fn join_mods(held: &[bool; 4]) -> String {
    MOD_ORDER
        .iter()
        .zip(held)
        .filter(|(_, on)| **on)
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join("+")
}

struct BaseKey {
    code: String,
    /// The character the key types without shift, for printable keys.
    unshifted: Option<char>,
    /// The name was a shifted symbol, such as `?` or `A`.
    shifted: bool,
}

fn base_key(name: &str) -> Option<BaseKey> {
    let named = |code: &str| BaseKey {
        code: code.to_owned(),
        unshifted: None,
        shifted: false,
    };
    // A physical key in brackets: `[KeyQ]`, `[ArrowLeft]`, `[Slash]`.
    if let Some(code) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        let code = w3c_to_snake(code);
        let unshifted = printable_for_code(&code);
        return known_code(&code).then_some(BaseKey {
            code,
            unshifted,
            shifted: false,
        });
    }
    let mut chars = name.chars();
    if let (Some(ch), None) = (chars.next(), chars.next()) {
        return char_key(ch);
    }
    let lower = name.to_ascii_lowercase();
    let code = match lower.as_str() {
        "enter" | "return" | "cr" => "enter",
        "tab" => "tab",
        "esc" | "escape" => "escape",
        "space" | "spacebar" => {
            return Some(BaseKey {
                code: "space".into(),
                unshifted: Some(' '),
                shifted: false,
            });
        }
        "backspace" | "bs" => "backspace",
        "delete" | "del" => "delete",
        "insert" | "ins" => "insert",
        "home" => "home",
        "end" => "end",
        "pageup" | "pgup" | "page_up" => "page_up",
        "pagedown" | "pgdn" | "page_down" => "page_down",
        "up" | "arrow_up" | "arrowup" => "arrow_up",
        "down" | "arrow_down" | "arrowdown" => "arrow_down",
        "left" | "arrow_left" | "arrowleft" => "arrow_left",
        "right" | "arrow_right" | "arrowright" => "arrow_right",
        other if known_code(other) => other,
        _ => return None,
    };
    Some(named(code))
}

/// The key a single character is typed with on a US keyboard.
fn char_key(ch: char) -> Option<BaseKey> {
    let key = |code: &str, unshifted: char, shifted: bool| BaseKey {
        code: code.to_owned(),
        unshifted: Some(unshifted),
        shifted,
    };
    Some(match ch {
        'a'..='z' => key(&format!("key_{ch}"), ch, false),
        'A'..='Z' => {
            let lower = ch.to_ascii_lowercase();
            key(&format!("key_{lower}"), lower, true)
        }
        '0'..='9' => key(&format!("digit_{ch}"), ch, false),
        ' ' => key("space", ' ', false),
        _ => {
            if let Some((code, unshifted)) = SYMBOLS.iter().find(|(_, c)| *c == ch) {
                return Some(key(code, *unshifted, false));
            }
            let (unshifted, _) = SHIFTED.iter().find(|(_, s)| *s == ch)?;
            let (code, _) = SYMBOLS
                .iter()
                .chain(DIGITS.iter())
                .find(|(_, c)| c == unshifted)?;
            key(code, *unshifted, true)
        }
    })
}

/// Punctuation keys and the character each types without shift.
const SYMBOLS: [(&str, char); 11] = [
    ("minus", '-'),
    ("equal", '='),
    ("bracket_left", '['),
    ("bracket_right", ']'),
    ("backslash", '\\'),
    ("semicolon", ';'),
    ("quote", '\''),
    ("comma", ','),
    ("period", '.'),
    ("slash", '/'),
    ("backquote", '`'),
];

const DIGITS: [(&str, char); 10] = [
    ("digit_0", '0'),
    ("digit_1", '1'),
    ("digit_2", '2'),
    ("digit_3", '3'),
    ("digit_4", '4'),
    ("digit_5", '5'),
    ("digit_6", '6'),
    ("digit_7", '7'),
    ("digit_8", '8'),
    ("digit_9", '9'),
];

/// Each unshifted character and what shift makes it type on a US keyboard.
const SHIFTED: [(char, char); 21] = [
    ('1', '!'),
    ('2', '@'),
    ('3', '#'),
    ('4', '$'),
    ('5', '%'),
    ('6', '^'),
    ('7', '&'),
    ('8', '*'),
    ('9', '('),
    ('0', ')'),
    ('-', '_'),
    ('=', '+'),
    ('[', '{'),
    (']', '}'),
    ('\\', '|'),
    (';', ':'),
    ('\'', '"'),
    (',', '<'),
    ('.', '>'),
    ('/', '?'),
    ('`', '~'),
];

fn shift_char(ch: char) -> char {
    if ch.is_ascii_lowercase() {
        return ch.to_ascii_uppercase();
    }
    SHIFTED
        .iter()
        .find(|(base, _)| *base == ch)
        .map_or(ch, |(_, shifted)| *shifted)
}

fn printable_for_code(code: &str) -> Option<char> {
    if let Some(letter) = code.strip_prefix("key_") {
        return letter.chars().next();
    }
    if code == "space" {
        return Some(' ');
    }
    SYMBOLS
        .iter()
        .chain(DIGITS.iter())
        .find(|(c, _)| *c == code)
        .map(|(_, ch)| *ch)
}

/// `KeyQ` → `key_q`, `ArrowLeft` → `arrow_left`, `Digit1` → `digit_1`, `F5` → `f5`.
fn w3c_to_snake(code: &str) -> String {
    let mut out = String::with_capacity(code.len() + 4);
    let mut prev: Option<char> = None;
    for ch in code.chars() {
        let boundary = match prev {
            Some(p) => {
                (ch.is_ascii_uppercase() && (p.is_ascii_lowercase() || p.is_ascii_digit()))
                    || (ch.is_ascii_digit() && p.is_ascii_lowercase() && !out.starts_with('f'))
            }
            None => false,
        };
        if boundary {
            out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
        prev = Some(ch);
    }
    out
}

/// Rex's key codes, other than those `base_key` names itself.
fn known_code(code: &str) -> bool {
    const CODES: &[&str] = &[
        "backquote",
        "backslash",
        "bracket_left",
        "bracket_right",
        "comma",
        "equal",
        "minus",
        "period",
        "quote",
        "semicolon",
        "slash",
        "intl_backslash",
        "intl_ro",
        "intl_yen",
        "alt_left",
        "alt_right",
        "backspace",
        "caps_lock",
        "context_menu",
        "control_left",
        "control_right",
        "enter",
        "meta_left",
        "meta_right",
        "shift_left",
        "shift_right",
        "space",
        "tab",
        "convert",
        "kana_mode",
        "non_convert",
        "delete",
        "end",
        "help",
        "home",
        "insert",
        "page_down",
        "page_up",
        "arrow_down",
        "arrow_left",
        "arrow_right",
        "arrow_up",
        "num_lock",
        "numpad_add",
        "numpad_backspace",
        "numpad_clear",
        "numpad_clear_entry",
        "numpad_comma",
        "numpad_decimal",
        "numpad_divide",
        "numpad_enter",
        "numpad_equal",
        "numpad_multiply",
        "numpad_paren_left",
        "numpad_paren_right",
        "numpad_subtract",
        "numpad_separator",
        "numpad_up",
        "numpad_down",
        "numpad_right",
        "numpad_left",
        "numpad_begin",
        "numpad_home",
        "numpad_end",
        "numpad_insert",
        "numpad_delete",
        "numpad_page_up",
        "numpad_page_down",
        "escape",
        "fn",
        "fn_lock",
        "print_screen",
        "scroll_lock",
        "pause",
        "copy",
        "cut",
        "paste",
    ];
    if CODES.contains(&code) {
        return true;
    }
    // Only the canonical spelling: `f5`, not `f05` or `f+5`, since Rex gets the code as given.
    let numbered = |prefix: &str, max: u32| {
        code.strip_prefix(prefix)
            .and_then(|n| n.parse::<u32>().ok().filter(|v| v.to_string() == n))
            .is_some_and(|n| n <= max)
    };
    (code.len() == 5 && code.starts_with("key_") && code.as_bytes()[4].is_ascii_lowercase())
        || numbered("digit_", 9)
        || numbered("numpad_", 9)
        || (numbered("f", 25) && code != "f0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(spec: &str) -> (String, String, String, u32) {
        let k = parse(spec).unwrap();
        (k.key, k.mods, k.text, k.unshifted_codepoint)
    }

    #[test]
    fn reads_keys_like_rex_send_key() {
        assert_eq!(
            key("ctrl+c"),
            ("key_c".into(), "ctrl".into(), "".into(), 99)
        );
        assert_eq!(key("enter"), ("enter".into(), "".into(), "".into(), 0));
        assert_eq!(key("a"), ("key_a".into(), "".into(), "a".into(), 97));
        assert_eq!(key("A"), ("key_a".into(), "shift".into(), "A".into(), 97));
        assert_eq!(key("?"), ("slash".into(), "shift".into(), "?".into(), 47));
        assert_eq!(
            key("shift+tab"),
            ("tab".into(), "shift".into(), "".into(), 0)
        );
        assert_eq!(
            key("Ctrl+Alt+Left"),
            ("arrow_left".into(), "ctrl+alt".into(), "".into(), 0)
        );
        assert_eq!(key("cmd+shift+k").1, "shift+super");
        assert_eq!(key("space"), ("space".into(), "".into(), " ".into(), 32));
        assert_eq!(key("+"), ("equal".into(), "shift".into(), "+".into(), 61));
        assert_eq!(key("ctrl++").1, "shift+ctrl");
        assert_eq!(key("[KeyQ]"), ("key_q".into(), "".into(), "q".into(), 113));
        assert_eq!(key("[ArrowLeft]").0, "arrow_left");
        assert_eq!(key("[Digit1]").0, "digit_1");
        assert_eq!(key("f12").0, "f12");
        assert_eq!(key("numpad_enter").0, "numpad_enter");
        assert_eq!(parse("A").unwrap().consumed_mods, "shift");
    }

    #[test]
    fn rejects_what_is_not_a_key() {
        for bad in [
            "f05",
            "f00",
            "digit_01",
            "numpad_007",
            "[F05]",
            "ctrl+",
            "hyper+a",
            "notakey",
            "[NotAKey]",
            "f0",
            "f26",
            "é",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn releases_type_nothing() {
        let k = parse("x").unwrap();
        assert_eq!(k.event("press")["payload"]["text"], "x");
        assert_eq!(k.event("release")["payload"]["text"], "");
        assert_eq!(k.event("release")["payload"]["action"], "release");
    }
}
