//! Equivalent bounded string grammars without llama.cpp's large repetition expansion.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write;

const REPETITION_LIMIT: u64 = 2000;
const MAX_FIELD_LENGTH: u64 = 65_536;
type FieldBounds<'a> = (&'a str, u64, u64);

/// Project closed, flat string objects: fully required, or up to eight optional
/// fields. Optional fields track used members, allowing any order without
/// enumerating permutations or permitting duplicate keys.
/// All other
/// schemas retain the existing native schema converter, including tool schemas.
fn bounded_fields(schema: &Value) -> Option<(bool, Vec<FieldBounds<'_>>)> {
    let object = schema.as_object()?;
    if schema["type"] != "object"
        || schema["additionalProperties"] != false
        || object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "type"
                    | "additionalProperties"
                    | "properties"
                    | "required"
                    | "title"
                    | "description"
            )
        })
    {
        return None;
    }
    let properties = schema["properties"].as_object()?;
    let required = schema["required"].as_array()?;
    let optional = required.is_empty() && !properties.is_empty() && properties.len() <= 8;
    if !optional
        && (required.is_empty() || required.len() > 32 || properties.len() != required.len())
    {
        return None;
    }
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    let names = if optional {
        properties.keys().map(String::as_str).collect::<Vec<_>>()
    } else {
        required
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()?
    };
    for name in names {
        if !seen.insert(name) {
            return None;
        }
        let field = properties.get(name)?;
        if field["type"] != "string"
            || field.as_object()?.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "type" | "minLength" | "maxLength" | "title" | "description"
                )
            })
        {
            return None;
        }
        let minimum = field.get("minLength").map_or(Some(0), Value::as_u64)?;
        let maximum = field["maxLength"].as_u64()?;
        if minimum > maximum || maximum > MAX_FIELD_LENGTH {
            return None;
        }
        fields.push((name, minimum, maximum));
    }
    if !fields.iter().any(|(_, _, max)| *max >= REPETITION_LIMIT) {
        return None;
    }
    Some((optional, fields))
}

pub(super) fn grammar(schema: &Value, thinking: bool) -> Option<String> {
    let (optional, fields) = bounded_fields(schema)?;
    // A JSON character is either one unescaped code point or one complete escape.
    // The bounded sequence rules use references rather than {0,large-count}.
    let mut rules = String::from(
        "ws ::= [ \\t\\n\\r]*\nhex ::= [0-9a-fA-F]\njson-char ::= [^\"\\\\\\x00-\\x1f] | \"\\\\\" ([\"\\\\/bfnrt] | \"u\" hex hex hex hex)\nexact-0 ::= \"\"\nexact-1 ::= json-char\nrange-0 ::= \"\"\n",
    );
    let mut exact = BTreeSet::from([0, 1]);
    let mut ranges = BTreeSet::from([0]);
    let mut root = String::from(if thinking {
        "summary ::= \"{\" ws "
    } else {
        "root ::= \"{\" ws "
    });
    for (index, (name, min, max)) in fields.iter().enumerate() {
        let key = serde_json::to_string(&serde_json::to_string(name).ok()?).ok()?;
        if optional {
            let _ = writeln!(
                rules,
                "member-{index} ::= {key} ws \":\" ws field-{index} ws"
            );
        } else {
            if index != 0 {
                root.push_str("\",\" ws ");
            }
            let _ = write!(root, "{key} ws \":\" ws field-{index} ws ");
        }
        exact_rule(*min, &mut exact, &mut rules);
        range_rule(max - min, &mut ranges, &mut exact, &mut rules);
        let _ = writeln!(
            rules,
            "field-{index} ::= \"\\\"\" exact-{min} range-{} \"\\\"\"",
            max - min
        );
    }
    if optional {
        root.push_str("members-0 ");
        optional_member_rules(fields.len(), &mut rules);
    }
    root.push_str("\"}\" ws\n");
    root.push_str(&rules);
    if thinking {
        // The native template has prefilled <think>. Constrain the final JSON
        // after its closing tag, leaving reasoning under the existing budget.
        // The DFA excludes only the closing tag from the reasoning body.
        root.push_str(
            "root ::= thought \"</think>\" ws summary\n\
             thought ::= | [<] thought-1 | [^<] thought\n\
             thought-1 ::= | [<] thought-1 | [/] thought-2 | [^/<] thought\n\
             thought-2 ::= | [<] thought-1 | [t] thought-3 | [^<t] thought\n\
             thought-3 ::= | [<] thought-1 | [h] thought-4 | [^<h] thought\n\
             thought-4 ::= | [<] thought-1 | [i] thought-5 | [^<i] thought\n\
             thought-5 ::= | [<] thought-1 | [n] thought-6 | [^<n] thought\n\
             thought-6 ::= | [<] thought-1 | [k] thought-7 | [^<k] thought\n\
             thought-7 ::= | [<] thought-1 | [^<>] thought\n",
        );
    }
    Some(root)
}

fn optional_member_rules(field_count: usize, rules: &mut String) {
    let first = (0..field_count)
        .map(|index| format!("member-{index} tail-{}", 1 << index))
        .collect::<Vec<_>>()
        .join(" | ");
    let _ = writeln!(rules, "members-0 ::= \"\" | {first}");
    // At most eight fields: 255 tail states rather than 8! full orders.
    for used in 1..(1_usize << field_count) {
        let remaining = (0..field_count)
            .filter(|index| used & (1 << index) == 0)
            .map(|index| format!("\",\" ws member-{index} tail-{}", used | (1 << index)))
            .collect::<Vec<_>>();
        let _ = write!(rules, "tail-{used} ::= \"\"");
        for choice in remaining {
            let _ = write!(rules, " | {choice}");
        }
        rules.push('\n');
    }
}

fn exact_rule(count: u64, seen: &mut BTreeSet<u64>, rules: &mut String) {
    if !seen.insert(count) {
        return;
    }
    let left = count / 2;
    let right = count - left;
    exact_rule(left, seen, rules);
    exact_rule(right, seen, rules);
    let _ = writeln!(rules, "exact-{count} ::= exact-{left} exact-{right}");
}

fn range_rule(count: u64, seen: &mut BTreeSet<u64>, exact: &mut BTreeSet<u64>, rules: &mut String) {
    if !seen.insert(count) {
        return;
    }
    let power = 1_u64 << count.ilog2();
    // Disjoint length ranges: 0..power-1, or power..count. This avoids the
    // expensive ambiguous sequence of independently optional chunks.
    range_rule(power - 1, seen, exact, rules);
    exact_rule(power, exact, rules);
    range_rule(count - power, seen, exact, rules);
    let _ = writeln!(
        rules,
        "range-{count} ::= range-{} | exact-{power} range-{}",
        power - 1,
        count - power
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unsupported_or_small_schemas_keep_the_original_native_converter() {
        let original = json!({"type":"object","additionalProperties":false,
            "required":["text"],"properties":{"text":{"type":"string","maxLength":2000}}});
        assert!(grammar(&original, false).is_some());
        let mut candidate = original.clone();
        candidate["properties"]["text"]["maxLength"] = json!(1999);
        assert!(grammar(&candidate, false).is_none());
        for unsupported in ["pattern", "enum", "format"] {
            let mut candidate = original.clone();
            candidate["properties"]["text"][unsupported] = json!("extra constraint");
            assert!(grammar(&candidate, false).is_none());
        }
        let mut candidate = original.clone();
        candidate["properties"]["additional"] = json!({"type":"string","maxLength":2000});
        assert!(grammar(&candidate, false).is_none());
        candidate = original.clone();
        candidate["required"] = json!(["text", "text"]);
        assert!(grammar(&candidate, false).is_none());
        candidate = original.clone();
        candidate["properties"]["text"]["minLength"] = json!(2001);
        assert!(grammar(&candidate, false).is_none());
        candidate = original;
        candidate["properties"]["text"]["maxLength"] = json!(65_537);
        assert!(grammar(&candidate, false).is_none());
    }

    #[test]
    fn sparse_compaction_fields_use_bounded_states_with_empty_update_support() {
        let schema = json!({"type":"object","additionalProperties":false,"required":[],
        "properties":{
            "findings":{"type":"string","maxLength":2000},
            "next_action":{"type":"string","minLength":1,"maxLength":512}
        }});
        let generated = grammar(&schema, true).unwrap();
        assert!(generated.contains("summary ::= \"{\" ws members-0 \"}\" ws"));
        assert!(generated.contains("members-0 ::= \"\" | member-0 tail-1 | member-1 tail-2"));
        assert!(generated.contains("tail-2 ::= \"\""));
        assert!(generated.contains("tail-3 ::= \"\""));
        assert!(generated.len() < 10_000);
        let mut unsupported = schema;
        unsupported["required"] = json!(["next_action"]);
        assert!(grammar(&unsupported, false).is_none());
    }
}
