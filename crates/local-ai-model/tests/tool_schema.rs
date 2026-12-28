use local_ai_model::{ToolSchemaError, ToolSchemaLimits, ToolSchemaValidator};
use serde_json::{Value, json};

#[test]
fn accepts_valid_arguments_and_rejects_schema_mismatches() {
    let schema = json!({
        "type": "object",
        "properties": {
            "path": {"type": "string", "pattern": "^[a-z/]+$"},
            "line": {"type": "integer", "minimum": 1}
        },
        "required": ["path"],
        "additionalProperties": false
    });
    let validator = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default())
        .expect("schema compiles");
    assert!(
        validator
            .validate(&json!({"path": "src/lib", "line": 4}))
            .is_ok()
    );
    assert!(matches!(
        validator.validate(&json!({"path": "SRC", "extra": true})),
        Err(ToolSchemaError::InvalidArguments { .. })
    ));
    assert_eq!(
        validator.validate(&json!(["src/lib.rs"])),
        Err(ToolSchemaError::ArgumentsNotObject)
    );
}

#[test]
fn local_references_work_but_external_references_fail_closed() {
    let local = json!({
        "type": "object",
        "$defs": {"path": {"type": "string", "minLength": 1}},
        "properties": {"path": {"$ref": "#/$defs/path"}},
        "required": ["path"]
    });
    let validator = ToolSchemaValidator::compile(&local, ToolSchemaLimits::default())
        .expect("local reference compiles");
    assert!(validator.validate(&json!({"path": "Cargo.toml"})).is_ok());
    for reference in [
        "https://example.com/tool.json",
        "file:///etc/passwd",
        "../private.json",
    ] {
        assert!(matches!(
            ToolSchemaValidator::compile(
                &json!({
                    "type": "object",
                    "properties": {"value": {"$ref": reference}}
                }),
                ToolSchemaLimits::default()
            ),
            Err(ToolSchemaError::ExternalReference { .. })
        ));
    }
}

#[test]
fn schemas_regexes_arguments_and_dialects_are_bounded() {
    let limits = ToolSchemaLimits {
        max_schema_bytes: 64,
        max_schema_nodes: 8,
        max_schema_depth: 2,
        max_argument_bytes: 8,
        max_regex_bytes: 1024,
        max_regex_dfa_bytes: 1024,
    };
    assert!(matches!(
        ToolSchemaValidator::compile(
            &json!({"type": "object", "description": "x".repeat(100)}),
            limits
        ),
        Err(ToolSchemaError::SchemaTooLarge { .. })
    ));
    assert!(matches!(
        ToolSchemaValidator::compile(
            &json!({"type": "object", "properties": {"x": {"type": "string"}}}),
            limits
        ),
        Err(ToolSchemaError::TooDeep { .. } | ToolSchemaError::TooManyNodes { .. })
    ));
    assert!(matches!(
        ToolSchemaValidator::compile(
            &json!({"type": "object", "properties": {"x": {"pattern": "(a+)\\1"}}}),
            ToolSchemaLimits::default()
        ),
        Err(ToolSchemaError::InvalidSchema { .. })
    ));
    assert!(matches!(
        ToolSchemaValidator::compile(
            &json!({
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "object"
            }),
            ToolSchemaLimits::default()
        ),
        Err(ToolSchemaError::UnsupportedDialect { .. })
    ));

    let argument_limits = ToolSchemaLimits {
        max_argument_bytes: 8,
        ..ToolSchemaLimits::default()
    };
    let validator = ToolSchemaValidator::compile(&json!({"type": "object"}), argument_limits)
        .expect("bounded schema compiles");
    assert_eq!(
        validator.validate(&json!({"long": "value"})),
        Err(ToolSchemaError::ArgumentsTooLarge { limit: 8 })
    );
}

#[test]
fn malformed_schema_unknown_format_and_excessive_depth_fail_closed() {
    assert!(matches!(
        ToolSchemaValidator::compile(
            &json!({"type": "not-a-json-type"}),
            ToolSchemaLimits::default()
        ),
        Err(ToolSchemaError::InvalidSchema { .. })
    ));
    assert!(matches!(
        ToolSchemaValidator::compile(
            &json!({"type": "object", "properties": {"x": {"format": "owner-magic"}}}),
            ToolSchemaLimits::default()
        ),
        Err(ToolSchemaError::InvalidSchema { .. })
    ));

    let mut nested = Value::Bool(true);
    for _ in 0..80 {
        nested = json!({"not": nested});
    }
    assert!(matches!(
        ToolSchemaValidator::compile(&nested, ToolSchemaLimits::default()),
        Err(ToolSchemaError::TooDeep { limit: 64 })
    ));
}

#[test]
fn compiled_validator_is_reusable_and_cloneable() {
    let validator = ToolSchemaValidator::compile(
        &json!({
            "type": "object",
            "properties": {"count": {"type": "integer", "maximum": 100}},
            "required": ["count"],
            "additionalProperties": false
        }),
        ToolSchemaLimits::default(),
    )
    .expect("schema compiles");
    let cloned = validator.clone();
    for count in 0..10_000 {
        assert!(cloned.validate(&json!({"count": count % 101})).is_ok());
    }
}

#[test]
#[ignore = "explicit million-call schema-validator stress"]
fn million_argument_validations_stress() {
    let validator = ToolSchemaValidator::compile(
        &json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "pattern": "^[a-z0-9_./-]{1,256}$"},
                "line": {"type": "integer", "minimum": 1, "maximum": 1_000_000}
            },
            "required": ["path", "line"],
            "additionalProperties": false
        }),
        ToolSchemaLimits::default(),
    )
    .expect("stress schema compiles");
    let valid = json!({"path": "src/deepseek_v4.rs", "line": 512});
    let invalid = json!({"path": "../../SECRET", "line": 0, "extra": true});
    let mut rejected = 0_u64;
    for turn in 0..1_000_000_u64 {
        let arguments = if turn % 2 == 0 { &valid } else { &invalid };
        rejected += u64::from(validator.validate(arguments).is_err());
    }
    assert_eq!(rejected, 500_000);
}

#[test]
#[ignore = "explicit repeated schema-compilation stress"]
fn ten_thousand_schema_compilations_stress() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "$defs": {"path": {"type": "string", "pattern": "^[a-z0-9_./-]+$"}},
        "properties": {
            "path": {"$ref": "#/$defs/path"},
            "mode": {"enum": ["read", "write"]}
        },
        "required": ["path", "mode"],
        "additionalProperties": false
    });
    for _ in 0..10_000 {
        ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default())
            .expect("stress schema remains compilable");
    }
}
