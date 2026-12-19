use oasi_core::{Message, parse};
use serde_json::{Value, json};

fn service() -> Value {
    json!({
        "kind": "service",
        "version": "draft-01",
        "service": "urn:example:workshop",
        "capabilities": [{
            "id": "sample",
            "description": "Read a sample",
            "methods": [{
                "profile": "https://profiles.example/sample/v1",
                "authentication": {"method": "http.bearer"},
                "parameters": {},
                "requires": []
            }]
        }]
    })
}

fn decode(doc: &Value) -> Result<Message, String> {
    parse(&serde_json::to_vec(doc).unwrap())
}

#[test]
fn endpoint_requires_an_explicit_https_authority() {
    let mut doc = service();
    for invalid in [
        "http://example.org",
        "https:///example.org/access",
        "https://@example.org",
        "https://example.org:/access",
        "https://example.org/#fragment",
        "https://example.org/a%2",
        "https://example.org/?bad=%GG",
    ] {
        doc["access_endpoint"] = json!(invalid);
        assert!(decode(&doc).is_err(), "unexpectedly accepted {invalid}");
    }
    for valid in [
        "https://example.org",
        "https://[2001:db8::1]:9443/access",
        "https://example.org/access?contact=user@example.org&ref=read%20only",
    ] {
        doc["access_endpoint"] = json!(valid);
        assert!(decode(&doc).is_ok(), "unexpectedly rejected {valid}");
    }
}

#[test]
fn duplicate_keys_in_unknown_extensions_are_rejected_after_unescaping() {
    let mut doc = service();
    doc["extensions"] = json!({"urn:example:display": {"name": "a"}});
    let raw = doc
        .to_string()
        .replace(r#""name":"a""#, r#""name":"a","\u006eame":"b""#);
    assert!(parse(raw.as_bytes()).unwrap_err().contains("duplicate key"));
}

#[test]
fn optional_extensions_roundtrip_while_critical_extensions_stop_processing() {
    let mut doc = service();
    doc["extensions"] = json!({"urn:example:display": {"features": [true, null, 2]}});
    let msg = decode(&doc).unwrap();
    assert_eq!(serde_json::to_value(msg).unwrap(), doc);
    doc["critical"] = json!(["urn:example:display"]);
    assert!(decode(&doc).is_err());
}

#[test]
fn optional_fields_cannot_be_null_and_unknown_keys_are_rejected() {
    let mut doc = service();
    doc["access_endpoint"] = Value::Null;
    assert!(decode(&doc).is_err());
    let mut doc = service();
    doc["capabilities"][0]["methods"][0]["extra"] = json!("unsupported");
    assert!(decode(&doc).is_err());
}

#[test]
fn artifacts_are_portable_relative_paths() {
    let mut doc = json!({
        "kind": "request", "version": "draft-01",
        "id": "r", "revision": 1, "service": "urn:example:workshop",
        "phase": "build", "goal": "Inspect diagnostic output",
        "integration": {
            "source": "inferred", "capability": "sample",
            "method": service()["capabilities"][0]["methods"][0].clone(),
            "evidence": ["reference"], "files": ["checks/read_sample-1.rs"]
        }
    });
    assert!(decode(&doc).is_ok());
    for path in [
        "",
        "/tmp/file",
        "test/",
        "x//file",
        "./test",
        "x/../y",
        "x\\file",
        "x%2Fy",
        "x y",
    ] {
        doc["integration"]["files"] = json!([path]);
        assert!(decode(&doc).is_err(), "unexpectedly accepted {path}");
    }
}

#[test]
fn enum_tags_require_strings_and_records_require_objects() {
    let mut doc = service();
    doc["version"] = json!({"draft-01": null});
    assert!(decode(&doc).is_err(), "version cannot be an object");
    let mut doc = service();
    doc["capabilities"][0]["methods"][0] = json!(["urn:example:sample", {}, []]);
    assert!(decode(&doc).is_err(), "method cannot be a positional array");
    let mut doc = service();
    doc["extensions"] = json!({});
    doc["critical"] = json!([]);
    assert!(decode(&doc).is_ok());
}

#[test]
fn numbers_must_survive_decoding_without_changing_their_decimal_value() {
    // Construct raw tokens. Going through json! would already round the inputs.
    let mut doc = service();
    doc["capabilities"][0]["methods"][0]["requires"] = json!([{
        "resource":"urn:sample", "action":"read",
        "constraints":{"limits":["TOKEN"],"note":"quoted \"1.0000000000000001\""}
    }]);
    let raw = doc.to_string();
    let accepts = |token| parse(raw.replace("\"TOKEN\"", token).as_bytes()).is_ok();
    for token in [
        "0",
        "-0",
        "1.0",
        "0.1",
        "1.2300e+2",
        "-0.01230",
        "5e-324",
        "18446744073709551615",
    ] {
        assert!(accepts(token), "{token}");
    }
    for token in [
        "1.0000000000000001",
        "-0.10000000000000001",
        "9007199254740993.0",
        "18446744073709551616",
        "1e-500",
        "1e-9999999999999999999999999",
    ] {
        assert!(!accepts(token), "{token}");
    }
}
