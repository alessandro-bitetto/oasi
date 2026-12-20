use oasi::{Permission, Request, SubjectKey, VERSION};
use serde_json::Value;

// Read the shared examples from the checkout so changes to the protocol exercise this crate.
fn example() -> Value {
    serde_json::from_str(include_str!("../../../spec/examples/request.json")).unwrap()
}

fn request() -> Request {
    let v = example();
    let key = &v["subject"]["key"];
    Request {
        id: v["id"].as_str().unwrap().into(),
        time: v["time"].as_u64().unwrap(),
        authority: v["authority"].as_str().unwrap().into(),
        service: v["service"].as_str().unwrap().into(),
        subject: v["subject"]["name"].as_str().unwrap().into(),
        key: SubjectKey::from_coordinates(key["x"].as_str().unwrap(), key["y"].as_str().unwrap())
            .unwrap(),
        permissions: vec![Permission {
            id: "notes.read".into(),
            parameters: [("notebook".into(), "ops".into())].into(),
        }],
        purpose: v["purpose"].as_str().unwrap().into(),
        ttl: v["ttl"].as_u64().unwrap(),
        client: Some("Example Agent Host".into()),
    }
}

#[test]
fn matches_published_request_and_signed_vector_payload() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../spec/vectors/0.0.1-draft.json")).unwrap();
    let payload = request().payload().unwrap();
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.0.1");
    assert_eq!(payload["oasi"], VERSION);
    assert_eq!(payload, example());
    assert_eq!(payload, vectors["request"]["payload"]);
}

#[test]
fn repeated_permission_must_select_another_resource() {
    let mut r = request();
    r.permissions.push(r.permissions[0].clone());
    assert!(r.payload().is_err());
    r.permissions[1]
        .parameters
        .insert("notebook".into(), "finance".into());
    assert!(r.validate().is_ok());
    r.permissions[1]
        .parameters
        .insert("notebook".into(), "a\tb".into());
    assert!(r.validate().is_err());
    r.permissions.clear();
    assert!(r.validate().is_err());
}

#[test]
fn omitted_client_and_empty_parameters_are_absent() {
    let mut r = request();
    r.client = None;
    r.permissions[0].parameters.clear();
    let payload = r.payload().unwrap();
    assert!(payload.get("client").is_none());
    assert!(payload["permissions"][0].get("parameters").is_none());
}

#[test]
fn limits_use_code_points_and_unicode_white_space() {
    let mut r = request();
    r.subject = "東".repeat(200);
    r.purpose = "📝".repeat(2000);
    assert!(r.validate().is_ok());
    r.subject.push('a');
    assert!(r.validate().is_err());
    r.subject = "reader".into();
    r.purpose.push('a');
    assert!(r.validate().is_err());
    r.purpose = "\u{2003}".into();
    assert!(r.validate().is_err());
}

#[test]
fn validates_authority_and_preserves_exact_spelling() {
    let mut r = request();
    for url in [
        "https://example.test/Access",
        "http://127.0.0.1:8080",
        "http://[::1]:99",
        "http://api.localhost",
    ] {
        r.authority = url.into();
        assert_eq!(r.payload().unwrap()["authority"], url);
    }
    for url in [
        "http://example.test",
        "https://example.test/",
        "https://example.test?q",
        "https://example.test#x",
        "https://user@example.test",
        "http://localhost.example",
    ] {
        r.authority = url.into();
        assert!(r.validate().is_err(), "{url}");
    }
}

#[test]
fn rejects_bad_identifiers_and_times() {
    for id in ["short", "has:invalid:characters", &"a".repeat(129)] {
        assert!(Request {
            id: id.into(),
            ..request()
        }
        .validate()
        .is_err());
    }
    assert!(Request {
        ttl: 0,
        ..request()
    }
    .validate()
    .is_err());
    assert!(Request {
        time: 1 << 53,
        ..request()
    }
    .validate()
    .is_err());
}

#[test]
fn requires_canonical_public_coordinates_on_the_curve() {
    let v = example();
    let key = &v["subject"]["key"];
    let x = key["x"].as_str().unwrap();
    let y = key["y"].as_str().unwrap();
    assert!(SubjectKey::from_coordinates(&format!("{x}="), y).is_err());
    assert!(SubjectKey::from_coordinates(&x[1..], y).is_err());
    assert!(SubjectKey::from_coordinates(&"A".repeat(43), &"A".repeat(43)).is_err());
}
