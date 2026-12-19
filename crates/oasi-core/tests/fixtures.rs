use oasi_core::{Decision, DecisionChain, Message, Request, Source, parse};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

const PROVISIONER: &str = "https://provisioner.example";
const AUTHORITY: &str = "https://authority.example";

fn bytes(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(format!("{name}.json"));
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn fixture(name: &str) -> Message {
    let data = bytes(name);
    let parsed = parse(&data).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(
        serde_json::to_value(&parsed).unwrap(),
        serde_json::from_slice::<Value>(&data).unwrap()
    );
    parsed
}

fn request() -> Request {
    let Message::Request(r) = fixture("request") else {
        panic!("expected request")
    };
    r
}

fn decision(name: &str) -> Decision {
    let Message::Decision(d) = fixture(name) else {
        panic!("expected decision")
    };
    d
}

#[test]
fn subject_is_an_absolute_uri_and_required_for_plan_requests() {
    for name in ["request", "pending", "plan-build", "plan-use"] {
        let mut wire = json!(fixture(name));
        wire.as_object_mut().unwrap().remove("subject");
        assert_eq!(
            parse(&serde_json::to_vec(&wire).unwrap()).is_ok(),
            !name.starts_with("plan-")
        );
        wire["subject"] = json!("urn:example:subject");
        assert!(parse(&serde_json::to_vec(&wire).unwrap()).is_ok());
        for invalid in [json!(null), json!(""), json!("relative/name"), json!(42)] {
            wire["subject"] = invalid;
            assert!(parse(&serde_json::to_vec(&wire).unwrap()).is_err());
        }
    }
}

fn chain(r: Request) -> DecisionChain {
    DecisionChain::new(r, AUTHORITY.into(), PROVISIONER.into()).unwrap()
}

fn verified_chain() -> DecisionChain {
    let mut history = chain(request());
    for name in ["pending", "approved", "provisioning", "verified"] {
        history.record(&decision(name)).unwrap();
    }
    history
}

#[test]
fn native_grant_matches_the_selected_method() {
    let Message::Service(s) = fixture("service") else {
        panic!("expected service")
    };
    let r = request();
    s.matches_native(&r).unwrap();
    let d = decision("granted");
    let mut history = verified_chain();
    history.record(&d).unwrap();
    assert_eq!(
        history.latest().unwrap().grant.as_ref().unwrap().handle,
        "demo-local"
    );
    assert!(history.record(&d).is_err());
}

#[test]
fn a_different_or_inferred_method_cannot_claim_native_support() {
    let Message::Service(s) = fixture("service") else {
        panic!("expected service")
    };
    let mut r = request();
    r.integration.source = Source::Inferred;
    r.integration.files.push("src/check.rs".into());
    r.validate().unwrap();
    assert!(s.matches_native(&r).is_err());
    r.integration.source = Source::Native;
    r.integration
        .method
        .parameters
        .insert("path".into(), json!("/other"));
    assert!(s.matches_native(&r).is_err());
}

#[test]
fn only_granted_carries_a_handle() {
    for name in [
        "offered",
        "pending",
        "denied",
        "approved",
        "provisioning",
        "verified",
        "failed",
    ] {
        let mut d = decision(name);
        assert!(d.grant.is_none());
        d.grant = decision("granted").grant;
        assert!(d.validate().is_err(), "{name}");
    }
}

#[test]
fn require_an_exact_decision_match() {
    let mut history = verified_chain();
    let granted = decision("granted");
    let mut other = granted.clone();
    other.authority = "https://other.example".into();
    assert!(history.record(&other).is_err());
    let mut other = granted.clone();
    other.provisioner = Some("https://other.example".into());
    assert!(history.record(&other).is_err());
    let mut other = granted.clone();
    other.id = "unrelated".into();
    assert!(history.record(&other).is_err());
    let mut other = granted.clone();
    other.revision += 1;
    assert!(history.record(&other).is_err());
    let mut other = granted.clone();
    other.service = "https://other.example".into();
    assert!(history.record(&other).is_err());
    let mut other = granted;
    other.grant.as_mut().unwrap().permissions[0].action = "write".into();
    assert!(history.record(&other).is_err());
    assert_eq!(history.latest(), Some(&decision("verified")));
}

#[test]
fn only_identical_retries_and_pending_reason_changes_are_allowed() {
    let mut history = chain(request());
    for name in ["pending", "approved", "provisioning", "verified"] {
        let mut d = decision(name);
        history.record(&d).unwrap();
        history.record(&d).unwrap();
        d.reason = Some("Changed".into());
        assert_eq!(history.record(&d).is_ok(), name == "pending");
        d.extensions
            .insert("urn:example:display".into(), json!({"status":"changed"}));
        assert!(history.record(&d).is_err());
    }
}

#[test]
fn reject_malformed_envelopes() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/invalid");
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "json") {
            assert!(
                parse(&fs::read(&path).unwrap()).is_err(),
                "{}",
                path.display()
            );
        }
    }
}

#[test]
fn unsupported_critical_extensions_stop_processing() {
    let mut r = request();
    let extension = "https://vendor.example/tracking";
    r.extensions.insert(extension.into(), json!({"tag":"test"}));
    let mut message = Message::Request(r.clone());
    let encoded = serde_json::to_vec(&message).unwrap();
    assert_eq!(parse(&encoded).unwrap(), message);
    r.critical.push(extension.into());
    message = Message::Request(r);
    assert!(parse(&serde_json::to_vec(&message).unwrap()).is_err());
}
