use oasi_core::trust::{AUTHORITIES, Guarantee, Mode, Record, advertised, parse};
use oasi_core::{Enforcement, Enforcer, Message, Service};
use serde_json::{Value, json};
use std::{fs, path::Path};

const ADVERTISEMENT: &str = include_str!("../../../conformance/trust/authority.json");
const MANDATE: &str = include_str!("../../../conformance/trust/mandate.json");
const ADMISSION: &str = include_str!("../../../conformance/trust/admission.json");

fn rejects(value: &Value) {
    assert!(parse(value.to_string().as_bytes()).is_err(), "{value}");
}

#[test]
fn trust_records_have_their_own_closed_wire_format() {
    for raw in [ADVERTISEMENT, MANDATE, ADMISSION] {
        let value: Value = serde_json::from_str(raw).unwrap();
        let record = parse(raw.as_bytes()).unwrap();
        assert_eq!(json!(record), value);
        assert!(oasi_core::parse(raw.as_bytes()).is_err());
        for field in value.as_object().unwrap().keys() {
            let mut invalid = value.clone();
            invalid.as_object_mut().unwrap().remove(field);
            rejects(&invalid);
        }
        let mut invalid = value;
        invalid["extensions"] = json!({});
        rejects(&invalid);
    }
    assert!(parse(include_bytes!("../../../conformance/plan-use.json")).is_err());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/trust/invalid");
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
fn a_mandate_lists_what_a_delegate_may_accept_from_the_host() {
    use Guarantee::{Expiry, Removal, Verification};
    let raw = include_str!("../../../conformance/trust/mandate-host-enforced.json");
    let value: Value = serde_json::from_str(raw).unwrap();
    let record = parse(raw.as_bytes()).unwrap();
    assert_eq!(json!(record), value);
    let Record::Mandate(listed) = record else {
        panic!()
    };
    assert_eq!(
        listed.host_enforced,
        Some(vec![Expiry, Verification, Removal])
    );
    for invalid in [
        json!(null),
        json!([]),
        json!("expiry"),
        json!(["scope"]),
        json!(["expiry", "expiry"]),
        json!([1]),
        json!({"expiry": true}),
    ] {
        let mut changed = value.clone();
        changed["host_enforced"] = invalid;
        rejects(&changed);
    }

    let placed = |expiry, verification, removal| Enforcement {
        expiry,
        verification,
        removal,
    };
    let (service, host) = (Enforcer::Service, Enforcer::Host);
    let Record::Mandate(mut mandate) = parse(MANDATE.as_bytes()).unwrap() else {
        panic!()
    };
    assert_eq!(mandate.approval, Mode::Delegated);
    assert_eq!(mandate.host_enforced, None);
    // Without a listing a delegate accepts only what the service enforces.
    assert!(mandate.accepts(Enforcement::SERVICE));
    assert!(!mandate.accepts(placed(host, service, service)));
    mandate.host_enforced = Some(vec![Removal, Expiry]);
    assert!(mandate.accepts(Enforcement::SERVICE));
    assert!(mandate.accepts(placed(host, service, host)));
    assert!(mandate.accepts(placed(service, service, host)));
    assert!(!mandate.accepts(placed(host, host, host)));
    assert!(!mandate.accepts(placed(service, host, service)));
    // An operator deciding each request directly sees the declaration.
    mandate.host_enforced = None;
    mandate.approval = Mode::Manual;
    assert!(mandate.accepts(placed(host, host, host)));
}

#[test]
fn discovery_does_not_require_mandates_or_user_identifiers() {
    let Record::Authority(mut hint) = parse(ADVERTISEMENT.as_bytes()).unwrap() else {
        panic!()
    };
    for approval in [Mode::Manual, Mode::Delegated] {
        for provisioning in [Mode::Manual, Mode::Delegated] {
            hint.approval = approval;
            hint.provisioning = provisioning;
            let record = Record::Authority(hint.clone());
            assert_eq!(
                parse(&serde_json::to_vec(&record).unwrap()).unwrap(),
                record
            );
        }
    }
}

fn calendar() -> Service {
    let bytes = include_bytes!("../../../conformance/service-discovery.json");
    let Message::Service(service) = oasi_core::parse(bytes).unwrap() else {
        panic!()
    };
    service
}

#[test]
fn service_discovery_is_optional_and_preserves_distinct_hints_in_order() {
    let mut service = calendar();
    let mut hints = advertised(&service).unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].authority, "https://authority.example");
    let mut other = hints[0].clone();
    other.account = "personal".into();
    service
        .extensions
        .get_mut(AUTHORITIES)
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(json!(Record::Authority(other.clone())));
    hints.push(other);
    assert_eq!(advertised(&service).unwrap(), hints);

    service.extensions.remove(AUTHORITIES);
    assert_eq!(
        Message::Service(service.clone()),
        oasi_core::parse(include_bytes!("../../../conformance/service.json")).unwrap()
    );
    assert!(advertised(&service).unwrap().is_empty());
}

#[test]
fn malformed_cross_service_duplicate_or_critical_hints_fail_the_whole_service() {
    let service = calendar();
    let first = &service.extensions[AUTHORITIES][0];
    let mut wrong_service = first.clone();
    wrong_service["service"] = json!("https://calendar.example/");
    let mut noncanonical = first.clone();
    noncanonical["approval"] = json!({"manual": null});
    for extension in [
        json!([]),
        first.clone(),
        json!([first, first]),
        json!([first, wrong_service]),
        json!([noncanonical]),
        json!([parse(MANDATE.as_bytes()).unwrap()]),
    ] {
        let mut invalid = service.clone();
        invalid.extensions.insert(AUTHORITIES.into(), extension);
        assert!(advertised(&invalid).is_err());
        assert!(invalid.validate().is_err());
    }
    let mut critical = service;
    critical.critical.push(AUTHORITIES.into());
    assert!(advertised(&critical).is_err());
    assert!(critical.validate().is_err());
}

#[test]
fn identifiers_need_absolute_uris_and_expirations_need_safe_integers() {
    for raw in [MANDATE, ADMISSION] {
        let value: Value = serde_json::from_str(raw).unwrap();
        for field in value.as_object().unwrap().keys() {
            if value[field].as_str().is_some_and(|s| s.starts_with("urn:")) {
                let mut invalid = value.clone();
                invalid[field] = json!("local/path");
                rejects(&invalid);
            }
        }
        let mut expiry = value;
        for invalid in [
            json!(false),
            json!(0),
            json!(-1),
            json!(1.5),
            json!(9_007_199_254_740_992_u64),
        ] {
            expiry["expires_at"] = invalid;
            rejects(&expiry);
        }
        expiry["expires_at"] = json!(9_007_199_254_740_991_u64);
        parse(expiry.to_string().as_bytes()).unwrap();
    }
}

#[test]
fn admission_requires_distinct_actor_and_subject() {
    let mut admission: Value = serde_json::from_str(ADMISSION).unwrap();
    admission["actor"] = admission["subject"].clone();
    rejects(&admission);
}

#[test]
fn mandate_permissions_and_account_are_unambiguous() {
    let mut value: Value = serde_json::from_str(MANDATE).unwrap();
    let right = value["permissions"][0].clone();
    for invalid in [
        json!([right, right]),
        json!([{"resource":"relative","action":"read"}]),
        json!([{"resource":"urn:example:resource","action":"  "}]),
        json!([["urn:example:resource", "right"]]),
    ] {
        value["permissions"] = invalid;
        rejects(&value);
    }
    value["permissions"] = json!([right]);
    for account in ["", " a", "a ", "a\nb", "a\u{202e}b"] {
        value["account"] = json!(account);
        rejects(&value);
    }
}

#[test]
fn strict_decoder_rejects_duplicate_members_and_oversized_input() {
    let duplicate = MANDATE.replace(
        r#""action": "right""#,
        r#""action": "right", "\u0061ction": "right""#,
    );
    assert!(
        parse(duplicate.as_bytes())
            .unwrap_err()
            .contains("duplicate key")
    );
    let mut bytes = MANDATE.as_bytes().to_vec();
    bytes.resize(262_144, b' ');
    parse(&bytes).unwrap();
    bytes.push(b' ');
    assert!(parse(&bytes).is_err());
}

#[test]
fn a_mandate_must_not_round_a_permission_ceiling() {
    let raw = MANDATE.replace(
        r#""action": "right""#,
        r#""action": "right", "constraints": {"limit": 0.99999999999999999}"#,
    );
    assert!(parse(raw.as_bytes()).is_err());
}
