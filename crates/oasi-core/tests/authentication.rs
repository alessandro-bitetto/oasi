use oasi_core::{ApiKeyHeader, Authentication, Message, parse};
use serde_json::{Value, json};

const REQUEST: &str = include_str!("../../../conformance/request.json");
const SERVICE: &str = include_str!("../../../conformance/service.json");
const BUILD: &str = include_str!("../../../conformance/plan-build.json");
const ONCE: &str = "urn:oasi:trial:once:v1";

fn document(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap()
}

fn method(doc: &mut Value) -> &mut Value {
    if doc["kind"] == "service" {
        &mut doc["capabilities"][0]["methods"][0]
    } else {
        &mut doc["integration"]["method"]
    }
}

fn decode(doc: &Value) -> Result<Message, String> {
    parse(&serde_json::to_vec(doc).unwrap())
}

#[test]
fn every_provider_method_requires_one_closed_authentication_object() {
    for raw in [SERVICE, REQUEST, BUILD] {
        let mut doc = document(raw);
        method(&mut doc)
            .as_object_mut()
            .unwrap()
            .remove("authentication");
        assert!(decode(&doc).is_err());
        for auth in [
            json!({"method":"http.bearer"}),
            json!({"method":"http.basic"}),
            json!({"method":"ssh.public_key"}),
            json!({"method":"tls.client_certificate"}),
            json!({"method":"http.api_key","header":"X-Auth-Token"}),
            json!({"method":"http.api_key","header":"X-API-Key"}),
            json!({"method":"http.api_key","header":"Api-Key"}),
        ] {
            method(&mut doc)["authentication"] = auth;
            assert_eq!(json!(decode(&doc).unwrap()), doc);
        }
        for auth in [
            json!(null),
            json!("http.bearer"),
            json!({}),
            json!([{"method":"http.basic"}]),
            json!({"method":"custom"}),
            json!({"method":"http.api_key"}),
            json!({"method":"http.api_key","header":null}),
            json!({"method":"http.api_key","header":"Authorization"}),
            json!({"method":"http.api_key","header":"X-API-Key","value":"forbidden"}),
            json!({"method":"http.bearer","header":"X-API-Key"}),
            json!({"method":"http.basic","password":"forbidden"}),
            json!({"method":"ssh.public_key","path":"forbidden"}),
            json!({"method":"tls.client_certificate","key":null}),
        ] {
            method(&mut doc)["authentication"] = auth.clone();
            assert!(decode(&doc).is_err(), "{auth}");
            assert!(
                serde_json::from_value::<Authentication>(auth.clone()).is_err(),
                "{auth}"
            );
        }
    }
}

#[test]
fn even_nested_plan_inputs_cannot_redeclare_authentication() {
    let mut doc = document(BUILD);
    for step in ["review/0", "apply/0", "verify/0", "revoke/0", "inspect"] {
        let mut changed = doc.clone();
        let item = method(&mut changed)["parameters"]["plan"]
            .pointer_mut(&format!("/{step}"))
            .unwrap();
        item["parameters"]["authentication"] = json!({"method":"http.bearer"});
        assert!(decode(&changed).is_err(), "{step}");
    }
    method(&mut doc)["parameters"]["plan"]["inspect"]["parameters"]["input"] =
        json!([{"nested":{"authentication":null}}]);
    assert!(decode(&doc).is_err());
    let mut service = document(SERVICE);
    method(&mut service)["parameters"]["authentication"] = json!({"method":"http.basic"});
    assert!(decode(&service).is_err());
}

#[test]
fn only_host_bound_profiles_omit_authentication() {
    for profile in [
        ONCE,
        "urn:oasi:trial:recurring:v1",
        "urn:oasi:example:local-scalar:v1",
    ] {
        let mut doc = document(REQUEST);
        method(&mut doc)["profile"] = json!(profile);
        assert!(decode(&doc).is_err());
        method(&mut doc)
            .as_object_mut()
            .unwrap()
            .remove("authentication");
        assert_eq!(json!(decode(&doc).unwrap()), doc);
        for mode in [
            json!("public"),
            json!("token"),
            json!("custom"),
            json!(null),
        ] {
            method(&mut doc)["parameters"]["auth"] = mode.clone();
            assert_eq!(decode(&doc).is_ok(), profile == ONCE && mode == "public");
        }
        method(&mut doc)["parameters"] = json!({});
        method(&mut doc)["profile"] = json!(format!("{profile}-other"));
        assert!(decode(&doc).is_err());
    }
}

#[test]
fn trial_token_requires_an_explicit_matching_http_mechanism() {
    let mut doc = document(REQUEST);
    method(&mut doc)["profile"] = json!(ONCE);
    for (auth, valid) in [
        (json!({"method":"http.bearer"}), true),
        (json!({"method":"http.api_key", "header":"X-API-Key"}), true),
        (json!({"method":"http.basic"}), false),
        (json!({"method":"ssh.public_key"}), false),
        (json!({"method":"tls.client_certificate"}), false),
    ] {
        method(&mut doc)["authentication"] = auth;
        method(&mut doc)["parameters"]["auth"] = json!("token");
        assert_eq!(decode(&doc).is_ok(), valid);
        method(&mut doc)["parameters"]["auth"] = json!("public");
        assert!(decode(&doc).is_err());
    }
}

#[test]
fn native_authentication_and_header_must_match_the_advertisement() {
    let Message::Service(mut service) = parse(SERVICE.as_bytes()).unwrap() else {
        panic!()
    };
    let Message::Request(mut request) = parse(REQUEST.as_bytes()).unwrap() else {
        panic!()
    };
    service.matches_native(&request).unwrap();
    request.integration.method.authentication = Some(Authentication::HttpApiKey {
        header: ApiKeyHeader::XApiKey,
    });
    request.validate().unwrap();
    assert!(service.matches_native(&request).is_err());
    service.capabilities[0].methods[0].authentication = Some(Authentication::HttpApiKey {
        header: ApiKeyHeader::XAuthToken,
    });
    assert!(service.matches_native(&request).is_err());
    service.capabilities[0].methods[0].authentication = request.integration.method.authentication;
    service.matches_native(&request).unwrap();
}
