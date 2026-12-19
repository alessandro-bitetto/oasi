use oasi_core::{Enforcement, Enforcer, Message, PROVISIONING_PLAN, parse};
use serde_json::{Value, json};

fn build() -> Value {
    serde_json::from_str(include_str!("../../../conformance/plan-build.json")).unwrap()
}

fn use_request() -> Value {
    serde_json::from_str(include_str!("../../../conformance/plan-use.json")).unwrap()
}

fn commands() -> Value {
    serde_json::from_str(include_str!("../../../conformance/plan-commands.json")).unwrap()
}

fn host_enforced() -> Value {
    serde_json::from_str(include_str!("../../../conformance/plan-host-enforced.json")).unwrap()
}

fn declared(request: &Value) -> Enforcement {
    let Ok(Message::Request(parsed)) = parse(&serde_json::to_vec(request).unwrap()) else {
        panic!("expected a request: {request}");
    };
    Enforcement::of(&parsed.integration.method)
}

fn check(value: &Value, valid: bool) {
    let result = parse(&serde_json::to_vec(value).unwrap());
    assert_eq!(result.is_ok(), valid, "{value}: {result:?}");
    if let Ok(message) = result {
        assert_eq!(serde_json::to_value(message).unwrap(), *value);
    }
}

fn check_method(request: &Value, valid: bool) {
    check(request, valid);
    let mut service: Value =
        serde_json::from_str(include_str!("../../../conformance/service.json")).unwrap();
    service["capabilities"][0]["id"] = json!("access");
    service["capabilities"][0]["methods"][0] = request["integration"]["method"].clone();
    check(&service, valid);
}

fn manual() -> Value {
    json!({"where":"Dashboard", "instruction":"Find the project", "expected":"Project name"})
}

#[test]
fn every_plan_requires_a_nonempty_review() {
    let step = json!({"operation":"read project", "reference":"project notes", "manual":manual()});
    for mut request in [build(), use_request()] {
        let plan = "/integration/method/parameters/plan";
        request
            .pointer_mut(plan)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("review");
        check_method(&request, false);
        for invalid in [json!(null), json!([]), step.clone(), json!([step, {}])] {
            request.pointer_mut(plan).unwrap()["review"] = invalid;
            check_method(&request, false);
        }
        request.pointer_mut(plan).unwrap()["review"] = json!([step]);
        check_method(&request, true);
    }
}

#[test]
fn only_parameters_can_be_omitted_from_a_step() {
    let request = build();
    for location in ["review/0", "apply/0", "verify/0", "revoke/0", "inspect"] {
        let path = format!("/integration/method/parameters/plan/{location}");
        let check_step = |step: Value, valid| {
            let mut changed = request.clone();
            *changed.pointer_mut(&path).unwrap() = step;
            check_method(&changed, valid);
        };
        let mut step = request.pointer(&path).unwrap().clone();
        step.as_object_mut().unwrap().remove("parameters");
        check_step(step.clone(), true);
        for key in ["operation", "reference", "manual"] {
            let mut missing = step.clone();
            missing.as_object_mut().unwrap().remove(key).unwrap();
            check_step(missing, false);
        }
        let mut unknown = step.clone();
        unknown["extra"] = json!(true);
        check_step(unknown, false);
        for value in [json!(null), json!([]), json!("invalid"), json!(1)] {
            step["parameters"] = value;
            check_step(step.clone(), false);
        }
        step["parameters"] = json!({});
        check_step(step, true);
    }
}

#[test]
fn reject_bad_manual_objects_in_both_envelopes() {
    let request = build();
    let plan = "/integration/method/parameters/plan";
    let mut unknown = manual();
    unknown["extra"] = json!("value");
    let mut invalid = vec![json!(null), json!([]), json!("instructions"), unknown];
    for key in ["where", "instruction", "expected"] {
        let mut missing = manual();
        missing.as_object_mut().unwrap().remove(key);
        invalid.push(missing);
        for value in [json!(" \t"), json!(1)] {
            let mut bad = manual();
            bad[key] = value;
            invalid.push(bad);
        }
    }
    for location in ["review/0", "apply/0", "verify/0", "revoke/0", "inspect"] {
        for bad in &invalid {
            let mut changed = request.clone();
            changed.pointer_mut(&format!("{plan}/{location}")).unwrap()["manual"] = bad.clone();
            check_method(&changed, false);
        }
    }
}

#[test]
fn plan_steps_keep_their_order_and_opaque_parameters() {
    let mut request = build();
    let method = &mut request["integration"]["method"];
    assert_eq!(method["profile"], PROVISIONING_PLAN);
    method["parameters"]["ttl_seconds"] = json!(9_007_199_254_740_991_u64);
    method["parameters"]["plan"]["apply"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "operation": "custom operation", "reference": "project notes",
            "manual": manual(),
            "parameters": {"nested": [true, null, {"unknown": "provider value"}]}
        }));
    check_method(&request, true);
    check_method(&use_request(), true);
}

#[test]
fn request_phase_and_capability_must_match_the_plan() {
    for (mut request, wrong_phase) in [(build(), "use"), (use_request(), "build")] {
        let mut wrong = request.clone();
        wrong["phase"] = json!(wrong_phase);
        check(&wrong, false);
        request["integration"]["capability"] = json!("other");
        check(&request, false);
    }
}

#[test]
fn parameters_and_steps_have_closed_shapes_in_requests_and_advertisements() {
    for (path, invalid) in [
        ("/requires", json!([])),
        ("/parameters/account", json!("  ")),
        ("/parameters/principal", json!(false)),
        ("/parameters/plan", json!([])),
        ("/parameters/plan/apply", json!([])),
        ("/parameters/plan/verify", json!({})),
        ("/parameters/plan/revoke", json!([null])),
        ("/parameters/plan/inspect", json!([])),
        ("/parameters/plan/inspect/reference", json!(" \n ")),
        ("/parameters/plan/apply/0/operation", json!(1)),
        ("/parameters/plan/revoke/0/reference", json!(null)),
    ] {
        let mut request = build();
        *request["integration"]["method"].pointer_mut(path).unwrap() = invalid;
        check_method(&request, false);
    }
    for (path, required) in [
        (
            "/parameters",
            ["account", "principal", "ttl_seconds", "plan"],
        ),
        ("/parameters/plan", ["review", "apply", "verify", "revoke"]),
    ] {
        let mut unknown = build();
        unknown["integration"]["method"].pointer_mut(path).unwrap()["extra"] = json!(true);
        check_method(&unknown, false);
        for key in required {
            let mut missing = build();
            let obj = missing["integration"]["method"].pointer_mut(path).unwrap();
            obj.as_object_mut().unwrap().remove(key).unwrap();
            check_method(&missing, false);
        }
    }
}

#[test]
fn plan_ttl_requires_a_positive_safe_integer() {
    for ttl in [
        json!(null),
        json!("1"),
        json!(true),
        json!(1.0),
        json!(0),
        json!(-1),
        json!(9_007_199_254_740_992_u64),
    ] {
        let mut request = build();
        request["integration"]["method"]["parameters"]["ttl_seconds"] = ttl;
        check_method(&request, false);
    }
}

#[test]
fn other_profiles_keep_their_own_vocabulary() {
    let mut request = build();
    request["integration"]["capability"] = json!("other");
    let method = &mut request["integration"]["method"];
    method["profile"] = json!("urn:example:custom");
    method["parameters"] = json!({"option": true});
    method["requires"] = json!([]);
    check_method(&request, true);
}

#[test]
fn commands_follow_the_shared_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../conformance/vectors/command-lines.json"
    ))
    .unwrap();
    let step = "/integration/method/parameters/plan/review/0";
    let try_command = |command: Value, valid: bool| {
        for mut request in [build(), use_request()] {
            let step = request.pointer_mut(step).unwrap();
            // Repeat the line in the guide so that only its shape decides.
            let guide = format!(
                "Check the delegation with {}",
                command.as_str().unwrap_or("")
            );
            step["manual"]["instruction"] = json!(guide);
            step["command"] = command.clone();
            check_method(&request, valid);
        }
    };
    for (list, valid) in [("accept", true), ("reject", false)] {
        let lines = vectors[list].as_array().unwrap();
        assert!(!lines.is_empty());
        for line in lines {
            try_command(line.clone(), valid);
        }
    }
    try_command(json!("a".repeat(2048)), true);
    try_command(json!("a".repeat(2049)), false);
    for invalid in [
        json!(null),
        json!(1),
        json!(["exctl"]),
        json!({"run": "exctl"}),
    ] {
        try_command(invalid, false);
    }
    for request in [commands(), host_enforced()] {
        check_method(&request, true);
    }
}

#[test]
fn every_command_placeholder_is_named_in_its_instruction() {
    let step = "/integration/method/parameters/plan/apply/1";
    let original = commands();
    let instruction = original.pointer(step).unwrap()["manual"]["instruction"]
        .as_str()
        .unwrap();
    assert!(instruction.contains("<PRINCIPAL_ID>") && instruction.contains("<DEADLINE>"));
    for missing in ["<PRINCIPAL_ID>", "<DEADLINE>"] {
        for replacement in ["the value", &missing.to_lowercase(), &missing[1..]] {
            let mut request = original.clone();
            let guide = &mut request.pointer_mut(step).unwrap()["manual"];
            guide["instruction"] = json!(instruction.replace(missing, replacement));
            // Naming the value elsewhere does not tell the operator where it comes from.
            guide["expected"] = json!(format!("The command used {missing}."));
            check_method(&request, false);
        }
    }
    // A guide may name values that its own command does not use.
    let mut request = original.clone();
    request.pointer_mut(step).unwrap()["command"] = json!("exctl role list");
    check_method(&request, true);
}

#[test]
fn enforcement_states_where_each_guarantee_rests() {
    let path = "/integration/method/parameters/enforcement";
    let party = |name: &str| match name {
        "host" => Enforcer::Host,
        _ => Enforcer::Service,
    };
    for expiry in ["service", "host"] {
        for verification in ["service", "host"] {
            for removal in ["service", "host"] {
                let mut request = host_enforced();
                *request.pointer_mut(path).unwrap() =
                    json!({"expiry": expiry, "verification": verification, "removal": removal});
                // Presence always marks at least one guarantee the service lacks.
                let valid = [expiry, verification, removal].contains(&"host");
                check_method(&request, valid);
                if valid {
                    let expected = Enforcement {
                        expiry: party(expiry),
                        verification: party(verification),
                        removal: party(removal),
                    };
                    assert_eq!(declared(&request), expected);
                }
            }
        }
    }
    for invalid in [
        json!(null),
        json!([]),
        json!("host"),
        json!({}),
        json!({"expiry": "host"}),
        json!({"expiry": "host", "verification": "host"}),
        json!({"expiry": "host", "verification": "host", "removal": "host", "scope": "host"}),
        json!({"expiry": "host", "verification": "host", "removal": "owner"}),
        json!({"expiry": "host", "verification": "host", "removal": null}),
        json!({"expiry": "Host", "verification": "service", "removal": "service"}),
        json!({"expiry": true, "verification": "service", "removal": "service"}),
    ] {
        let mut request = host_enforced();
        *request.pointer_mut(path).unwrap() = invalid;
        check_method(&request, false);
    }
    // Without a declaration the service holds every guarantee.
    for request in [build(), use_request(), commands()] {
        assert_eq!(declared(&request), Enforcement::SERVICE);
    }
    let mut other = host_enforced();
    other["integration"]["capability"] = json!("other");
    other["integration"]["method"]["profile"] = json!("urn:example:custom");
    assert_eq!(declared(&other), Enforcement::SERVICE);
}
