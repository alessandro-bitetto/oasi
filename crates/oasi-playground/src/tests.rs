use super::*;
use Action::*;
use host::Mode::{self, Delegated, Manual};
use planner::{discover, select};

const NOW: u64 = 1_900_000_000;

fn start(approval: Mode, provisioning: Mode, case: TestCase) -> Run {
    let read = discover(None)
        .unwrap()
        .into_iter()
        .find(|r| r.choice == "getInstance.status")
        .unwrap();
    run_for(read, approval, provisioning, case)
}

fn run_for(read: planner::Read, approval: Mode, provisioning: Mode, case: TestCase) -> Run {
    let goal = read.description.clone();
    let modes = Modes {
        approval,
        provisioning,
    };
    Run::start(
        std::slice::from_ref(&read),
        read.clone(),
        "demo".into(),
        goal,
        modes,
        case,
        NOW,
    )
    .unwrap()
}

fn statuses(view: &Value) -> Vec<&str> {
    view["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["status"].as_str().unwrap())
        .collect()
}

#[test]
fn admission_is_required_even_with_a_known_authority_and_a_matching_policy() {
    for approval in [Manual, Delegated] {
        for provisioning in [Manual, Delegated] {
            let original = start(approval, provisioning, TestCase::Exact).view(NOW);
            let mut clone = start(approval, provisioning, TestCase::Unadmitted);
            let refused = clone.view(NOW);
            assert_eq!(original["trust"]["status"], "admitted");
            let admission = &original["trust"]["admission"];
            assert_eq!(admission["subject"], original["request"]["subject"]);
            assert_eq!(admission["mandate"], original["trust"]["mandate"]["id"]);
            assert_ne!(admission["subject"], refused["request"]["subject"]);
            assert_eq!(
                refused["trust"]["candidate"],
                original["trust"]["candidate"]
            );
            assert_eq!(refused["artifact"], original["artifact"]);
            assert_eq!(refused["trust"]["status"], "refused");
            assert!(refused["trust"]["admission"].is_null());
            assert!(refused["trust"]["mandate"].is_null());
            assert!(refused["provisioner"].is_null());
            assert!(statuses(&refused).is_empty());
            assert_eq!(refused["installed"], json!([]));
            assert_eq!(refused["live"], false);
            for action in [Approve, Deny, Apply, Verify, Issue, Read, Revoke, Withdraw] {
                assert!(clone.act(action, NOW).is_err());
            }
            assert_eq!(refused, clone.view(NOW));
        }
    }
}

#[test]
fn withdrawing_admission_blocks_pending_work_and_revokes_a_live_read() {
    let actions = [Approve, Apply, Verify, Issue, Read];
    for count in 0..=actions.len() {
        let mut run = start(Manual, Manual, TestCase::Exact);
        for &action in &actions[..count] {
            run.act(action, NOW).unwrap();
        }
        let before = run.view(NOW);
        run.act(Withdraw, NOW).unwrap();
        let stopped = run.view(NOW);
        assert_eq!(stopped["trust"]["status"], "withdrawn");
        assert_eq!(before["decisions"], stopped["decisions"]);
        assert_eq!(stopped["installed"], json!([]));
        assert!(stopped["result"].is_null());
        assert_eq!(stopped["live"], false);
        for action in actions {
            assert!(run.act(action, NOW).is_err());
        }
        assert_eq!(run.view(NOW), stopped);
    }
}

#[test]
fn a_slow_manual_exchange_cannot_extend_the_mandate() {
    let mut run = start(Manual, Delegated, TestCase::Exact);
    let deadline = run.view(NOW)["trust"]["mandate"]["expires_at"]
        .as_u64()
        .unwrap();
    run.act(Approve, deadline - 1).unwrap();
    assert_eq!(
        run.view(deadline - 1)["decisions"][4]["grant"]["expires_at"],
        deadline
    );
    run.act(Read, deadline - 1).unwrap();
    assert!(run.act(Read, deadline).is_err());
    let expired = run.view(deadline);
    assert_eq!(expired["trust"]["status"], "expired");
    assert_eq!(expired["live"], false);
    assert!(expired["result"].is_null());
}

#[test]
fn manual_read_requires_the_complete_exchange_and_stops_on_revocation() {
    let mut run = start(Manual, Manual, TestCase::Exact);
    for (stage, premature, next) in [
        ("pending", Apply, Approve),
        ("approved", Verify, Apply),
        ("provisioning", Issue, Verify),
        ("verified", Apply, Issue),
    ] {
        let view = run.view(NOW);
        assert_eq!(statuses(&view).last(), Some(&stage));
        assert_eq!(view["live"], false);
        assert!(view["result"].is_null());
        assert!(view["read"].get("sample").is_none());
        assert!(
            view["decisions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d.get("grant").is_none())
        );
        assert!(run.act(Read, NOW).is_err());
        assert!(run.act(premature, NOW).is_err());
        assert_eq!(run.view(NOW), view);
        run.act(next, NOW).unwrap();
    }
    let view = run.view(NOW);
    assert_eq!(view["live"], true);
    assert!(view["result"].is_null());
    assert_eq!(
        view["decisions"][4]["grant"]["permissions"],
        view["artifact"]["requires"]
    );
    run.act(Read, NOW).unwrap();
    assert_eq!(run.view(NOW)["result"], json!({"status":"ready"}));
    run.act(Revoke, NOW).unwrap();
    assert!(run.act(Read, NOW).is_err());
    let revoked = run.view(NOW);
    assert_eq!(revoked["revoked"], true);
    assert_eq!(revoked["live"], false);
    assert_eq!(revoked["installed"], json!([]));
    assert!(revoked["result"].is_null());
}

#[test]
fn owner_and_policy_can_delegate_the_same_steps_but_only_until_expiry() {
    for approval in [Manual, Delegated] {
        let mut run = start(approval, Delegated, TestCase::Exact);
        if approval == Manual {
            assert_eq!(statuses(&run.view(NOW)), ["pending"]);
            run.act(Approve, NOW).unwrap();
        }
        let view = run.view(NOW);
        assert_eq!(
            statuses(&view),
            ["pending", "approved", "provisioning", "verified", "granted"]
        );
        assert_eq!(
            view["decisions"][1]["provisioner"],
            "urn:example:service:installer"
        );
        assert_eq!(view["decisions"][4]["grant"]["expires_at"], NOW + 300);
        run.act(Read, NOW + 299).unwrap();
        assert!(run.act(Read, NOW + 300).is_err());
        assert_eq!(run.view(NOW + 300)["live"], false);
        assert!(run.view(NOW + 300)["result"].is_null());
    }
}

#[test]
fn delegated_approval_alone_never_installs_a_policy() {
    for case in [TestCase::Exact, TestCase::Broader, TestCase::Failure] {
        let mut run = start(Delegated, Manual, case);
        let approved = run.view(NOW);
        assert_eq!(statuses(&approved), ["pending", "approved"]);
        assert_eq!(approved["installed"], json!([]));
        assert_eq!(approved["live"], false);
        assert_eq!(
            approved["decisions"][1]["authority"],
            "urn:example:policy:database-health"
        );
        assert_eq!(
            approved["decisions"][1]["provisioner"],
            "urn:example:person:operator"
        );
        for action in [Approve, Deny, Verify, Issue, Read] {
            assert!(run.act(action, NOW).is_err());
        }
        assert_eq!(run.view(NOW), approved);
        run.act(Apply, NOW).unwrap();
        if case != TestCase::Failure {
            assert_eq!(statuses(&run.view(NOW)).last(), Some(&"provisioning"));
            run.act(Verify, NOW).unwrap();
        }
        if case == TestCase::Exact {
            assert_eq!(statuses(&run.view(NOW)).last(), Some(&"verified"));
            assert!(run.act(Read, NOW).is_err());
            run.act(Issue, NOW).unwrap();
            run.act(Read, NOW).unwrap();
            assert_eq!(run.view(NOW)["result"], json!({"status":"ready"}));
        } else {
            assert_eq!(statuses(&run.view(NOW)).last(), Some(&"failed"));
            assert_eq!(run.view(NOW)["installed"], json!([]));
            assert!(run.act(Read, NOW).is_err());
        }
    }
}

#[test]
fn refusal_and_unsuccessful_installation_cannot_be_overridden() {
    for (case, decision, terminal) in [
        (TestCase::Exact, Deny, "denied"),
        (TestCase::Failure, Approve, "failed"),
        (TestCase::Broader, Approve, "failed"),
    ] {
        let mut run = start(Manual, Delegated, case);
        run.act(decision, NOW).unwrap();
        let view = run.view(NOW);
        assert_eq!(statuses(&view).last(), Some(&terminal));
        assert!(!statuses(&view).contains(&"verified"));
        assert_eq!(view["installed"], json!([]));
        assert_eq!(view["live"], false);
        for action in [Approve, Apply, Verify, Issue, Read] {
            assert!(run.act(action, NOW).is_err());
        }
    }
}

fn inventory() -> Value {
    json!({
        "openapi":"3.1.0", "info":{"title":"Inventory","version":"1"},
        "servers":[{"url":"https://inventory.example"}],
        "security":[{"stock":[]}],
        "components":{"securitySchemes":{"stock":{"type":"http","scheme":"basic"}}},
        "paths":{"/warehouse":{"get":{
            "operationId":"getInventory",
            "responses":{"200":{"description":"Inventory count","content":{
                "application/json":{"schema":{"type":"object","properties":{
                    "units":{"type":"integer","description":"Count available units","example":321},
                    "items":{"type":"array","items":{"type":"string"}}
                }}}
            }}}
        }}}
    })
}

#[test]
fn imported_read_generates_one_workspace_method_and_keeps_samples_private() {
    let reads = discover(Some(&inventory().to_string())).unwrap();
    assert!(
        json!(reads)
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item.get("sample").is_none())
    );
    let goal = "Count available units";
    let read = select(&reads, goal, None).unwrap();
    assert_eq!(read.choice, "getInventory.units");
    let mut run = run_for(read, Manual, Delegated, TestCase::Exact);
    let view = run.view(NOW);
    let integration = &view["request"]["integration"];
    assert_eq!(integration["source"], "inferred");
    assert_eq!(integration["evidence"], json!(["custom.openapi.json"]));
    assert_eq!(integration["files"], json!(["integration.json"]));
    assert_eq!(integration["method"], view["artifact"]);
    assert_eq!(
        view["artifact"]["authentication"],
        json!({"method":"http.basic"})
    );
    assert_eq!(
        view["artifact"]["parameters"],
        json!({"verb":"GET","path":"/warehouse","field":"units"})
    );
    assert_eq!(
        view["artifact"]["requires"],
        json!([{
            "resource":"https://inventory.example/warehouse","action":"read","constraints":{"field":"units"}
        }])
    );
    run.act(Approve, NOW).unwrap();
    run.act(Read, NOW).unwrap();
    assert_eq!(run.view(NOW)["result"], json!({"units":321}));
}

#[test]
fn each_get_selects_one_documented_http_authentication_method() {
    let mut doc = inventory();
    doc["components"]["securitySchemes"]["client"] = json!({"type":"mutualTLS"});
    doc["paths"]["/warehouse"]["get"]["security"] = json!([{"client":[]}]);
    for read in discover(Some(&doc.to_string())).unwrap() {
        let expected = match read.evidence.as_str() {
            "custom.openapi.json" => json!({"method":"tls.client_certificate"}),
            "scaleway.openapi.json" => json!({"method":"http.api_key","header":"X-Auth-Token"}),
            "calendar.openapi.json" => json!({"method":"http.bearer"}),
            _ => panic!(),
        };
        let view = run_for(read, Manual, Manual, TestCase::Exact).view(NOW);
        assert_eq!(view["artifact"]["authentication"], expected);
    }
}

#[test]
fn missing_ambiguous_or_unsupported_security_never_assumes_a_default() {
    let mut doc = inventory();
    doc.as_object_mut().unwrap().remove("security");
    assert!(discover(Some(&doc.to_string())).is_err());
    for requirement in [
        json!([]),
        json!(null),
        json!([{}]),
        json!([{"unknown":[]}]),
        json!([{"stock":[]},{"other":[]}]),
        json!([{"stock":[], "other":[]}]),
        json!([{"stock":["role"]}]),
    ] {
        let mut doc = inventory();
        doc["paths"]["/warehouse"]["get"]["security"] = requirement;
        assert!(discover(Some(&doc.to_string())).is_err());
    }
    for scheme in [
        json!({"type":"oauth2"}),
        json!({"type":"http","scheme":"unknown"}),
        json!({"type":"apiKey","in":"query","name":"X-API-Key"}),
        json!({"type":"apiKey","in":"header","name":"Authorization"}),
        json!({"type":"http","scheme":"basic","$ref":"urn:unsupported"}),
    ] {
        let mut doc = inventory();
        doc["components"]["securitySchemes"]["stock"] = scheme;
        assert!(discover(Some(&doc.to_string())).is_err());
    }
}

#[test]
fn only_the_bundled_status_read_fits_the_delegated_policy() {
    for read in discover(Some(&inventory().to_string())).unwrap() {
        if read.choice == "getInstance.status" {
            continue;
        }
        for provisioning in [Manual, Delegated] {
            let mut run = run_for(read.clone(), Delegated, provisioning, TestCase::Exact);
            assert_eq!(statuses(&run.view(NOW)), ["pending", "denied"]);
            assert_eq!(run.view(NOW)["installed"], json!([]));
            assert!(run.act(Apply, NOW).is_err());
            assert!(run.act(Read, NOW).is_err());
        }
    }
}

#[test]
fn unsupported_evidence_and_unrecognized_goals_fail_closed() {
    let raw = inventory().to_string();
    for doc in [
        raw.replace("https://", "http://"),
        raw.replace("/warehouse", "/{id}"),
        raw.replace("\"get\"", "\"post\""),
        raw.replace("integer", "object"),
        raw.replace("Count available units", "  "),
        raw.replace(
            "Count available units",
            "Check the health of the Atlas production database.",
        ),
        raw.replace(
            r#""servers":["#,
            r#""servers":[{"url":"https://other.example"},"#,
        ),
        raw.replace(
            r#""operationId":"#,
            r#""servers":[{"url":"https://other.example"}],"operationId":"#,
        ),
        raw.replace("getInventory", "getInstance")
            .replace("units", "status"),
    ] {
        assert!(discover(Some(&doc)).is_err(), "{doc}");
    }
    let reads = discover(None).unwrap();
    for goal in ["", "Arbitrary read", &"x".repeat(513)] {
        assert!(select(&reads, goal, None).is_err());
    }
}
