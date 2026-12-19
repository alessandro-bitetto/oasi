use oasi_client::{Exchange, Intent};
use oasi_core::{Decision, Grant, Message, Phase, Request, Status, parse};
use oasi_server::{Outcome, Session};
use std::process::Command;

const AUTHORITY: &str = "https://authority.example";
const PROVISIONER: &str = "https://provisioner.example";
const NOW: u64 = 1_900_000_000;

fn request() -> Request {
    let Message::Request(r) = parse(include_bytes!("../../../conformance/request.json")).unwrap()
    else {
        panic!()
    };
    r
}

fn client(r: &Request) -> Exchange {
    Exchange::new(r.clone(), AUTHORITY.into(), PROVISIONER.into()).unwrap()
}

fn plan() -> Request {
    let Message::Request(r) = parse(include_bytes!("../../../conformance/plan-use.json")).unwrap()
    else {
        panic!()
    };
    r
}

#[test]
fn bind_the_subject_before_validating_native_and_inferred_plans() {
    let r = plan();
    let subject = r.subject.as_deref().unwrap();
    let i = &r.integration;
    let intent = || Intent {
        id: r.id.clone(),
        revision: r.revision,
        goal: r.goal.clone(),
        phase: r.phase,
        capability: i.capability.clone(),
    };
    let inferred = |builder: oasi_client::RequestBuilder| {
        builder.inferred(
            r.service.clone(),
            i.method.clone(),
            i.evidence.clone(),
            vec![],
        )
    };
    assert_eq!(inferred(intent().with_subject(subject)).unwrap(), r);
    assert!(inferred(intent().with_subject("relative")).is_err());
    assert!(
        intent()
            .inferred(
                r.service.clone(),
                i.method.clone(),
                i.evidence.clone(),
                vec![]
            )
            .is_err()
    );

    let Message::Service(mut service) =
        parse(include_bytes!("../../../conformance/service.json")).unwrap()
    else {
        panic!()
    };
    service.service = r.service.clone();
    service.capabilities[0].id = i.capability.clone();
    service.capabilities[0].methods = vec![i.method.clone()];
    let native = intent()
        .with_subject(subject)
        .native(&service, i.method.clone(), i.evidence.clone(), vec![])
        .unwrap();
    assert_eq!(native.subject, r.subject);
    service.matches_native(&native).unwrap();
}

#[test]
fn subject_omission_injection_and_substitution_never_advance_the_exchange() {
    for r in [request(), plan()] {
        let mut server = Session::default();
        let mut receiver = client(&r);
        for outcome in [
            Outcome::Pending("Review".into()),
            Outcome::Approved,
            Outcome::Provisioning,
            Outcome::Verified(r.integration.method.requires.clone()),
            permit(&r),
        ] {
            let reply = step(&mut server, &r, outcome);
            assert_eq!(reply.subject, r.subject);
            for subject in [None, Some("urn:example:other".into())] {
                if subject != r.subject {
                    let mut changed = reply.clone();
                    changed.subject = subject;
                    assert!(receiver.receive(&changed, NOW).is_err());
                }
            }
            let grant = receiver.receive(&reply, NOW).unwrap();
            assert_eq!(grant.is_some(), reply.status == Status::Granted);
        }
    }
}

#[test]
fn changing_the_subject_requires_a_fresh_id_even_after_a_revision() {
    for original in [None, Some("urn:example:original".into())] {
        let mut r = request();
        r.subject = original;
        let mut server = Session::default();
        let first = step(&mut server, &r, Outcome::Denied("Declined".into()));
        assert_eq!(first.subject, r.subject);
        for revision in [r.revision, r.revision + 1] {
            for subject in [None, Some("urn:example:other".into())] {
                if subject != r.subject {
                    let mut changed = r.clone();
                    changed.subject = subject;
                    changed.revision = revision;
                    assert!(
                        server
                            .decide(&changed, AUTHORITY, PROVISIONER, |_| panic!(
                                "policy evaluated"
                            ))
                            .is_err()
                    );
                    assert_eq!(server.latest(&r.id), Some(&first));
                }
            }
        }
        r.revision += 1;
        assert_eq!(step(&mut server, &r, Outcome::Approved).subject, r.subject);
        r.id = "new-id".into();
        r.subject = Some("urn:example:other".into());
        assert_eq!(step(&mut server, &r, Outcome::Approved).subject, r.subject);
    }
}

fn permit(request: &Request) -> Outcome {
    Outcome::Grant(Grant {
        handle: "server-local".into(),
        permissions: request.integration.method.requires.clone(),
        expires_at: NOW + 60,
    })
}

fn step(server: &mut Session, r: &Request, outcome: Outcome) -> Decision {
    server
        .decide(r, AUTHORITY, PROVISIONER, |_| outcome)
        .unwrap()
}

fn verify(server: &mut Session, receiver: &mut Exchange, r: &Request) {
    for (outcome, status) in [
        (Outcome::Approved, Status::Approved),
        (Outcome::Provisioning, Status::Provisioning),
        (
            Outcome::Verified(r.integration.method.requires.clone()),
            Status::Verified,
        ),
    ] {
        let reply = step(server, r, outcome);
        assert_eq!(reply.status, status);
        assert_eq!(reply.provisioner.as_deref(), Some(PROVISIONER));
        assert!(receiver.receive(&reply, NOW).unwrap().is_none());
    }
}

#[test]
fn the_complete_chain_produces_a_grant_once() {
    let r = request();
    let mut server = Session::default();
    let mut receiver = client(&r);
    let pending = step(&mut server, &r, Outcome::Pending("Review".into()));
    assert!(receiver.receive(&pending, NOW).unwrap().is_none());
    verify(&mut server, &mut receiver, &r);
    let yes = step(&mut server, &r, permit(&r));
    assert_eq!(
        receiver.receive(&yes, NOW).unwrap().unwrap().handle,
        "server-local"
    );
    let retry = server
        .decide(&r, AUTHORITY, PROVISIONER, |_| panic!("reissued a grant"))
        .unwrap();
    assert_eq!(retry, yes);
    assert!(receiver.receive(&retry, NOW).is_err());
}

#[test]
fn skipped_steps_regressions_and_expired_grants_are_blocked() {
    let r = request();
    let mut server = Session::default();
    let mut receiver = client(&r);
    let early = |s: &mut Session| s.decide(&r, AUTHORITY, PROVISIONER, permit);
    assert!(early(&mut server).is_err());
    let approved = step(&mut server, &r, Outcome::Approved);
    assert!(early(&mut server).is_err());
    assert!(
        server
            .decide(&r, AUTHORITY, PROVISIONER, |_| Outcome::Verified(vec![]))
            .is_err()
    );
    let provisioning = step(&mut server, &r, Outcome::Provisioning);
    assert!(early(&mut server).is_err());
    assert!(
        server
            .decide(&r, AUTHORITY, PROVISIONER, |_| Outcome::Approved)
            .is_err()
    );
    let verified = step(
        &mut server,
        &r,
        Outcome::Verified(r.integration.method.requires.clone()),
    );
    let granted = step(&mut server, &r, permit(&r));

    assert!(receiver.receive(&granted, NOW).is_err());
    assert!(receiver.receive(&provisioning, NOW).is_err());
    receiver.receive(&approved, NOW).unwrap();
    assert!(receiver.receive(&verified, NOW).is_err());
    receiver.receive(&provisioning, NOW).unwrap();
    assert!(receiver.receive(&approved, NOW).is_err());
    assert!(receiver.receive(&granted, NOW).is_err());
    receiver.receive(&verified, NOW).unwrap();
    assert!(receiver.receive(&granted, NOW + 60).is_err());
    let mut renewed = granted;
    renewed.grant.as_mut().unwrap().expires_at += 60;
    assert!(receiver.receive(&renewed, NOW + 60).is_err());
}

#[test]
fn observed_permissions_must_match_exactly() {
    let r = request();
    let mut changed = r.integration.method.requires.clone();
    changed[0].constraints = Some(Default::default());
    let mut excessive = r.integration.method.requires.clone();
    let mut write = excessive[0].clone();
    write.action = "write".into();
    excessive.push(write);
    for observed in [changed, excessive, vec![]] {
        let mut server = Session::default();
        let mut receiver = client(&r);
        for outcome in [Outcome::Approved, Outcome::Provisioning] {
            receiver
                .receive(&step(&mut server, &r, outcome), NOW)
                .unwrap();
        }
        let failed = step(&mut server, &r, Outcome::Verified(observed));
        assert_eq!(failed.status, Status::Failed);
        assert!(failed.reason.is_some());
        assert!(receiver.receive(&failed, NOW).unwrap().is_none());
        assert_eq!(step(&mut server, &r, permit(&r)), failed);
    }
}

#[test]
fn provisioning_can_fail_at_any_step_after_approval() {
    let r = request();
    for count in 1..=3 {
        let mut server = Session::default();
        let mut receiver = client(&r);
        let stages = [
            Outcome::Approved,
            Outcome::Provisioning,
            Outcome::Verified(r.integration.method.requires.clone()),
        ];
        for outcome in stages.into_iter().take(count) {
            receiver
                .receive(&step(&mut server, &r, outcome), NOW)
                .unwrap();
        }
        let failed = step(
            &mut server,
            &r,
            Outcome::Failed("Delegation expired".into()),
        );
        assert_eq!(failed.status, Status::Failed);
        assert!(receiver.receive(&failed, NOW).unwrap().is_none());
        assert!(receiver.receive(&failed, NOW).is_err());
        assert_eq!(step(&mut server, &r, permit(&r)), failed);
    }
}

#[test]
fn same_party_can_approve_and_provision_but_bindings_cannot_change() {
    let r = request();
    let mut server = Session::default();
    let mut receiver = Exchange::new(r.clone(), AUTHORITY.into(), AUTHORITY.into()).unwrap();
    let pending = server
        .decide(&r, AUTHORITY, AUTHORITY, |_| {
            Outcome::Pending("Review".into())
        })
        .unwrap();
    receiver.receive(&pending, NOW).unwrap();
    for (a, p) in [(AUTHORITY, PROVISIONER), (PROVISIONER, AUTHORITY)] {
        assert!(
            server
                .decide(&r, a, p, |_| panic!("binding changed"))
                .is_err()
        );
    }
    let approved = server
        .decide(&r, AUTHORITY, AUTHORITY, |_| Outcome::Approved)
        .unwrap();
    assert!(client(&r).receive(&approved, NOW).is_err());
    assert!(receiver.receive(&approved, NOW).unwrap().is_none());
    let mut changed = server
        .decide(&r, AUTHORITY, AUTHORITY, |_| Outcome::Provisioning)
        .unwrap();
    changed.provisioner = Some(PROVISIONER.into());
    assert!(receiver.receive(&changed, NOW).is_err());
}

#[test]
fn revising_a_method_invalidates_earlier_decisions() {
    let old = request();
    let mut server = Session::default();
    let decision = step(&mut server, &old, Outcome::Approved);
    let mut changed = old.clone();
    changed.integration.files.push("changed.json".into());
    assert!(
        server
            .decide(&changed, AUTHORITY, PROVISIONER, |_| panic!(
                "changed request"
            ))
            .is_err()
    );
    changed.revision += 1;
    assert!(
        server
            .decide(&changed, AUTHORITY, PROVISIONER, |_| Outcome::Provisioning)
            .is_err()
    );
    assert!(
        server
            .decide(&old, AUTHORITY, PROVISIONER, |_| panic!(
                "revived old revision"
            ))
            .is_err()
    );
    let no = step(
        &mut server,
        &changed,
        Outcome::Denied("Changed artifact".into()),
    );
    assert!(
        server
            .decide(&old, AUTHORITY, PROVISIONER, |_| panic!("stale revision"))
            .is_err()
    );
    let mut receiver = client(&changed);
    assert!(receiver.receive(&decision, NOW).is_err());
    assert!(receiver.receive(&no, NOW).unwrap().is_none());
}

#[test]
fn a_counteroffer_can_only_be_used_after_a_new_decision() {
    let mut r = request();
    r.phase = Phase::Build;
    let mut server = Session::default();
    let mut first = client(&r);
    let offer = step(
        &mut server,
        &r,
        Outcome::Offer {
            permissions: vec![],
            reason: "Use public metadata".into(),
        },
    );
    assert!(first.receive(&offer, NOW).unwrap().is_none());
    r.revision += 1;
    r.integration.source = oasi_core::Source::Inferred;
    r.integration.capability = "inspect-public-metadata".into();
    r.integration.method.profile = "urn:example:public-metadata".into();
    r.integration.method.parameters.clear();
    r.integration.method.requires.clear();
    let mut second = client(&r);
    verify(&mut server, &mut second, &r);
    let decision = step(&mut server, &r, permit(&r));
    assert!(first.receive(&decision, NOW).is_err());
    assert!(
        second
            .receive(&decision, NOW)
            .unwrap()
            .unwrap()
            .permissions
            .is_empty()
    );
}

#[test]
fn policy_cannot_silently_change_the_grant() {
    let r = request();
    let mut server = Session::default();
    let mut receiver = client(&r);
    verify(&mut server, &mut receiver, &r);
    let bad = server.decide(&r, AUTHORITY, PROVISIONER, |_| {
        Outcome::Grant(Grant {
            handle: "oops".into(),
            permissions: vec![],
            expires_at: NOW + 1,
        })
    });
    assert!(bad.is_err());
    let mut d = step(&mut server, &r, permit(&r));
    d.grant.as_mut().unwrap().permissions.clear();
    assert!(receiver.receive(&d, NOW).is_err());
}

#[test]
fn run_both_discovery_paths_and_a_denial() {
    for mode in ["native", "inferred", "denied"] {
        let output = Command::new(env!("CARGO_BIN_EXE_oasi"))
            .args(["demo", mode])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out = String::from_utf8(output.stdout).unwrap();
        let statuses = out
            .lines()
            .filter_map(|s| s.trim().strip_prefix("\"status\": \""))
            .map(|s| s.split('"').next().unwrap())
            .collect::<Vec<_>>();
        if mode == "denied" {
            assert_eq!(statuses, ["denied"]);
            assert!(!out.contains("demo-local"));
        } else {
            assert_eq!(
                statuses,
                ["approved", "provisioning", "verified", "granted"]
            );
            assert!(out.contains("demo-local"));
        }
    }
}

#[test]
fn retrying_approval_cannot_extend_a_provisioning_plan() {
    let r = plan();
    let mut server = Session::default();
    let approved = step(&mut server, &r, Outcome::Approved);
    let provisioning = step(&mut server, &r, Outcome::Provisioning);
    let verified = step(
        &mut server,
        &r,
        Outcome::Verified(r.integration.method.requires.clone()),
    );
    let granted = step(&mut server, &r, permit(&r));
    let mut extended = granted.clone();
    extended.grant.as_mut().unwrap().expires_at += 1;

    let ready = || {
        let mut receiver = client(&r);
        receiver.receive(&approved, NOW).unwrap();
        receiver.receive(&approved, NOW + 20).unwrap();
        receiver.receive(&provisioning, NOW + 21).unwrap();
        receiver.receive(&verified, NOW + 30).unwrap();
        receiver
    };
    assert!(ready().receive(&granted, NOW + 31).unwrap().is_some());
    let mut receiver = ready();
    assert!(receiver.receive(&extended, NOW + 31).is_err());
    assert!(receiver.receive(&granted, NOW + 32).is_err());
}

fn host_enforced() -> Request {
    let data = include_bytes!("../../../conformance/plan-host-enforced.json");
    let Message::Request(r) = parse(data).unwrap() else {
        panic!()
    };
    r
}

#[test]
fn a_passed_test_verifies_only_a_plan_that_leaves_verification_to_the_host() {
    // The service has no view of effective access, so the approved plan says so.
    let r = host_enforced();
    let mut server = Session::default();
    let mut receiver = client(&r);
    assert!(
        server
            .decide(&r, AUTHORITY, PROVISIONER, |_| Outcome::Tested(true))
            .is_err()
    );
    for outcome in [Outcome::Approved, Outcome::Provisioning] {
        receiver
            .receive(&step(&mut server, &r, outcome), NOW)
            .unwrap();
    }
    let verified = step(&mut server, &r, Outcome::Tested(true));
    assert_eq!(verified.status, Status::Verified);
    assert!(receiver.receive(&verified, NOW).unwrap().is_none());
    let granted = step(&mut server, &r, permit(&r));
    assert!(receiver.receive(&granted, NOW).unwrap().is_some());

    // A probe that did not pass fails closed, and a retry cannot repair it.
    let mut server = Session::default();
    for outcome in [Outcome::Approved, Outcome::Provisioning] {
        step(&mut server, &r, outcome);
    }
    let failed = step(&mut server, &r, Outcome::Tested(false));
    assert_eq!(failed.status, Status::Failed);
    assert_eq!(step(&mut server, &r, Outcome::Tested(true)), failed);

    // An observation of effective access is stronger evidence and still counts.
    let mut server = Session::default();
    for outcome in [Outcome::Approved, Outcome::Provisioning] {
        step(&mut server, &r, outcome);
    }
    let observed = Outcome::Verified(r.integration.method.requires.clone());
    assert_eq!(step(&mut server, &r, observed).status, Status::Verified);

    // Without the declaration a test never replaces the observation.
    for r in [plan(), request()] {
        let mut server = Session::default();
        for outcome in [Outcome::Approved, Outcome::Provisioning] {
            step(&mut server, &r, outcome);
        }
        let failed = step(&mut server, &r, Outcome::Tested(true));
        assert_eq!(failed.status, Status::Failed);
        assert!(failed.reason.is_some());
        assert_eq!(step(&mut server, &r, permit(&r)), failed);
    }
}
