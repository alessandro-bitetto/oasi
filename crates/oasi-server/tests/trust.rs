use oasi_core::trust::{Admission, Guarantee, Mandate, Mode, Record, parse};
use oasi_core::{Authentication, Grant, Message, Phase, Request, Source, Status, Version};
use oasi_server::Outcome;
use oasi_server::trust::{Approval, Identity, TrustSession, require_approvals};

const NOW: u64 = 100;

fn fixture() -> (Request, Mandate, Admission, Identity) {
    let Message::Request(r) =
        oasi_core::parse(include_bytes!("../../../conformance/plan-use.json")).unwrap()
    else {
        panic!()
    };
    let Record::Mandate(m) =
        parse(include_bytes!("../../../conformance/trust/mandate.json")).unwrap()
    else {
        panic!()
    };
    let Record::Admission(a) =
        parse(include_bytes!("../../../conformance/trust/admission.json")).unwrap()
    else {
        panic!()
    };
    let who = Identity {
        issuer: a.issuer.clone(),
        namespace: a.namespace.clone(),
        actor: a.actor.clone(),
        subject: a.subject.clone(),
        release: "snapshot-1".into(),
    };
    (r, m, a, who)
}

fn enrolled(m: Mandate, a: Admission) -> TrustSession {
    let mut host = TrustSession::default();
    host.register(m).unwrap();
    host.admit(a).unwrap();
    host
}

fn verify(host: &mut TrustSession, r: &Request, who: &Identity) {
    let rights = r.integration.method.requires.clone();
    for step in [
        Outcome::Approved,
        Outcome::Provisioning,
        Outcome::Verified(rights),
    ] {
        host.decide(r, who, "a", NOW, |_, _| step).unwrap();
    }
}

fn grant(host: &mut TrustSession, r: &Request, who: &Identity, expiry: u64, handle: &str) -> bool {
    host.decide(r, who, "a", NOW, |_, _| {
        Outcome::Grant(Grant {
            permissions: r.integration.method.requires.clone(),
            handle: handle.into(),
            expires_at: expiry,
        })
    })
    .is_ok_and(|d| d.status == Status::Granted)
}

#[test]
fn first_use_of_two_services_keeps_their_revisions_independent() {
    let (first, m, a, who) = fixture();
    assert_eq!(first.integration.source, Source::Inferred);
    let mut second = first.clone();
    second.id = "second-use".into();
    second.service = "urn:example:second-service".into();

    let mut host = TrustSession::default();
    for (r, key) in [(&first, "one"), (&second, "two")] {
        assert!(host.discover(&r.service, "a", r.phase, NOW).is_empty());
        assert!(host.decide(r, &who, "a", NOW, |_, _| panic!()).is_err());

        let mut mandate = m.clone();
        mandate.id = format!("urn:example:mandate:{key}");
        mandate.service = r.service.clone();
        let mut admission = a.clone();
        admission.id = format!("urn:example:admission:{key}");
        admission.mandate = mandate.id.clone();
        host.register(mandate).unwrap();
        assert!(host.decide(r, &who, "a", NOW, |_, _| panic!()).is_err());
        host.admit(admission).unwrap();
        verify(&mut host, r, &who);
        assert!(grant(&mut host, r, &who, NOW + 60, key));
    }

    let usable =
        |host: &TrustSession, r, key| host.check_use(r, &who, "a", NOW, &who.subject, key).is_ok();
    assert!(usable(&host, &first, "one"));
    assert!(usable(&host, &second, "two"));
    assert!(!usable(&host, &first, "two"));
    assert!(!usable(&host, &second, "one"));
    let mut revised = first.clone();
    revised.revision += 1;
    host.decide(&revised, &who, "a", NOW, |_, _| {
        Outcome::Pending("review".into())
    })
    .unwrap();
    assert!(!usable(&host, &first, "one"));
    assert!(usable(&host, &second, "two"));
}

#[test]
fn discovery_and_admission_are_separate_from_access() {
    let (r, m, a, who) = fixture();
    let Record::Authority(expected) =
        parse(include_bytes!("../../../conformance/trust/authority.json")).unwrap()
    else {
        panic!()
    };
    let mut host = TrustSession::default();
    assert!(host.admit(a.clone()).is_err());
    host.register(m.clone()).unwrap();
    assert_eq!(host.discover(&r.service, "a", Phase::Use, NOW), [expected]);
    assert!(host.discover(&r.service, "b", Phase::Use, NOW).is_empty());
    assert!(host.discover(&r.service, "a", Phase::Build, NOW).is_empty());
    assert!(
        host.discover(&r.service, "a", Phase::Use, m.expires_at)
            .is_empty()
    );
    assert!(host.decide(&r, &who, "a", NOW, |_, _| panic!()).is_err());
    let mut forged = a.clone();
    forged.authority = "urn:other".into();
    assert!(host.admit(forged).is_err());
    host.admit(a).unwrap();
    assert_eq!(host.resolve(&r, &who, "a", NOW), Ok(&m));
    assert!(
        host.check_use(&r, &who, "a", NOW, &who.subject, "copied")
            .is_err()
    );
}

#[test]
fn identity_is_checked_before_disclosing_the_plan() {
    let (r, m, a, who) = fixture();
    let mut host = enrolled(m, a);
    for changed in [
        Identity {
            actor: "urn:other".into(),
            ..who.clone()
        },
        Identity {
            issuer: "urn:other".into(),
            ..who.clone()
        },
        Identity {
            namespace: "urn:other".into(),
            ..who.clone()
        },
        Identity {
            subject: "urn:clone".into(),
            ..who.clone()
        },
        Identity {
            release: String::new(),
            ..who.clone()
        },
    ] {
        let mut proposal = r.clone();
        proposal.subject = Some(changed.subject.clone());
        assert!(
            host.decide(&proposal, &changed, "a", NOW, |_, _| panic!())
                .is_err()
        );
    }
    host.decide(&r, &who, "a", NOW, |_, _| Outcome::Pending("review".into()))
        .unwrap();
    let next = Identity {
        release: "snapshot-2".into(),
        ..who
    };
    assert!(host.decide(&r, &next, "a", NOW, |_, _| panic!()).is_err());
}

#[test]
fn rights_must_be_a_subset_of_one_mandate_with_exact_constraints() {
    let (mut r, mut m, mut a, who) = fixture();
    let mut extra = m.permissions[0].clone();
    extra.action = "another".into();
    m.permissions.push(extra.clone());
    m.approval = Mode::Manual;
    let host = enrolled(m.clone(), a.clone());
    assert_eq!(host.resolve(&r, &who, "a", NOW), Ok(&m));
    assert!(host.resolve(&r, &who, "b", NOW).is_err());
    let mut other = r.clone();
    other
        .integration
        .method
        .parameters
        .insert("account".into(), "b".into());
    assert!(host.resolve(&other, &who, "a", NOW).is_err());
    other = r.clone();
    other.integration.method.requires[0].constraints = Some(Default::default());
    assert!(host.resolve(&other, &who, "a", NOW).is_err());
    r.integration.method.requires.push(extra.clone());
    assert!(host.resolve(&r, &who, "a", NOW).is_ok());

    m.permissions.pop();
    let mut separate = enrolled(m.clone(), a.clone());
    m.id.push('2');
    m.permissions = vec![extra];
    a.mandate = m.id.clone();
    a.id.push('2');
    separate.register(m).unwrap();
    separate.admit(a).unwrap();
    assert!(separate.resolve(&r, &who, "a", NOW).is_err());
}

#[test]
fn replacement_cannot_resume_a_previously_approved_installation() {
    let (mut r, m, mut a, who) = fixture();
    let mut host = enrolled(m.clone(), a.clone());
    host.decide(&r, &who, "a", NOW, |_, _| Outcome::Approved)
        .unwrap();
    let old = a.clone();
    a.id.push('2');
    host.admit(a).unwrap();
    assert!(host.resolve(&r, &who, "a", NOW).is_err()); // ambiguous
    host.revoke(&old.id).unwrap();
    assert!(host.admit(old).is_err());
    assert!(host.decide(&r, &who, "a", NOW, |_, _| panic!()).is_err());
    r.revision += 1;
    assert!(
        host.decide(&r, &who, "a", NOW, |_, _| Outcome::Provisioning)
            .is_err()
    );
    host.decide(&r, &who, "a", NOW, |_, _| Outcome::Approved)
        .unwrap();
    host.revoke(&m.id).unwrap();
    assert!(host.register(m).is_err());
    assert!(host.decide(&r, &who, "a", NOW, |_, _| panic!()).is_err());
}

#[test]
fn refusal_survives_revisions_new_ids_and_a_more_permissive_route() {
    let (mut r, mut m, mut a, who) = fixture();
    let mut host = enrolled(m.clone(), a.clone());
    let denied = host
        .decide(&r, &who, "a", NOW, |_, _| Outcome::Denied("no".into()))
        .unwrap();
    assert_eq!(
        host.decide(&r, &who, "a", NOW, |_, _| panic!()).unwrap(),
        denied
    );
    r.revision += 1;
    assert!(host.decide(&r, &who, "a", NOW, |_, _| panic!()).is_err());
    host.revoke(&m.id).unwrap();
    m.id.push('2');
    m.authority = "urn:other".into();
    a.authority = m.authority.clone();
    a.mandate = m.id.clone();
    a.id.push('2');
    host.register(m).unwrap();
    host.admit(a).unwrap();
    r.id.push('2');
    r.goal.push('.');
    r.integration
        .method
        .parameters
        .insert("principal".into(), "new".into());
    assert!(host.decide(&r, &who, "a", NOW, |_, _| panic!()).is_err());
}

#[test]
fn polling_does_not_extend_deadlines_during_provisioning() {
    let (r, m, a, who) = fixture();
    let mut host = enrolled(m, a);
    for now in [NOW, NOW + 20] {
        host.decide(&r, &who, "a", now, |_, _| Outcome::Approved)
            .unwrap();
    }
    host.decide(&r, &who, "a", NOW + 59, |_, _| Outcome::Provisioning)
        .unwrap();
    assert!(
        host.decide(&r, &who, "a", NOW + 60, |_, _| panic!())
            .is_err()
    );
}

#[test]
fn expiry_is_bounded_by_approval_mandate_and_admission() {
    for (mandate, admission, ceiling) in [(200, 200, 160), (120, 130, 120), (150, 140, 140)] {
        let (r, mut m, mut a, who) = fixture();
        m.expires_at = mandate;
        a.expires_at = admission;
        let mut host = enrolled(m, a);
        verify(&mut host, &r, &who);
        assert!(!grant(&mut host, &r, &who, NOW, "key"));
        assert!(!grant(&mut host, &r, &who, ceiling + 1, "key"));
        assert!(grant(&mut host, &r, &who, ceiling, "key"));
        assert!(
            host.check_use(&r, &who, "a", ceiling - 1, &who.subject, "key")
                .is_ok()
        );
        assert!(
            host.check_use(&r, &who, "a", ceiling, &who.subject, "key")
                .is_err()
        );
        assert!(
            host.decide(&r, &who, "a", ceiling, |_, _| panic!())
                .is_err()
        );
    }
}

#[test]
fn only_the_exact_verified_recipient_can_resolve_a_live_handle() {
    for phase in [Phase::Build, Phase::Use] {
        let (mut r, mut m, a, who) = fixture();
        if phase == Phase::Build {
            let Message::Request(build) =
                oasi_core::parse(include_bytes!("../../../conformance/plan-build.json")).unwrap()
            else {
                panic!()
            };
            r = build;
            m.phase = phase;
        }
        let mut host = enrolled(m.clone(), a.clone());
        verify(&mut host, &r, &who);
        assert!(grant(&mut host, &r, &who, NOW + 1, "key"));
        let (right, wrong, revoke) = if phase == Phase::Use {
            (&who.subject, &who.actor, &m.id)
        } else {
            (&who.actor, &who.subject, &a.id)
        };
        host.check_use(&r, &who, "a", NOW, right, "key").unwrap();
        assert!(host.check_use(&r, &who, "a", NOW, wrong, "key").is_err());
        assert!(host.check_use(&r, &who, "a", NOW, right, "other").is_err());
        let mut altered = r.clone();
        altered.goal.push('.');
        assert!(
            host.check_use(&altered, &who, "a", NOW, right, "key")
                .is_err()
        );
        host.revoke(revoke).unwrap();
        assert!(host.check_use(&r, &who, "a", NOW, right, "key").is_err());
    }
}

#[test]
fn a_grant_cannot_be_rebound_to_another_authentication_method() {
    let (r, m, a, who) = fixture();
    let mut host = enrolled(m, a);
    verify(&mut host, &r, &who);
    assert!(grant(&mut host, &r, &who, NOW + 1, "key"));

    let mut switched = r.clone();
    switched.integration.method.authentication = Some(Authentication::HttpBasic {});
    switched.validate().unwrap();
    assert!(host.resolve(&switched, &who, "a", NOW).is_err());
    assert!(
        host.decide(&switched, &who, "a", NOW, |_, _| panic!())
            .is_err()
    );
    assert!(
        host.check_use(&switched, &who, "a", NOW, &who.subject, "key")
            .is_err()
    );

    let cached = host.decide(&r, &who, "a", NOW, |_, _| panic!()).unwrap();
    assert_eq!(
        (cached.version, cached.status),
        (Version::Draft01, Status::Granted)
    );
    host.check_use(&r, &who, "a", NOW, &who.subject, "key")
        .unwrap();
    assert!(host.resolve(&r, &who, "a", NOW + 1).is_err());
}

#[test]
fn only_valid_higher_revisions_supersede_a_grant_and_handles_never_migrate() {
    let (r, m, a, who) = fixture();
    let mut host = enrolled(m, a);
    verify(&mut host, &r, &who);
    assert!(grant(&mut host, &r, &who, NOW + 1, "key"));
    let mut new = r.clone();
    new.revision += 1;
    new.goal.clear();
    assert!(host.decide(&new, &who, "a", NOW, |_, _| panic!()).is_err());
    host.check_use(&r, &who, "a", NOW, &who.subject, "key")
        .unwrap();
    new.goal = "Updated".into();
    assert!(
        host.decide(&new, &who, "a", NOW, |_, _| Outcome::Provisioning)
            .is_err()
    );
    assert!(
        host.check_use(&r, &who, "a", NOW, &who.subject, "key")
            .is_err()
    );
    verify(&mut host, &new, &who);
    assert!(!grant(&mut host, &new, &who, NOW + 2, "key"));
    assert!(grant(&mut host, &new, &who, NOW + 2, "new"));
    assert!(
        host.check_use(&r, &who, "a", NOW + 1, &who.subject, "key")
            .is_err()
    );
}

#[test]
fn both_owners_must_approve_the_same_release_effect_and_destination() {
    let (r, _, _, who) = fixture();
    let parties = ["urn:source", "urn:sink"];
    let source = Approval {
        authority: parties[0],
        request: &r,
        identity: &who,
        destination: "urn:room",
        expires_at: 300,
    };
    let sink = Approval {
        authority: parties[1],
        expires_at: 200,
        ..source
    };
    let check =
        |votes: &[Approval<'_>]| require_approvals(&r, &who, "urn:room", &parties, votes, NOW);
    assert_eq!(check(&[source, sink]), Ok(200));
    assert!(check(&[source]).is_err());
    assert!(check(&[source, source, sink]).is_err());
    assert!(
        check(&[
            source,
            Approval {
                expires_at: NOW,
                ..sink
            }
        ])
        .is_err()
    );
    assert!(
        check(&[
            source,
            Approval {
                destination: "urn:public",
                ..sink
            }
        ])
        .is_err()
    );
    let mut other = r.clone();
    other.revision += 1;
    assert!(
        check(&[
            source,
            Approval {
                request: &other,
                ..sink
            }
        ])
        .is_err()
    );
}

#[test]
fn native_deadline_tracks_only_the_live_approved_revision() {
    for (mandate, admission, expected) in [(190, 185, 160), (130, 140, 130), (150, 130, 130)] {
        let (r, mut m, mut a, who) = fixture();
        m.expires_at = mandate;
        a.expires_at = admission;
        let mut host = enrolled(m, a);
        assert!(host.approval_deadline(&r, &who, "a", NOW).is_err());
        for now in [NOW, NOW + 10] {
            host.decide(&r, &who, "a", now, |_, _| Outcome::Approved)
                .unwrap();
            assert_eq!(host.approval_deadline(&r, &who, "a", now), Ok(expected));
        }
        let mut other = r.clone();
        other.revision += 1;
        assert!(host.approval_deadline(&other, &who, "a", NOW + 11).is_err());
        let mut changed = r.clone();
        changed.goal.push('!');
        assert!(
            host.approval_deadline(&changed, &who, "a", NOW + 11)
                .is_err()
        );
        assert!(host.approval_deadline(&r, &who, "b", NOW + 11).is_err());
        assert!(host.approval_deadline(&r, &who, "a", expected).is_err());
        host.decide(&r, &who, "a", NOW + 12, |_, _| {
            Outcome::Failed("stop".into())
        })
        .unwrap();
        assert!(host.approval_deadline(&r, &who, "a", NOW + 12).is_err());
    }
}

#[test]
fn a_delegate_needs_the_owners_listing_to_accept_guarantees_from_the_host() {
    let Message::Request(r) = oasi_core::parse(include_bytes!(
        "../../../conformance/plan-host-enforced.json"
    ))
    .unwrap() else {
        panic!()
    };
    let Record::Mandate(listed) = parse(include_bytes!(
        "../../../conformance/trust/mandate-host-enforced.json"
    ))
    .unwrap() else {
        panic!()
    };
    let (_, _, mut a, who) = fixture();
    a.mandate = listed.id.clone();
    let approve = |m: Mandate| {
        let mut host = enrolled(m, a.clone());
        let routed = host.resolve(&r, &who, "c", NOW).is_ok();
        let decided = host
            .decide(&r, &who, "c", NOW, |_, _| Outcome::Approved)
            .is_ok_and(|d| d.status == Status::Approved);
        assert_eq!(routed, decided);
        decided
    };
    assert!(approve(listed.clone()));
    // No mandate covers the request, so there is no review and no decision.
    for accepted in [
        None,
        Some(vec![Guarantee::Expiry, Guarantee::Verification]),
        Some(vec![Guarantee::Removal]),
    ] {
        let mut weaker = listed.clone();
        weaker.host_enforced = accepted;
        assert!(!approve(weaker));
    }
    // The owner's operator decides this request directly and sees the declaration.
    let mut direct = listed.clone();
    direct.host_enforced = None;
    direct.approval = Mode::Manual;
    assert!(approve(direct));
    // A plan that leaves nothing to the host needs no listing.
    let (plain, mandate, admission, who) = fixture();
    assert_eq!(mandate.host_enforced, None);
    let host = enrolled(mandate, admission);
    assert!(host.resolve(&plain, &who, "a", NOW).is_ok());
}
