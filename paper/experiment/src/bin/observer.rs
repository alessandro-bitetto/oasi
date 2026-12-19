//! Negative control. Only the observer can see the synthetic installed rights.
use oasi_client::Exchange;
use oasi_core::{Decision, Grant, Message, Permission, Request, Status, parse};
use oasi_server::{Outcome, Session};

const AUTH: &str = "https://authority.example";
const PROV: &str = "https://provisioner.example";

fn exchange(req: &Request, report: Vec<Permission>) -> (Vec<Decision>, bool) {
    let mut server = Session::default();
    let mut client = Exchange::new(req.clone(), AUTH.into(), PROV.into()).unwrap();
    let mut decisions = vec![];
    let mut candidate = false;
    for observation in [
        Outcome::Approved,
        Outcome::Provisioning,
        Outcome::Verified(report),
        Outcome::Grant(Grant {
            permissions: req.integration.method.requires.clone(),
            handle: "synthetic".into(),
            expires_at: 2_000_000_000,
        }),
    ] {
        let d = server.decide(req, AUTH, PROV, |_| observation).unwrap();
        candidate = client.receive(&d, 1_900_000_000).unwrap().is_some();
        let done = d.status.is_terminal();
        assert_eq!(candidate, d.status == Status::Granted);
        decisions.push(d);
        if done {
            break;
        }
    }
    (decisions, candidate)
}

fn main() {
    let Message::Request(req) =
        parse(include_bytes!("../../../../conformance/request.json")).unwrap()
    else {
        panic!()
    };
    let required = &req.integration.method.requires;
    let availability = required[0].clone();
    let details = Permission {
        resource: "https://calendar.example/events".into(),
        ..availability.clone()
    };
    let scopes = [
        ("none", vec![]),
        ("availability", vec![availability.clone()]),
        ("details", vec![details.clone()]),
        ("both", vec![availability, details]),
    ];
    let mut success = None;
    let mut candidates = 0;
    let mut mismatches = 0;
    let mut truthful = 0;
    println!("installed reported candidate");
    for (name, installed) in &scopes {
        for (sensor, report) in &scopes {
            // A truthful observer reports the installed vector. Fault injection
            // supplies each of the other three reports without changing the request.
            let (trace, candidate) = exchange(&req, report.clone());
            assert_eq!(candidate, report == required);
            if installed == report {
                assert_eq!(candidate, installed == required);
                truthful += 1;
            }
            if candidate {
                assert_eq!(success.get_or_insert_with(|| trace.clone()), &trace);
                candidates += 1;
                mismatches += usize::from(installed != required);
            } else {
                assert_eq!(trace.last().unwrap().status, Status::Failed);
            }
            println!("{name} {sensor} {candidate}");
        }
    }
    assert_eq!((truthful, candidates, mismatches), (4, 4, 3));
    println!(
        "All {candidates} candidate transcripts equal, {mismatches} with mismatched simulated access."
    );
}
