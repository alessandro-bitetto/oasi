//! A deterministic agent and a synthetic Authority. The only supported
//! operation is reading one boolean from a fictional calendar.
use crate::{Result, transport};
use oasi_client::{Exchange, Intent};
use oasi_core::{
    Authentication, Decision, Grant, Message, Method, Permission, Phase, Request, Service, Source,
    Status,
};
use oasi_server::{Outcome, Session};
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;

pub const STEPS: usize = 4;
pub const DOCUMENT: &[u8] = include_bytes!("../../../conformance/service.json");
const API: &[u8] = include_bytes!("../../../examples/calendar.openapi.json");
const SERVICE: &str = "https://calendar.example";
const AUTHORITY: &str = "https://authority.example";
const PROVISIONER: &str = "https://provisioner.example";
const CAPABILITY: &str = "calendar.availability";
const PROFILE: &str = "https://example.org/profiles/availability/v1";
const DOC_URL: &str = "https://calendar.example/integration.json";
const ENDPOINT: &str = "https://calendar.example/access";
const ARTIFACT: &str = "availability.json";
const NOW: u64 = 1_900_000_000; // Fixed conformance clock.

fn intent() -> Intent {
    Intent {
        id: "demo-1".into(),
        revision: 1,
        phase: Phase::Use,
        capability: CAPABILITY.into(),
        goal: "Check whether the calendar is available".into(),
    }
}

fn approved_method() -> Result<Method> {
    Ok(Method {
        profile: PROFILE.into(),
        authentication: Some(Authentication::HttpBearer {}),
        parameters: serde_json::from_value(json!({"path":"/availability","field":"available"}))?,
        requires: vec![Permission {
            resource: format!("{SERVICE}/availability"),
            action: "read".into(),
            constraints: None,
        }],
    })
}

fn select(service: &Service) -> Result<Method> {
    if service.service != SERVICE || service.access_endpoint.as_deref() != Some(ENDPOINT) {
        return Err("untrusted service or access endpoint".into());
    }
    let allowed = approved_method()?;
    service
        .capabilities
        .iter()
        .filter(|c| c.id == CAPABILITY)
        .flat_map(|c| &c.methods)
        .find(|m| **m == allowed)
        .cloned()
        .ok_or_else(|| "no supported method".into())
}

pub fn decide(session: &mut Session, request: &Request, deny: bool) -> Result<Decision> {
    let expected = approved_method()?;
    let i = &request.integration;
    let known = match i.source {
        Source::Native => i.evidence == [DOC_URL] && i.files.is_empty(),
        Source::Inferred => i.evidence == ["calendar.openapi.json"] && i.files == [ARTIFACT],
    };
    if !known
        || request.service != SERVICE
        || request.phase != Phase::Use
        || i.capability != CAPABILITY
        || i.method != expected
    {
        return Err("No calendar route matches the proposed integration.".into());
    }
    let previous = session
        .latest(&request.id)
        .filter(|d| d.revision == request.revision)
        .map(|d| d.status);
    Ok(session.decide(request, AUTHORITY, PROVISIONER, |_| {
        if deny {
            return Outcome::Denied("The calendar owner declined this request.".into());
        }
        // The fixture simulates the calendar provider's effective scope using
        // its own fixed policy. No real credentials or calendar data are used.
        match previous {
            None => Outcome::Approved,
            Some(Status::Approved) => Outcome::Provisioning,
            Some(Status::Provisioning) => Outcome::Verified(expected.requires),
            Some(Status::Verified) => Outcome::Grant(Grant {
                handle: "demo-local".into(),
                permissions: expected.requires,
                expires_at: NOW + 300,
            }),
            _ => Outcome::Failed("Unexpected calendar state.".into()),
        }
    })?)
}

fn run_exchange(
    request: Request,
    mut submit: impl FnMut(&Request) -> Result<Decision>,
) -> Result<()> {
    let mut exchange = Exchange::new(request, AUTHORITY.into(), PROVISIONER.into())?;
    println!(
        "Request\n{}",
        serde_json::to_string_pretty(&Message::Request(exchange.request().clone()))?
    );
    // Bounded polling. Every response is a single draft-01 decision.
    for _ in 0..STEPS {
        let decision = submit(exchange.request())?;
        let grant = exchange.receive(&decision, NOW)?;
        println!(
            "Decision\n{}",
            serde_json::to_string_pretty(&Message::Decision(decision.clone()))?
        );
        if let Some(grant) = grant {
            // The resolver and its subject binding are simulated here.
            if grant.handle != "demo-local" {
                return Err("unknown local handle".into());
            }
            println!("Grant matched. No calendar data was read.");
            return Ok(());
        }
        if decision.status.is_terminal() {
            println!("No grant. No calendar data was read.");
            return Ok(());
        }
    }
    Err("incomplete calendar exchange".into())
}

pub fn native(deny: bool) -> Result<()> {
    let provider = transport::Loopback::start(deny)?;
    let Message::Service(service) = provider.discover()? else {
        return Err("expected service".into());
    };
    let method = select(&service)?;
    let request = intent().native(&service, method, vec![DOC_URL.into()], vec![])?;
    run_exchange(request, |r| provider.submit(r))?;
    provider.join()
}

// This narrow adapter recognizes the bundled OpenAPI operation. A different
// agent can derive a method from documentation, code or other allowed evidence.
fn infer(doc: &Value) -> Result<Method> {
    if doc["security"] != json!([{"reader":[]}])
        || doc["components"]["securitySchemes"]["reader"]
            != json!({"type":"http","scheme":"bearer"})
    {
        return Err("unsupported calendar authentication".into());
    }
    let paths = doc["paths"].as_object().ok_or("missing API paths")?;
    let mut candidates = paths.iter().filter(|(_, path)| {
        let op = &path["get"];
        let schema = &op["responses"]["200"]["content"]["application/json"]["schema"];
        op["operationId"] == "getAvailability"
            && op.get("security").is_none()
            && schema["properties"]["available"]["type"] == "boolean"
            && schema["required"] == json!(["available"])
            && schema["additionalProperties"] == false
    });
    let (path, _) = candidates.next().ok_or("no compatible read")?;
    if candidates.next().is_some() || doc["servers"][0]["url"] != SERVICE {
        return Err("ambiguous or unknown API".into());
    }
    let method = Method {
        profile: PROFILE.into(),
        authentication: Some(Authentication::HttpBearer {}),
        parameters: serde_json::from_value(json!({"path":path,"field":"available"}))?,
        requires: vec![Permission {
            resource: format!("{SERVICE}{path}"),
            action: "read".into(),
            constraints: None,
        }],
    };
    if method != approved_method()? {
        return Err("inferred method outside the supported profile".into());
    }
    Ok(method)
}

pub fn inferred(workspace: Option<&Path>) -> Result<()> {
    let method = infer(&serde_json::from_slice(API)?)?;
    let artifact = serde_json::to_vec_pretty(&method)?;
    if let Some(dir) = workspace {
        std::fs::create_dir(dir)?;
        let mut file = std::fs::File::create_new(dir.join(ARTIFACT))?;
        file.write_all(&artifact)?;
        println!("Wrote {}", dir.join(ARTIFACT).display());
    }
    let request = intent().inferred(
        SERVICE.into(),
        method,
        vec!["calendar.openapi.json".into()],
        vec![ARTIFACT.into()],
    )?;
    let mut session = Session::default();
    run_exchange(request, |r| decide(&mut session, r, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oasi_core::parse;
    #[test]
    fn both_paths_propose_the_same_minimal_read() {
        let Message::Service(s) = parse(DOCUMENT).unwrap() else {
            panic!()
        };
        assert_eq!(
            select(&s).unwrap(),
            infer(&serde_json::from_slice(API).unwrap()).unwrap()
        );
    }

    #[test]
    fn calendar_authentication_is_checked_on_both_paths() {
        let Message::Service(mut s) = parse(DOCUMENT).unwrap() else {
            panic!()
        };
        s.capabilities[0].methods[0].authentication = Some(Authentication::HttpBasic {});
        assert!(select(&s).is_err());
        let mut api: Value = serde_json::from_slice(API).unwrap();
        api["paths"]["/availability"]["get"]["security"] = json!([]);
        assert!(infer(&api).is_err());
        let mut api: Value = serde_json::from_slice(API).unwrap();
        api["components"]["securitySchemes"]["reader"]["scheme"] = json!("basic");
        assert!(infer(&api).is_err());
    }
    #[test]
    fn unrecognized_service_and_extra_scope_are_rejected() {
        let Message::Service(mut s) = parse(DOCUMENT).unwrap() else {
            panic!()
        };
        s.access_endpoint = Some("https://other.example/access".into());
        assert!(select(&s).is_err());
        let mut r = intent()
            .inferred(
                SERVICE.into(),
                approved_method().unwrap(),
                vec!["calendar.openapi.json".into()],
                vec![ARTIFACT.into()],
            )
            .unwrap();
        r.integration.method.requires[0].action = "write".into();
        let mut session = Session::default();
        for deny in [false, true] {
            assert!(decide(&mut session, &r, deny).is_err());
            assert!(session.latest(&r.id).is_none());
        }
        r.integration.method.requires[0].action = "read".into();
        assert_eq!(
            decide(&mut session, &r, false).unwrap().status,
            Status::Approved
        );
    }
}
