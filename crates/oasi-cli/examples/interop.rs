//! Offline test driver. Commands supply synthetic authenticated identities,
//! observations and a clock. Only the records, requests and decisions are OASI.
//! The test host binds native recipients and caps grants at the earliest
//! verified provider expiry. TrustSession enforces the approval deadline.
//! For a plan that leaves a guarantee to the host, the deadline stands in for
//! a missing provider expiry and a passed probe for a view of effective access.
use oasi_core::trust::{self, Record};
use oasi_core::{
    Enforcement, Enforcer, Grant, Message, Permission, Request, Status, parse, parse_json,
};
use oasi_server::Outcome;
use oasi_server::trust::{Identity, TrustSession};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

#[derive(Default)]
struct Host {
    session: TrustSession,
    approved_until: HashMap<(String, u64), u64>,
    provider_expiry: HashMap<(String, u64), u64>,
    creations: HashMap<(String, u64), Value>,
}

// Only the two synthetic provider procedures in run.py are understood here.
// A creation lookup comes from trusted provider state, never from the plan
// or the observation whose recipient we are checking.
fn native_recipient<'a>(r: &'a Request, creations: Option<&'a Value>) -> Option<&'a str> {
    let params = &r.integration.method.parameters;
    let name = params.get("principal")?.as_str()?;
    let plan = params.get("plan")?;
    let apply = plan["apply"].as_array()?;
    let inputs = &apply.last()?["parameters"];
    if inputs["principal"] != name || plan["verify"][0]["parameters"]["principal"] != name {
        return None;
    }
    let Some(rows) = creations else {
        return (apply.len() == 1 && inputs.get("principal_id").is_none()).then_some(name);
    };
    let [row] = rows.as_array()?.as_slice() else {
        return None;
    };
    let id = row["principal_id"].as_str()?;
    let key = row["key_id"].as_str()?;
    (apply.len() == 2
        && apply[0]["operation"] == "Create principal and key"
        && apply[0]["parameters"]["name"] == name
        && inputs["principal_id"] == "principal_id returned by Create principal and key"
        && !id.trim().is_empty()
        && !key.trim().is_empty()
        && *row
            == json!({
                "request": r.id, "revision": r.revision, "service": r.service,
                "account": params["account"], "subject": r.subject, "phase": r.phase,
                "name": name, "principal_id": id, "key_id": key
            }))
    .then_some(id)
}

fn permissions(raw: &Value) -> Option<Vec<Permission>> {
    let rights: Vec<Permission> = serde_json::from_value(raw.clone()).ok()?;
    (json!(rights) == *raw).then_some(rights)
}

fn outcome(command: &Value, request: &Request, creations: Option<&Value>) -> Option<Outcome> {
    let reason = || command["reason"].as_str().map(str::to_owned);
    Some(match command["outcome"].as_str()? {
        "pending" => Outcome::Pending(reason()?),
        "approved" => Outcome::Approved,
        "provisioning"
            if command.get("creations").is_some_and(|rows| {
                native_recipient(request, Some(rows)).is_none()
                    || creations.is_some_and(|old| old != rows)
            }) =>
        {
            Outcome::Failed("Identity does not match the proposal.".into())
        }
        "provisioning" => Outcome::Provisioning,
        "verified" => {
            let obs = &command["observation"];
            let has = |evidence: &str| {
                obs.as_object().is_some_and(|o| {
                    o.len() == 3
                        && ["recipient", evidence, "expires_at"]
                            .iter()
                            .all(|key| o.contains_key(*key))
                })
            };
            // Where the service shows no effective access, the host reports its own probes.
            let placed = Enforcement::of(&request.integration.method);
            let tested = placed.verification == Enforcer::Host && has("tested");
            if !(has("permissions") || tested && obs["tested"].is_boolean()) {
                Outcome::Failed("Incomplete or unknown provider observation.".into())
            } else if native_recipient(request, creations).is_none_or(|id| obs["recipient"] != id) {
                Outcome::Failed("Native recipient differs from the approved principal.".into())
            } else if tested {
                Outcome::Tested(obs["tested"] == true)
            } else if let Some(rights) = permissions(&obs["permissions"]) {
                Outcome::Verified(rights)
            } else {
                Outcome::Failed("Effective permissions differ from the approved scope.".into())
            }
        }
        "granted" => {
            let grant: Grant = serde_json::from_value(command["grant"].clone()).ok()?;
            if json!(grant) != command["grant"] {
                return None;
            }
            Outcome::Grant(grant)
        }
        "denied" => Outcome::Denied(reason()?),
        "offered" => Outcome::Offer {
            permissions: permissions(&command["permissions"])?,
            reason: reason()?,
        },
        "failed" => Outcome::Failed(reason()?),
        _ => return None,
    })
}

fn run(host: &mut Host, line: &[u8]) -> Option<Value> {
    let command = parse_json(line).ok()?;
    let op = command["op"].as_str()?;
    let session = &mut host.session;
    match op {
        "reset" => *host = Host::default(),
        "register" | "admit" => {
            let record = trust::parse(&serde_json::to_vec(&command["record"]).ok()?).ok()?;
            match (op, record) {
                ("register", Record::Mandate(m)) => session.register(m).ok()?,
                ("admit", Record::Admission(a)) => session.admit(a).ok()?,
                _ => return None,
            }
        }
        "revoke" => session.revoke(command["id"].as_str()?).ok()?,
        "resolve" | "decide" | "use" => {
            let data = serde_json::to_vec(&command["request"]).ok()?;
            let Message::Request(r) = parse(&data).ok()? else {
                return None;
            };
            let id = &command["identity"];
            let who = Identity {
                issuer: id["issuer"].as_str()?.into(),
                namespace: id["namespace"].as_str()?.into(),
                actor: id["actor"].as_str()?.into(),
                subject: id["subject"].as_str()?.into(),
                release: id["release"].as_str()?.into(),
            };
            let account = command["account"].as_str()?;
            let now = command["now"].as_u64()?;
            match op {
                "resolve" => {
                    session.resolve(&r, &who, account, now).ok()?;
                }
                "decide" => {
                    let key = (r.id.clone(), r.revision);
                    let limit = host.approved_until.get(&key).copied();
                    let stated = &command["observation"]["expires_at"];
                    let mut expiry = stated.as_u64();
                    // When the approved plan leaves expiry to the host, the host
                    // ends use at the deadline whatever the service keeps.
                    if Enforcement::of(&r.integration.method).expiry == Enforcer::Host
                        && (stated.is_null() || expiry > limit)
                    {
                        expiry = limit;
                    }
                    let expiry = expiry.filter(|&end| end > now);
                    let step = match outcome(&command, &r, host.creations.get(&key))? {
                        Outcome::Verified(_) | Outcome::Tested(_) if expiry.is_none() => {
                            Outcome::Failed("No enforceable provider expiry.".into())
                        }
                        Outcome::Verified(_) | Outcome::Tested(_) if expiry? > limit? => {
                            Outcome::Failed("Provider expiry exceeds approval.".into())
                        }
                        Outcome::Grant(g) if g.expires_at > *host.provider_expiry.get(&key)? => {
                            return None;
                        }
                        step => step,
                    };
                    let decision = session.decide(&r, &who, account, now, |_, _| step).ok()?;
                    if decision.status == Status::Provisioning
                        && let Some(rows) = command.get("creations")
                    {
                        host.creations.insert(key.clone(), rows.clone());
                    }
                    if decision.status == Status::Approved {
                        let deadline = session.approval_deadline(&r, &who, account, now).ok()?;
                        host.approved_until.insert(key.clone(), deadline);
                    }
                    if decision.status == Status::Verified {
                        let end = expiry?;
                        host.provider_expiry
                            .entry(key)
                            .and_modify(|old| *old = (*old).min(end))
                            .or_insert(end);
                    }
                    return Some(json!(Message::Decision(decision)));
                }
                "use" => session
                    .check_use(
                        &r,
                        &who,
                        account,
                        now,
                        command["recipient"].as_str()?,
                        command["handle"].as_str()?,
                    )
                    .ok()?,
                _ => return None,
            }
        }
        _ => return None,
    }
    Some(Value::Bool(true))
}

fn main() -> io::Result<()> {
    if std::env::args_os().len() != 1 {
        return Err(io::Error::other("expected no arguments"));
    }
    let mut host = Host::default();
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().split(b'\n') {
        let reply = run(&mut host, &line?).unwrap_or(Value::Bool(false));
        writeln!(out, "{reply}")?;
        out.flush()?;
    }
    Ok(())
}
