//! One draft-01 exchange over private pipes. Only the trusted host writes stdin.
//! It frames one untrusted request on a single line, then supplies its own
//! approval and observations. It owns identity, provisioning and handle use.
use oasi_client::Exchange;
use oasi_core::trust::{self, Mode, Record};
use oasi_core::{
    Enforcement, Enforcer, Grant, Message, Method, PROVISIONING_PLAN, Permission, Phase, Request,
    Status,
};
use oasi_server::trust::{Identity, TrustSession};
use oasi_server::{Outcome, Session};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

type Check<T> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: usize = 256 * 1024;
const RECURRING: &str = "urn:oasi:trial:recurring:v1";
const RETIRED_PROVIDER: &str = "urn:oasi:provider:access:v1";

fn line(input: &mut impl BufRead) -> Check<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take((LIMIT + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if bytes.pop() != Some(b'\n') {
        return Err("Missing, truncated or oversized input line.".into());
    }
    Ok(bytes)
}

fn now() -> Check<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn read_request(input: &mut impl BufRead) -> Check<Request> {
    let Message::Request(request) = oasi_core::parse(&line(input)?)? else {
        return Err("Expected an OASI request.".into());
    };
    let method = &request.integration.method;
    if method.profile == RETIRED_PROVIDER {
        return Err("Retired provider access profile.".into());
    }
    if method.profile == PROVISIONING_PLAN {
        let max = match request.phase {
            Phase::Build => 900,
            Phase::Use => 86400,
        };
        if plan_ttl(method)? > max {
            return Err("The requested lifetime exceeds the local limit for this phase.".into());
        }
    }
    Ok(request)
}

fn plan_ttl(method: &Method) -> Check<u64> {
    method
        .parameters
        .get("ttl_seconds")
        .and_then(Value::as_u64)
        .ok_or_else(|| "Missing provisioning lifetime.".into())
}

fn validate(mut input: impl BufRead) -> Check<()> {
    read_request(&mut input)?;
    if !input.fill_buf()?.is_empty() {
        return Err("Expected exactly one request line.".into());
    }
    Ok(())
}

enum Lifetime {
    Seconds(u64),
    Until(u64),
}

fn approval(method: &Method, decision: &Value, at: u64) -> Check<Lifetime> {
    if method.profile == PROVISIONING_PLAN {
        let ttl = plan_ttl(method)?;
        let end = decision["expires_at"]
            .as_u64()
            .filter(|&end| end > at && end - at <= ttl)
            .ok_or("Expected a future expiry within the requested lifetime.")?;
        if *decision != json!({"action":"approve","expires_at":end}) {
            return Err("Invalid provisioning approval.".into());
        }
        return Ok(Lifetime::Until(end));
    }
    if method.profile == RECURRING {
        let interval = method
            .parameters
            .get("interval_seconds")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .ok_or("Expected a positive recurring interval in seconds.")?;
        let ttl = decision["ttl_seconds"]
            .as_u64()
            .filter(|&n| (2..=86400).contains(&n) && n > interval)
            .ok_or("Expected an operator lifetime longer than the interval and at most one day.")?;
        if *decision != json!({"action":"approve","ttl_seconds":ttl}) {
            return Err("Invalid recurring approval.".into());
        }
        return Ok(Lifetime::Seconds(ttl));
    }
    if *decision != json!({"action":"approve"}) {
        return Err("Expected approve or deny.".into());
    }
    Ok(Lifetime::Seconds(60))
}

// The terminal passes its own authenticated presentation separately from the
// two records and the agent's single proposal. No authority IDs are taken
// from a request, even when both manual roles have the same operator.
struct Binding {
    session: TrustSession,
    identity: Identity,
    account: String,
}

fn binding(
    authority: &str,
    provisioner: &str,
    identity: Identity,
    input: &mut impl BufRead,
) -> Check<Binding> {
    let Record::Mandate(mandate) = trust::parse(&line(input)?)? else {
        return Err("Missing mandate.".into());
    };
    if mandate.authority != authority
        || mandate.owner != authority
        || mandate.provisioner != provisioner
        || mandate.approval != Mode::Manual
        || mandate.provisioning != Mode::Manual
    {
        return Err("Unbound local mandate.".into());
    }
    let Record::Admission(admission) = trust::parse(&line(input)?)? else {
        return Err("Missing admission.".into());
    };
    let account = mandate.account.clone();
    let mut session = TrustSession::default();
    session.register(mandate)?;
    session.admit(admission)?;
    Ok(Binding {
        session,
        identity,
        account,
    })
}

fn run_with_binding(
    authority: &str,
    provisioner: &str,
    mut binding: Option<Binding>,
    mut input: impl BufRead,
    mut output: impl Write,
    clock: impl Fn() -> Check<u64>,
) -> Check<()> {
    let request = read_request(&mut input)?;
    if binding.is_some() && request.integration.method.profile != PROVISIONING_PLAN {
        return Err("Expected a provisioning plan.".into());
    }
    let mut server = Session::default();
    let mut client = Exchange::new(request.clone(), authority.into(), provisioner.into())?;
    let mut emit = |outcome, at| -> Check<Status> {
        let d = if let Some(b) = &mut binding {
            b.session
                .decide(&request, &b.identity, &b.account, at, |_, _| outcome)?
        } else {
            server.decide(&request, authority, provisioner, |_| outcome)?
        };
        client.receive(&d, at)?;
        let status = d.status;
        let wire = serde_json::to_vec(&Message::Decision(d))?;
        if wire.len() > LIMIT {
            return Err("Decision exceeds 256 KiB.".into());
        }
        output.write_all(&wire)?;
        output.write_all(b"\n")?;
        output.flush()?;
        Ok(status)
    };

    emit(
        Outcome::Pending("Waiting for the local operator.".into()),
        clock()?,
    )?;
    let decision = oasi_core::parse_json(&line(&mut input)?)?;
    if decision == json!({"action":"deny"}) {
        emit(Outcome::Denied("Operator declined.".into()), clock()?)?;
        return Ok(());
    }
    let approved_at = clock()?;
    let lifetime = approval(&request.integration.method, &decision, approved_at)?;
    emit(Outcome::Approved, approved_at)?;
    emit(Outcome::Provisioning, clock()?)?;

    let Ok(mut report) = oasi_core::parse_json(&line(&mut input)?) else {
        emit(
            Outcome::Failed("Invalid provider observation.".into()),
            clock()?,
        )?;
        return Ok(());
    };
    if report == json!({"action":"fail"}) {
        emit(
            Outcome::Failed("The host could not verify access.".into()),
            clock()?,
        )?;
        return Ok(());
    }
    // The operator's approval is a ceiling. For a provisioning plan the host
    // must independently observe the actual expiry alongside the permissions.
    // Where the approved plan leaves expiry to the host, nothing at the service
    // ends the access in time, so the ceiling itself ends its use.
    let placed = Enforcement::of(&request.integration.method);
    let lifetime = match lifetime {
        Lifetime::Until(ceiling) if report["action"] == "verify" => {
            let hosted = placed.expiry == Enforcer::Host;
            let stated = report
                .as_object_mut()
                .and_then(|fields| fields.remove("expires_at"));
            let actual = match stated {
                Some(Value::Null) if hosted => Some(ceiling),
                Some(value) => value
                    .as_u64()
                    .map(|end| if hosted { end.min(ceiling) } else { end })
                    .filter(|&end| end <= ceiling),
                None => None,
            };
            let Some(end) = actual else {
                emit(
                    Outcome::Failed("Missing or excessive provider expiry.".into()),
                    clock()?,
                )?;
                return Ok(());
            };
            Lifetime::Until(end)
        }
        other => other,
    };
    // Where the service shows no effective access, the trusted host reports
    // whether every approved probe passed. The request never supplies this.
    let verification = if placed.verification == Enforcer::Host && report.get("tested").is_some() {
        report["tested"]
            .as_bool()
            .filter(|passed| report == json!({"action":"verify","tested":passed}))
            .map(Outcome::Tested)
    } else {
        serde_json::from_value::<Vec<Permission>>(report["permissions"].clone())
            .ok()
            .filter(|rights| report == json!({"action":"verify","permissions":rights}))
            .map(Outcome::Verified)
    };
    let Some(verification) = verification else {
        emit(
            Outcome::Failed("Invalid effective permissions.".into()),
            clock()?,
        )?;
        return Ok(());
    };
    // Recheck the fixed deadline at both transitions. A slow installation or
    // a delay delivering verification cannot extend the approved access.
    let mut release = |outcome, at| {
        if matches!(lifetime, Lifetime::Until(end) if end <= at) {
            emit(Outcome::Failed("Provider access expired.".into()), at)
        } else {
            emit(outcome, at)
        }
    };
    if release(verification, clock()?)? == Status::Verified {
        let mut bytes = [0; 16];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .is_err()
        {
            release(
                Outcome::Failed("Unable to issue a local handle.".into()),
                clock()?,
            )?;
            return Ok(());
        }
        let at = clock()?;
        release(
            Outcome::Grant(Grant {
                handle: format!("{:032x}", u128::from_be_bytes(bytes)),
                permissions: request.integration.method.requires.clone(),
                expires_at: match lifetime {
                    Lifetime::Seconds(ttl) => at + ttl,
                    Lifetime::Until(end) => end,
                },
            }),
            at,
        )?;
    }
    Ok(())
}

fn run(
    authority: &str,
    provisioner: &str,
    input: impl BufRead,
    output: impl Write,
    clock: impl Fn() -> Check<u64>,
) -> Check<()> {
    run_with_binding(authority, provisioner, None, input, output, clock)
}

fn main() -> Check<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--validate"] {
        if validate(io::stdin().lock()).is_err() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if args == ["--validate-trust"] {
        let mut input = io::stdin().lock();
        trust::parse(&line(&mut input)?)?;
        if !input.fill_buf()?.is_empty() {
            return Err("Expected a single trust record.".into());
        }
        return Ok(());
    }
    if let [
        mode,
        authority,
        provisioner,
        issuer,
        namespace,
        actor,
        subject,
        release,
    ] = args.as_slice()
        && matches!(mode.as_str(), "--resolve" | "--admitted")
    {
        let identity = Identity {
            issuer: issuer.clone(),
            namespace: namespace.clone(),
            actor: actor.clone(),
            subject: subject.clone(),
            release: release.clone(),
        };
        let mut input = io::stdin().lock();
        let b = binding(authority, provisioner, identity, &mut input)?;
        if mode == "--resolve" {
            let request = read_request(&mut input)?;
            if request.integration.method.profile != PROVISIONING_PLAN
                || !input.fill_buf()?.is_empty()
            {
                return Err("Expected a single provisioning plan.".into());
            }
            b.session
                .resolve(&request, &b.identity, &b.account, now()?)?;
            return Ok(());
        }
        return run_with_binding(
            authority,
            provisioner,
            Some(b),
            input,
            io::stdout().lock(),
            now,
        );
    }
    let [authority, provisioner] = args.as_slice() else {
        return Err("Expected a validated host command.".into());
    };
    run(
        authority,
        provisioner,
        io::stdin().lock(),
        io::stdout().lock(),
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::*;
    use oasi_core::Decision;

    const AUTHORITY: &str = "urn:oasi:authority:alessandro";
    const PROVISIONER: &str = "urn:oasi:provisioner:local";

    fn request() -> Value {
        serde_json::from_str(include_str!("../../../conformance/request.json")).unwrap()
    }

    fn exchange(actions: &[Value]) -> Vec<Decision> {
        exchange_for(&request(), actions)
    }

    fn exchange_for(proposal: &Value, actions: &[Value]) -> Vec<Decision> {
        exchange_at(proposal, actions, now)
    }

    fn exchange_at(
        proposal: &Value,
        actions: &[Value],
        clock: impl Fn() -> Check<u64>,
    ) -> Vec<Decision> {
        let mut input = format!("{proposal}\n");
        for action in actions {
            input.push_str(&format!("{action}\n"));
        }
        let mut output = Vec::new();
        run(AUTHORITY, PROVISIONER, input.as_bytes(), &mut output, clock).unwrap();
        output
            .split_inclusive(|b| *b == b'\n')
            .map(|line| {
                let Message::Decision(d) = oasi_core::parse(line).unwrap() else {
                    panic!()
                };
                assert_eq!(d.authority, AUTHORITY);
                assert_eq!(d.subject.as_deref(), proposal["subject"].as_str());
                assert_eq!(
                    d.provisioner.as_deref(),
                    d.status.requires_provisioner().then_some(PROVISIONER)
                );
                d
            })
            .collect()
    }

    #[test]
    fn only_a_matching_report_grants_access() {
        let permissions = request()["integration"]["method"]["requires"].clone();
        let start = now().unwrap();
        let decisions = exchange(&[
            json!({"action":"approve"}),
            json!({"action":"verify","permissions":permissions}),
        ]);
        assert_eq!(
            decisions.iter().map(|d| d.status).collect::<Vec<_>>(),
            [Pending, Approved, Provisioning, Verified, Granted]
        );
        let grant = decisions.last().unwrap().grant.as_ref().unwrap();
        assert_eq!(json!(grant.permissions), permissions);
        assert!((start + 60..=now().unwrap() + 60).contains(&grant.expires_at));
    }

    #[test]
    fn a_lossy_observation_fails_instead_of_granting() {
        let mut proposal = request();
        let rights = &mut proposal["integration"]["method"]["requires"];
        rights[0]["constraints"] = json!({"limit":1.0});
        let report = json!({"action":"verify","permissions":rights})
            .to_string()
            .replace("1.0", "1.0000000000000001");
        let input = format!("{proposal}\n{{\"action\":\"approve\"}}\n{report}\n");
        let mut output = Vec::new();
        run(AUTHORITY, PROVISIONER, input.as_bytes(), &mut output, now).unwrap();
        let statuses: Vec<_> = output
            .split_inclusive(|b| *b == b'\n')
            .map(|line| {
                let Message::Decision(d) = oasi_core::parse(line).unwrap() else {
                    panic!()
                };
                d.status
            })
            .collect();
        assert_eq!(statuses, [Pending, Approved, Provisioning, Failed]);
    }

    fn recurring() -> Value {
        let mut proposal = request();
        let method = &mut proposal["integration"]["method"];
        method["profile"] = json!(RECURRING);
        method.as_object_mut().unwrap().remove("authentication");
        method["parameters"] = json!({"interval_seconds":1});
        proposal
    }

    #[test]
    fn recurring_lifetime_comes_from_the_operator() {
        let proposal = recurring();
        let permissions = &proposal["integration"]["method"]["requires"];
        for ttl in [2_u64, 86400] {
            let start = now().unwrap();
            let decisions = exchange_for(
                &proposal,
                &[
                    json!({"action":"approve","ttl_seconds":ttl}),
                    json!({"action":"verify","permissions":permissions}),
                ],
            );
            let grant = decisions.last().unwrap().grant.as_ref().unwrap();
            assert!((start + ttl..=now().unwrap() + ttl).contains(&grant.expires_at));
        }
    }

    fn rejected_before_approval(proposal: &Value, decision: Value) {
        let input = format!("{proposal}\n{decision}\n");
        let mut output = Vec::new();
        assert!(run(AUTHORITY, PROVISIONER, input.as_bytes(), &mut output, now).is_err());
        let Message::Decision(only) = oasi_core::parse(&output).unwrap() else {
            panic!()
        };
        assert_eq!(only.status, Pending);
    }

    #[test]
    fn only_recurring_approval_accepts_an_explicit_bounded_integer_lifetime() {
        let approval = json!({"action":"approve","ttl_seconds":5});
        rejected_before_approval(&request(), approval.clone());
        let mut proposal = recurring();
        rejected_before_approval(&proposal, json!({"action":"approve"}));
        for ttl in [
            json!(null),
            json!(false),
            json!("5"),
            json!(5.0),
            json!(-1),
            json!(1),
            json!(86401),
        ] {
            rejected_before_approval(&proposal, json!({"action":"approve","ttl_seconds":ttl}));
        }
        for interval in [
            json!(null),
            json!(true),
            json!("1"),
            json!(1.0),
            json!(-1),
            json!(0),
            json!(5),
            json!(6),
        ] {
            proposal["integration"]["method"]["parameters"]["interval_seconds"] = interval;
            rejected_before_approval(&proposal, approval.clone());
        }
        proposal["integration"]["method"]["parameters"] = json!({});
        rejected_before_approval(&proposal, approval);
        rejected_before_approval(
            &recurring(),
            json!({"action":"approve","ttl_seconds":5,"extra":1}),
        );
        rejected_before_approval(&request(), json!({"action":"approve","extra":1}));
    }

    fn plan(phase: Phase, ttl: u64) -> Value {
        let fixture = match phase {
            Phase::Build => include_str!("../../../conformance/plan-build.json"),
            Phase::Use => include_str!("../../../conformance/plan-use.json"),
        };
        let mut proposal: Value = serde_json::from_str(fixture).unwrap();
        proposal["integration"]["method"]["parameters"]["ttl_seconds"] = json!(ttl);
        proposal
    }

    #[test]
    fn plan_grant_uses_the_observed_expiry_within_the_approval() {
        for (phase, ttl, approved, actual) in [
            (Phase::Build, 1, 1001, 1001),
            (Phase::Build, 900, 1900, 1800),
            (Phase::Use, 100, 1030, 1010),
            (Phase::Use, 86400, 87400, 87400),
        ] {
            let proposal = plan(phase, ttl);
            let permissions = &proposal["integration"]["method"]["requires"];
            let decisions = exchange_at(
                &proposal,
                &[
                    json!({"action":"approve","expires_at":approved}),
                    json!({"action":"verify","permissions":permissions,"expires_at":actual}),
                ],
                || Ok(1000),
            );
            let grant = decisions.last().unwrap().grant.as_ref().unwrap();
            assert_eq!(grant.expires_at, actual);
        }
    }

    #[test]
    fn missing_invalid_or_excessive_native_expiry_fails_before_verification() {
        let proposal = plan(Phase::Use, 60);
        let permissions = &proposal["integration"]["method"]["requires"];
        for expiry in [
            None,
            Some(json!(null)),
            Some(json!(true)),
            Some(json!("1020")),
            Some(json!(1020.0)),
            Some(json!(-1)),
            Some(json!(999)),
            Some(json!(1000)),
            Some(json!(1031)),
        ] {
            let mut verify = json!({"action":"verify","permissions":permissions});
            if let Some(value) = expiry {
                verify["expires_at"] = value;
            }
            let decisions = exchange_at(
                &proposal,
                &[json!({"action":"approve","expires_at":1030}), verify],
                || Ok(1000),
            );
            assert_eq!(
                decisions.iter().map(|d| d.status).collect::<Vec<_>>(),
                [Pending, Approved, Provisioning, Failed]
            );
            assert!(decisions.iter().all(|d| d.grant.is_none()));
        }
    }

    fn hosted(expiry: &str, verification: &str) -> Value {
        let mut proposal: Value =
            serde_json::from_str(include_str!("../../../conformance/plan-host-enforced.json"))
                .unwrap();
        let parameters = &mut proposal["integration"]["method"]["parameters"];
        parameters["ttl_seconds"] = json!(60);
        parameters["enforcement"] =
            json!({"expiry": expiry, "verification": verification, "removal": "host"});
        proposal
    }

    fn statuses(proposal: &Value, report: Value) -> (Vec<Status>, Option<Grant>) {
        let decisions = exchange_at(
            proposal,
            &[json!({"action":"approve","expires_at":1030}), report],
            || Ok(1000),
        );
        let grant = decisions.last().and_then(|d| d.grant.clone());
        (decisions.iter().map(|d| d.status).collect(), grant)
    }

    #[test]
    fn a_plan_that_leaves_expiry_to_the_host_ends_at_the_approved_deadline() {
        let proposal = hosted("host", "host");
        let rights = proposal["integration"]["method"]["requires"].clone();
        let granted = vec![Pending, Approved, Provisioning, Verified, Granted];
        let failed = vec![Pending, Approved, Provisioning, Failed];
        // The service keeps the credential forever or beyond the approval.
        for (stated, end) in [
            (json!(null), 1030),
            (json!(5000), 1030),
            (json!(1010), 1010),
        ] {
            for evidence in [json!({"tested":true}), json!({"permissions":rights})] {
                let mut report = evidence;
                report["action"] = json!("verify");
                report["expires_at"] = stated.clone();
                let (seen, grant) = statuses(&proposal, report);
                assert_eq!(seen, granted);
                assert_eq!(grant.unwrap().expires_at, end);
            }
        }
        for report in [
            json!({"action":"verify","tested":false,"expires_at":null}),
            json!({"action":"verify","tested":"yes","expires_at":null}),
            json!({"action":"verify","tested":true,"permissions":rights,"expires_at":null}),
            json!({"action":"verify","tested":true,"extra":1,"expires_at":null}),
            json!({"action":"verify","expires_at":null}),
            json!({"action":"verify","tested":true}),
            json!({"action":"verify","tested":true,"expires_at":"never"}),
            json!({"action":"verify","tested":true,"expires_at":999}),
        ] {
            let (seen, grant) = statuses(&proposal, report);
            assert_eq!(seen, failed);
            assert!(grant.is_none());
        }
    }

    #[test]
    fn each_guarantee_left_with_the_service_keeps_its_strict_rule() {
        let failed = vec![Pending, Approved, Provisioning, Failed];
        // Expiry stays with the service. A probe says nothing about it.
        let proposal = hosted("service", "host");
        for stated in [json!(null), json!(1031)] {
            let report = json!({"action":"verify","tested":true,"expires_at":stated});
            assert_eq!(statuses(&proposal, report).0, failed);
        }
        let report = json!({"action":"verify","tested":true,"expires_at":1020});
        assert_eq!(statuses(&proposal, report).1.unwrap().expires_at, 1020);
        // The service shows effective access. A probe cannot replace it.
        let proposal = hosted("host", "service");
        let report = json!({"action":"verify","tested":true,"expires_at":null});
        assert_eq!(statuses(&proposal, report).0, failed);
        // Without a declaration nothing changes.
        let proposal = plan(Phase::Use, 60);
        let rights = proposal["integration"]["method"]["requires"].clone();
        for report in [
            json!({"action":"verify","tested":true,"expires_at":1020}),
            json!({"action":"verify","permissions":rights,"expires_at":null}),
        ] {
            assert_eq!(statuses(&proposal, report).0, failed);
        }
    }

    #[test]
    fn expiry_before_verification_or_grant_ends_in_failure() {
        use std::cell::Cell;
        let proposal = plan(Phase::Use, 10);
        let permissions = &proposal["integration"]["method"]["requires"];
        for (end, expected) in [
            (1003, vec![Pending, Approved, Provisioning, Failed]),
            (
                1004,
                vec![Pending, Approved, Provisioning, Verified, Failed],
            ),
        ] {
            // Advance one second per transition, starting with pending at 1000.
            let time = Cell::new(1000);
            let decisions = exchange_at(
                &proposal,
                &[
                    json!({"action":"approve","expires_at":1010}),
                    json!({"action":"verify","permissions":permissions,"expires_at":end}),
                ],
                || Ok(time.replace(time.get() + 1)),
            );
            assert_eq!(
                decisions.iter().map(|d| d.status).collect::<Vec<_>>(),
                expected
            );
            assert!(decisions.iter().all(|d| d.grant.is_none()));
        }
    }

    #[test]
    fn reject_retired_profile_or_excessive_plan_lifetime_before_any_decision() {
        let mut old = plan(Phase::Use, 60);
        old["integration"]["method"]["profile"] = json!(RETIRED_PROVIDER);
        for proposal in [old, plan(Phase::Build, 901), plan(Phase::Use, 86401)] {
            let input = format!("{proposal}\n");
            assert!(oasi_core::parse(input.as_bytes()).is_ok());
            assert!(validate(input.as_bytes()).is_err());
            let mut output = Vec::new();
            assert!(run(AUTHORITY, PROVISIONER, input.as_bytes(), &mut output, now).is_err());
            assert!(output.is_empty());
        }
    }

    #[test]
    fn reject_invalid_plan_approvals() {
        let at = now().unwrap();
        let approve = json!({"action":"approve","expires_at":at + 30});
        rejected_before_approval(&request(), approve.clone());
        rejected_before_approval(&recurring(), approve.clone());
        let proposal = plan(Phase::Use, 60);
        for end in [
            json!(null),
            json!(true),
            json!("1000"),
            json!(at as f64 + 30.0),
            json!(at),
            json!(at + 120),
        ] {
            rejected_before_approval(&proposal, json!({"action":"approve","expires_at":end}));
        }
        rejected_before_approval(&proposal, json!({"action":"approve"}));
        rejected_before_approval(
            &proposal,
            json!({"action":"approve","expires_at":at + 30,"extra":1}),
        );
    }

    #[test]
    fn negative_decisions_end_the_exchange() {
        let ds = exchange(&[json!({"action":"deny"})]);
        assert_eq!(
            ds.iter().map(|d| d.status).collect::<Vec<_>>(),
            [Pending, Denied]
        );
        for report in [
            json!({"action":"fail"}),
            json!({"action":"verify"}),
            json!({"action":"verify","permissions":{}}),
            json!({"action":"verify","permissions":[]}),
            json!({"action":"verify","permissions":[{"resource":"urn:sample"}]}),
            json!({"action":"verify","permissions":[],"extra":true}),
        ] {
            let ds = exchange(&[json!({"action":"approve"}), report]);
            assert_eq!(
                ds.iter().map(|d| d.status).collect::<Vec<_>>(),
                [Pending, Approved, Provisioning, Failed]
            );
        }
    }

    #[test]
    fn validation_accepts_only_one_complete_request_line() {
        let valid = format!("{}\n", request());
        let decision: Value =
            serde_json::from_str(include_str!("../../../conformance/approved.json")).unwrap();
        validate(valid.as_bytes()).unwrap();
        for invalid in [
            request().to_string(),
            valid.repeat(2),
            valid.replacen('{', r#"{"id":"other","#, 1),
            format!("{}{}\n", request(), " ".repeat(LIMIT)),
            format!("{decision}\n"),
        ] {
            assert!(validate(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn invalid_or_truncated_inputs_never_grant() {
        for input in [
            format!(
                "{}\n",
                request().to_string().replacen('{', r#"{"id":"other","#, 1)
            ),
            format!("{}{}\n", request(), " ".repeat(LIMIT)),
            format!("{}\n", request()),
            format!(
                "{}\n{}\n",
                request(),
                json!({"action":"verify","permissions":[]})
            ),
            format!("{}\n{}\n", request(), json!({"action":"approve"})),
        ] {
            let mut output = Vec::new();
            assert!(run(AUTHORITY, PROVISIONER, input.as_bytes(), &mut output, now).is_err());
            assert!(!String::from_utf8(output).unwrap().contains("granted"));
        }
    }
}

#[cfg(test)]
#[path = "../../../conformance/interop/baseline.rs"]
mod baseline;
