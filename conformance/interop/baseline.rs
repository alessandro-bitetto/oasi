// Run in the broker test module with an injected clock.
use super::*;

const PLAN: &str = include_str!("../plan-use.json");
const MANDATE: &str = include_str!("../trust/mandate.json");
const ADMISSION: &[u8] = include_bytes!("../trust/admission.json");
const LOSSY: &str = "1.0000000000000001";

// Keep decimal inputs as raw tokens until the receiving implementation reads them.
fn limit(source: &str, value: &str) -> String {
    let permission = r#"{"resource": "urn:example:resource", "action": "right"}"#;
    assert_eq!(source.matches(permission).count(), 1);
    let prefix = permission.strip_suffix('}').unwrap();
    source.replace(
        permission,
        &format!(r#"{prefix}, "constraints": {{"limit": {value}}}}}"#),
    )
}

fn enrolled(request: &str, ceiling: &str) -> Check<(Request, Identity, TrustSession)> {
    let Message::Request(r) = oasi_core::parse(limit(PLAN, request).as_bytes())? else {
        panic!()
    };
    let Record::Mandate(m) = trust::parse(limit(MANDATE, ceiling).as_bytes())? else {
        panic!()
    };
    let Record::Admission(a) = trust::parse(ADMISSION)? else {
        panic!()
    };
    let who = Identity {
        issuer: a.issuer.clone(),
        namespace: a.namespace.clone(),
        actor: a.actor.clone(),
        subject: a.subject.clone(),
        release: "snapshot".into(),
    };
    let mut host = TrustSession::default();
    host.register(m)?;
    host.admit(a)?;
    host.resolve(&r, &who, "a", 100)?;
    Ok((r, who, host))
}

fn lifetime(receipt: u64, expiry: u64) -> Check<String> {
    let (r, who, mut host) = enrolled("1.0", "1.0")?;
    let rights = r.integration.method.requires.clone();
    let mut client = Exchange::new(
        r.clone(),
        "urn:example:authority".into(),
        "urn:example:provisioner".into(),
    )?;
    for (time, delivered, step) in [
        (100, receipt, Outcome::Approved),
        (120, 120, Outcome::Approved),
        (125, 125, Outcome::Provisioning),
    ] {
        let d = host.decide(&r, &who, "a", time, |_, _| step)?;
        client.receive(&d, delivered)?;
    }
    let mut d = host.decide(&r, &who, "a", 130, |_, _| Outcome::Verified(rights.clone()))?;
    client.receive(&d, 130)?;
    // Inject the same candidate into both checks, even when the host refuses issuance.
    let g = Grant {
        permissions: rights,
        expires_at: expiry,
        handle: "fixture".into(),
    };
    d.status = Status::Granted;
    d.grant = Some(g.clone());
    let candidate = client.receive(&d, 131).is_ok_and(|v| v.is_some());
    let issued = host
        .decide(&r, &who, "a", 131, |_, _| Outcome::Grant(g))
        .is_ok_and(|decision| decision.grant.is_some());
    d.grant.as_mut().unwrap().expires_at = 160;
    assert!(client.receive(&d, 132).is_err());
    let client = if candidate { "candidate" } else { "reject" };
    let host = if issued { "issue" } else { "block" };
    Ok(format!("{client} / {host}"))
}

fn observation(value: &str, native: u64) -> Check<String> {
    let (r, _, _) = enrolled("1.0", "1.0")?;
    let request = serde_json::to_string(&Message::Request(r))?;
    let mut input = format!("{request}\n");
    input.push_str("{\"action\":\"approve\",\"expires_at\":160}\n");
    let report = r#"{"action":"verify","permissions":[{"resource": "urn:example:resource", "action": "right"}],"expires_at":END}"#;
    input.push_str(&limit(report, value).replace("END", &native.to_string()));
    input.push('\n');
    let mut output = Vec::new();
    run(
        "urn:example:authority",
        "urn:example:provisioner",
        input.as_bytes(),
        &mut output,
        || Ok(100),
    )?;
    let line = output.split_inclusive(|b| *b == b'\n').last().unwrap();
    let Message::Decision(d) = oasi_core::parse(line)? else {
        panic!()
    };
    Ok(match d.grant {
        Some(g) => format!("grant {}", g.expires_at),
        None => format!("{:?}", d.status).to_lowercase(),
    })
}

#[test]
fn matrix() -> Check<()> {
    for (label, asked, ceiling) in [
        ("equal", "1.0", "1.0"),
        ("request", LOSSY, "1.0"),
        ("mandate", "1.0", "0.99999999999999999"),
    ] {
        println!(
            "\nCASE {label} {}",
            if enrolled(asked, ceiling).is_ok() {
                "match"
            } else {
                "reject"
            }
        );
    }
    for (receipt, expiry) in [(100, 160), (100, 161), (110, 161), (110, 170), (110, 171)] {
        println!("CASE t{receipt}-{expiry} {}", lifetime(receipt, expiry)?);
    }
    println!("CASE observation {}", observation(LOSSY, 160)?);
    println!("CASE shorter {}", observation("1.0", 145)?);
    println!("CASE longer {}", observation("1.0", 161)?);
    Ok(())
}
