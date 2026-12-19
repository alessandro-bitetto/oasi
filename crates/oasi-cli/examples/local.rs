//! Single-use local host. The planner supplies only an untrusted JSON document.
//! One trusted operator, terminal and process per exchange. No persistent grants.
use oasi_client::Exchange;
use oasi_core::{Capability, Grant, Message, Method, Permission, Phase, Request, Service, Version};
use oasi_server::{Outcome, Session};
use serde_json::{Value, json};
use std::io::{self, IsTerminal, Read};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const OPERATOR: &str = "urn:oasi:local:operator";
const HOST: &str = "urn:oasi:local:host";
type Check<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Readout {
    Challenge,
    Battery,
    Cpus,
    Os,
}
use Readout::*;
const READS: [Readout; 4] = [Challenge, Battery, Cpus, Os];

impl Readout {
    fn field(self) -> &'static str {
        match self {
            Challenge => "challenge",
            Battery => "battery_percent",
            Cpus => "logical_cpus",
            Os => "macos_version",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Challenge => "Generate and return a fresh random challenge (16 bytes in hex).",
            Battery => "Read the current internal battery charge percentage.",
            Cpus => "Read the number of logical CPU cores.",
            Os => "Read the installed macOS product version.",
        }
    }

    fn permission(self) -> Permission {
        Permission {
            resource: format!("urn:oasi:local:{}", self.field()),
            action: "read".into(),
            constraints: Some([("max_uses".into(), json!(1))].into_iter().collect()),
        }
    }

    fn capability(self) -> Capability {
        Capability {
            id: self.field().into(),
            description: self.description().into(),
            methods: vec![Method {
                profile: "urn:oasi:example:local-scalar:v1".into(),
                authentication: None,
                parameters: [("field".into(), json!(self.field()))]
                    .into_iter()
                    .collect(),
                requires: vec![self.permission()],
            }],
        }
    }

    // No model-supplied executable, path, argument, or expression.
    fn read(self) -> Check<Value> {
        let value = match self {
            Challenge => {
                let mut bytes = [0; 16];
                std::fs::File::open("/dev/urandom")
                    .and_then(|mut f| f.read_exact(&mut bytes))
                    .map_err(|_| "Random source unavailable.")?;
                json!(format!("{:032x}", u128::from_be_bytes(bytes)))
            }
            Battery => json!(
                battery(&output("/usr/bin/pmset", &["-g", "batt"])?)
                    .ok_or("Internal battery unavailable.")?
            ),
            Cpus => json!(
                output("/usr/sbin/sysctl", &["-n", "hw.logicalcpu"])?
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| "Invalid CPU count.")?
            ),
            Os => {
                let version = output("/usr/bin/sw_vers", &["-productVersion"])?;
                let version = version.trim();
                if version.is_empty() || !version.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
                    return Err("Invalid macOS version.".into());
                }
                json!(version)
            }
        };
        Ok(json!({(self.field()): value}))
    }
}

fn output(path: &str, args: &[&str]) -> Check<String> {
    let result = Command::new(path)
        .args(args)
        .env_clear()
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err("Local read failed.".into());
    }
    String::from_utf8(result.stdout).map_err(|_| "Invalid local response.".into())
}

fn battery(text: &str) -> Option<u8> {
    let line = text.lines().find(|line| line.contains("InternalBattery"))?;
    let token = line.split_once('%')?.0.split_whitespace().last()?;
    token.parse().ok().filter(|v| *v <= 100)
}

fn service() -> Service {
    Service {
        version: Version::Draft01,
        service: "urn:oasi:local:mac".into(),
        access_endpoint: None,
        capabilities: READS.map(Readout::capability).into(),
        extensions: Default::default(),
        critical: vec![],
    }
}

fn proposal(id: &str, goal: &str, raw: &[u8]) -> Check<(Request, Readout)> {
    let Message::Request(r) = oasi_core::parse(raw)? else {
        return Err("Expected an OASI request.".into());
    };
    service().matches_native(&r)?;
    if r.id != id
        || r.goal != goal
        || r.revision != 1
        || r.phase != Phase::Use
        || r.integration.evidence != ["local.json"]
        || !r.integration.files.is_empty()
        || !r.extensions.is_empty()
        || goal.chars().chain(id.chars()).any(char::is_control)
    {
        return Err("Request differs from the original goal or local session.".into());
    }
    let read = READS
        .into_iter()
        .find(|op| op.field() == r.integration.capability)
        .ok_or("Unknown local read.")?;
    Ok((r, read))
}

fn now() -> Check<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| e.to_string())
}

fn exchange(
    request: &Request,
    read: Readout,
    approve: impl FnOnce() -> bool,
    execute: impl FnOnce(Readout) -> Check<Value>,
    mut emit: impl FnMut(Message),
) -> Check<Option<Value>> {
    let mut server = Session::default();
    let mut client = Exchange::new(request.clone(), OPERATOR.into(), HOST.into())?;
    let mut record = |outcome| -> Check<Option<Grant>> {
        let d = server.decide(request, OPERATOR, HOST, |_| outcome)?;
        let grant = client.receive(&d, now()?)?.cloned();
        emit(Message::Decision(d));
        Ok(grant)
    };
    record(Outcome::Pending("Waiting for the local operator.".into()))?;
    if !approve() {
        record(Outcome::Denied("Operator declined.".into()))?;
        return Ok(None);
    }
    record(Outcome::Approved)?;
    record(Outcome::Provisioning)?;
    // Bind exactly one enum variant to one consuming call. Derive its scope
    // from the installed operation, never from the planner's permission list.
    let scope = vec![read.permission()];
    if scope != request.integration.method.requires {
        record(Outcome::Failed(
            "Installed operation differs from request.".into(),
        ))?;
        return Err("Scope mismatch.".into());
    }
    let resolve = move || execute(read);
    record(Outcome::Verified(scope.clone()))?;
    let handle = format!("local-{}", request.id);
    let grant = record(Outcome::Grant(Grant {
        handle: handle.clone(),
        permissions: scope,
        expires_at: now()? + 60,
    }))?
    .ok_or("No grant.")?;
    if grant.handle != handle
        || now()? >= grant.expires_at
        || grant.permissions != [read.permission()]
    {
        return Err("Unusable grant.".into());
    }
    resolve().map(Some)
}

fn run() -> Check<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--service"] {
        println!("{}", json!(Message::Service(service())));
        return Ok(());
    }
    let [flag, id, goal, path] = &args[..] else {
        return Err("Use --service or --check-request ID GOAL FILE".into());
    };
    if flag != "--check-request" || !io::stdin().is_terminal() {
        return Err("Run --check-request from an interactive terminal.".into());
    }
    let mut bytes = vec![];
    std::fs::File::open(path)
        .and_then(|f| f.take(262145).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    let (request, read) = proposal(id, goal, &bytes)?;
    eprintln!(
        "Validated request\n{:#}",
        json!(Message::Request(request.clone()))
    );
    let result = exchange(
        &request,
        read,
        || {
            eprintln!(
                "\n{}\nOne use only. Type APPROVE to allow, or press Return to deny.",
                read.description()
            );
            let mut line = String::new();
            io::stdin().read_line(&mut line).is_ok() && line.trim() == "APPROVE"
        },
        Readout::read,
        |message| eprintln!("{}", json!(message)),
    )?;
    match result {
        Some(value) => println!("{value}"),
        None => eprintln!("Denied. No read performed."),
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Err(e) = run() {
        eprintln!("Stopped — {e:?}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use oasi_client::Intent;

    fn sample() -> Value {
        let r = Intent {
            id: "trial".into(),
            revision: 1,
            goal: "Give me a challenge".into(),
            phase: Phase::Use,
            capability: Challenge.field().into(),
        }
        .native(
            &service(),
            Challenge.capability().methods.remove(0),
            vec!["local.json".into()],
            vec![],
        )
        .unwrap();
        json!(Message::Request(r))
    }

    fn validate(v: Value) -> Check<(Request, Readout)> {
        proposal(
            "trial",
            "Give me a challenge",
            &serde_json::to_vec(&v).unwrap(),
        )
    }

    #[test]
    fn reject_changed_scope_or_session_before_prompt() {
        for (path, changed) in [
            (
                "/integration/method/requires/0/constraints/max_uses",
                json!(2),
            ),
            (
                "/integration/method/parameters/field",
                json!("logical_cpus"),
            ),
            ("/integration/capability", json!("battery_percent")),
            ("/integration/files", json!(["extra.txt"])),
            ("/goal", json!("something else")),
            ("/phase", json!("build")),
            ("/id", json!("other")),
            ("/revision", json!(2)),
        ] {
            let mut input = sample();
            *input.pointer_mut(path).unwrap() = changed;
            assert!(validate(input).is_err(), "{path}");
        }
    }

    #[test]
    fn only_a_grant_releases_the_challenge() {
        use oasi_core::Status::*;
        use std::cell::RefCell;
        let (r, read) = validate(sample()).unwrap();
        for (approved, installed, expected) in [
            (false, read, vec![Pending, Denied]),
            (true, Battery, vec![Pending, Approved, Provisioning, Failed]),
            (
                true,
                read,
                vec![Pending, Approved, Provisioning, Verified, Granted],
            ),
        ] {
            let states = RefCell::new(Vec::new());
            let result = exchange(
                &r,
                installed,
                || approved,
                |op| {
                    assert_eq!(states.borrow().last(), Some(&Granted));
                    assert_eq!(op, Challenge);
                    op.read()
                },
                |message| {
                    let wire = serde_json::to_vec(&message).unwrap();
                    let Message::Decision(d) = oasi_core::parse(&wire).unwrap() else {
                        panic!()
                    };
                    states.borrow_mut().push(d.status);
                },
            );
            assert_eq!(states.into_inner(), expected);
            match expected.last().unwrap() {
                Granted => {
                    let v = result.unwrap().unwrap();
                    assert_eq!(v.as_object().unwrap().len(), 1);
                    let s = v["challenge"].as_str().unwrap();
                    assert_eq!(s.len(), 32);
                    assert!(s.bytes().all(|c| c.is_ascii_hexdigit()));
                }
                Denied => assert_eq!(result.unwrap(), None),
                Failed => assert!(result.is_err()),
                _ => panic!(),
            }
        }
    }

    #[test]
    fn project_only_a_valid_battery_percentage() {
        assert_eq!(
            battery(
                "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=123)\t84%; discharging;"
            ),
            Some(84)
        );
        assert_eq!(battery("No battery"), None);
        assert_eq!(battery("-InternalBattery-0 105%;"), None);
    }
}
