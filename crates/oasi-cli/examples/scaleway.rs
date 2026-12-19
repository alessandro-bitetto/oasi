//! One local operator acts as both Authority and Provisioner. The approved
//! plan permits a trusted operator probe. Only the resulting one-field
//! snapshot can be released to the consumer, after the complete exchange.
use oasi_client::{Exchange, Intent};
use oasi_core::{ApiKeyHeader, Authentication, Grant, Message, Method, Permission, Phase, Request};
use oasi_server::{Outcome, Session};
use serde_json::{Value, json};
use std::io::{self, IsTerminal};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const OPERATOR: &str = "urn:example:local-operator";
const SERVICE: &str = "https://api.scaleway.com";
const PROBE: &str = include_str!("../../../examples/scaleway/status.py");
const HELP: &str = "Usage: scaleway <region> <project-uuid> <instance-uuid>
Read examples/scaleway/README.md first. Only the operator's confirmed probe contacts Scaleway.";
type Check<T> = Result<T, &'static str>;

struct Target<'a> {
    region: &'a str,
    project: &'a str,
    instance: &'a str,
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}

impl Target<'_> {
    fn path(&self) -> String {
        format!(
            "/rdb/v1/regions/{}/instances/{}",
            self.region, self.instance
        )
    }

    fn snapshot_permission(&self) -> Permission {
        Permission {
            resource: format!("{SERVICE}{}", self.path()),
            action: "read".into(),
            constraints: Some(serde_json::Map::from_iter([
                ("field".into(), json!("status")),
                ("max_uses".into(), json!(1)),
                ("project".into(), json!(self.project)),
            ])),
        }
    }

    fn request(&self) -> Check<Request> {
        if !matches!(self.region, "fr-par" | "nl-ams" | "pl-waw")
            || !uuid(self.project)
            || !uuid(self.instance)
        {
            return Err(HELP);
        }
        let method = Method {
            profile: "urn:oasi:example:status-snapshot:v1".into(),
            authentication: Some(Authentication::HttpApiKey {
                header: ApiKeyHeader::XAuthToken,
            }),
            parameters: serde_json::Map::from_iter([
                ("path".into(), json!(self.path())),
                ("project".into(), json!(self.project)),
            ]),
            requires: vec![self.snapshot_permission()],
        };
        let intent = Intent {
            id: format!("snapshot-{}", clock()?.as_nanos()),
            revision: 1,
            phase: Phase::Use,
            capability: "database.status.snapshot".into(),
            goal: "Release one operator-verified database status observation".into(),
        };
        let docs = "https://www.scaleway.com/en/developers/api/managed-database-postgre-mysql/database-instances";
        intent.inferred(SERVICE.into(), method, vec![docs.into()], vec![])
    }

    fn probe(&self) -> Check<String> {
        // Only this compiled-in operator tool sees the key. It verifies all
        // target identifiers and returns one allowlisted status on stdout.
        let out = Command::new("python3")
            .args([
                "-I",
                "-c",
                PROBE,
                "--region",
                self.region,
                "--project",
                self.project,
                "--instance",
                self.instance,
            ])
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()
            .map_err(|_| "Cannot run Python 3.")?;
        let status = std::str::from_utf8(&out.stdout)
            .map_err(|_| "Invalid probe response.")?
            .trim();
        if !out.status.success()
            || status.is_empty()
            || status.len() > 48
            || !status.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err("The operator probe failed.");
        }
        Ok(status.into())
    }
}

fn clock() -> Check<std::time::Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Invalid clock.")
}

fn exchange(
    target: &Target,
    confirm: impl FnOnce() -> bool,
    probe: impl FnOnce(&Target) -> Check<String>,
    mut emit: impl FnMut(Message),
) -> Check<Value> {
    let request = target.request()?;
    emit(Message::Request(request.clone()));
    let mut server = Session::default();
    let mut client = Exchange::new(request.clone(), OPERATOR.into(), OPERATOR.into())?;
    let mut record = |outcome| {
        let d = server.decide(&request, OPERATOR, OPERATOR, |_| outcome)?;
        let grant = client.receive(&d, clock()?.as_secs())?.cloned();
        emit(Message::Decision(d));
        Ok::<_, &'static str>(grant)
    };
    record(Outcome::Pending("Waiting for the local operator.".into()))?;
    if !confirm() {
        record(Outcome::Denied("Operator declined.".into()))?;
        return Err("No probe performed.");
    }
    record(Outcome::Approved)?;
    record(Outcome::Provisioning)?;
    let Ok(status) = probe(target) else {
        record(Outcome::Failed(
            "No verified status snapshot. Review the application and revoke the test key.".into(),
        ))?;
        return Err("No snapshot released.");
    };
    // This host can release only a bound value, never a provider key, callable
    // API or full response. Reconstruct the scope from the trusted target.
    let scope = vec![target.snapshot_permission()];
    record(Outcome::Verified(scope.clone()))?;
    let handle = format!("local-{}", request.id);
    let grant = record(Outcome::Grant(Grant {
        permissions: scope,
        handle: handle.clone(),
        expires_at: clock()?.as_secs() + 60,
    }))?
    .ok_or("Missing grant.")?;
    if grant.handle != handle || clock()?.as_secs() >= grant.expires_at {
        return Err("Invalid handle or expired grant.");
    }
    // Consume this in-memory snapshot once. No resolver survives the process.
    Ok(json!({"status":status}))
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{HELP}");
        return std::process::ExitCode::SUCCESS;
    }
    let [region, project, instance] = &args[..] else {
        eprintln!("{HELP}");
        return std::process::ExitCode::FAILURE;
    };
    if !io::stdin().is_terminal() {
        eprintln!("Run in an interactive terminal.");
        return std::process::ExitCode::FAILURE;
    }
    let target = Target {
        region,
        project,
        instance,
    };
    let result = exchange(
        &target,
        || {
            eprintln!(
                "As the authorized operator, approve one real Scaleway GET and release only the status? Type APPROVE to continue."
            );
            let mut line = String::new();
            io::stdin().read_line(&mut line).is_ok() && line.trim() == "APPROVE"
        },
        |t| t.probe(),
        |message| eprintln!("{}", json!(message)),
    );
    match result {
        Ok(value) => {
            println!("{value}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Target<'static> {
        Target {
            region: "fr-par",
            project: "11111111-1111-4111-8111-111111111111",
            instance: "22222222-2222-4222-8222-222222222222",
        }
    }

    #[test]
    fn only_a_confirmed_and_verified_snapshot_can_be_released() {
        for (consent, success, terminal) in [
            (false, false, "denied"),
            (true, false, "failed"),
            (true, true, "granted"),
        ] {
            let mut messages = vec![];
            let value = exchange(
                &fixture(),
                || consent,
                |_| {
                    assert!(consent);
                    if success {
                        Ok("ready".into())
                    } else {
                        Err("probe error")
                    }
                },
                |m| {
                    let wire = serde_json::to_vec(&m).unwrap();
                    assert_eq!(oasi_core::parse(&wire).unwrap(), m);
                    messages.push(json!(m))
                },
            );
            assert_eq!(
                messages[0]["integration"]["method"]["authentication"],
                json!({"method":"http.api_key","header":"X-Auth-Token"})
            );
            assert_eq!(messages.last().unwrap()["status"], terminal);
            assert!(!json!(messages).to_string().contains("ready"));
            assert_eq!(value.ok(), success.then(|| json!({"status":"ready"})));
        }
    }

    #[test]
    fn invalid_targets_never_prompt_or_contact_a_provider() {
        for t in [
            Target {
                region: "invalid",
                ..fixture()
            },
            Target {
                instance: "bad",
                ..fixture()
            },
            Target {
                project: "bad",
                ..fixture()
            },
        ] {
            assert!(exchange(&t, || panic!(), |_| panic!(), |_| panic!()).is_err());
        }
    }
}
