//! Build one field read from local evidence. No URL in the input is fetched.
//! The planner can pick a candidate but cannot supply credentials, authority,
//! a new destination, code to run, or its own interpretation of scope.
use crate::Check;
use oasi_client::Intent;
use oasi_core::{Authentication, Method, Permission, Phase, Request, parse_json};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use url::Url;

const DATABASE: &str = include_str!("../../../examples/playground/scaleway.openapi.json");
const CALENDAR: &str = include_str!("../../../examples/calendar.openapi.json");

#[derive(Clone, Debug, Serialize)]
pub struct Read {
    pub choice: String,
    pub description: String,
    pub title: String,
    pub service: String,
    pub path: String,
    pub field: String,
    pub evidence: String,
    authentication: Authentication,
    #[serde(skip)]
    pub sample: Value,
}

impl Read {
    // The host exposes only this projection. An upstream API key may have a
    // broader IAM scope and must stay outside the generated integration.
    pub fn permission(&self) -> Permission {
        Permission {
            resource: format!("{}{}", self.service, self.path),
            action: "read".into(),
            constraints: Some(serde_json::Map::from_iter([(
                "field".into(),
                json!(self.field),
            )])),
        }
    }

    pub fn request(&self, id: String, goal: String, subject: &str) -> Check<Request> {
        let method = Method {
            profile: "urn:oasi:example:json-field:v1".into(),
            authentication: Some(self.authentication),
            parameters: serde_json::Map::from_iter([
                ("path".into(), json!(self.path)),
                ("field".into(), json!(self.field)),
                ("verb".into(), json!("GET")),
            ]),
            requires: vec![self.permission()],
        };
        Intent {
            id,
            revision: 1,
            goal,
            phase: Phase::Use,
            capability: self.choice.clone(),
        }
        .with_subject(subject)
        .inferred(
            self.service.clone(),
            method,
            vec![self.evidence.clone()],
            vec!["integration.json".into()],
        )
    }
}

fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

// A GET's security declaration overrides the document default, including
// an explicit empty array. Never pick between alternatives or merge schemes.
fn authentication(doc: &Value, op: &Value) -> Option<Authentication> {
    let security = op.get("security").unwrap_or(&doc["security"]);
    let [requirement] = security.as_array()?.as_slice() else {
        return None;
    };
    let mut schemes = requirement.as_object()?.iter();
    let (name, scopes) = schemes.next()?;
    if schemes.next().is_some() || name.trim().is_empty() || !scopes.as_array()?.is_empty() {
        return None;
    }
    let scheme = &doc["components"]["securitySchemes"][name];
    if scheme.get("$ref").is_some() {
        return None;
    }
    match scheme["type"].as_str()? {
        "http" if scheme["scheme"] == "bearer" => Some(Authentication::HttpBearer {}),
        "http" if scheme["scheme"] == "basic" => Some(Authentication::HttpBasic {}),
        "apiKey" if scheme["in"] == "header" && scheme["name"].is_string() => {
            Some(Authentication::HttpApiKey {
                header: serde_json::from_value(scheme["name"].clone()).ok()?,
            })
        }
        "mutualTLS" => Some(Authentication::TlsClientCertificate {}),
        _ => None,
    }
}

pub fn discover(extra: Option<&str>) -> Check<Vec<Read>> {
    let mut reads = Vec::new();
    let mut docs = vec![
        ("scaleway.openapi.json", DATABASE),
        ("calendar.openapi.json", CALENDAR),
    ];
    if let Some(raw) = extra {
        docs.push(("custom.openapi.json", raw));
    }
    for (evidence, raw) in docs {
        let doc = parse_json(raw.as_bytes()).map_err(|_| "invalid OpenAPI JSON")?;
        let title = doc["info"]["title"]
            .as_str()
            .ok_or("missing service title")?;
        let service = doc["servers"][0]["url"]
            .as_str()
            .ok_or("missing external origin")?;
        let origin = Url::parse(service).map_err(|_| "invalid origin")?;
        if !doc["servers"].as_array().is_some_and(|s| s.len() == 1)
            || origin.scheme() != "https"
            || service != origin.origin().ascii_serialization()
            || !doc["openapi"].as_str().is_some_and(|s| s.starts_with("3."))
        {
            return Err("expected OpenAPI 3 with a single HTTPS origin");
        }
        let start = reads.len();
        for (path, item) in doc["paths"].as_object().ok_or("missing paths")? {
            let op = &item["get"];
            let Some(id) = op["operationId"].as_str() else {
                continue;
            };
            if !name(id)
                || !path.starts_with('/')
                || !path[1..].split('/').all(name)
                || !op["servers"].is_null()
                || !item["servers"].is_null()
                || !op["requestBody"].is_null()
                || !op["parameters"].is_null()
                || !item["parameters"].is_null()
            {
                continue;
            }
            let body = &op["responses"]["200"]["content"]["application/json"];
            let Some(props) = body["schema"]["properties"].as_object() else {
                continue;
            };
            let Some(authentication) = authentication(&doc, op) else {
                continue;
            };
            for (field, prop) in props {
                if !name(field) {
                    continue;
                }
                let sample = match prop["type"].as_str() {
                    Some("boolean") => json!(prop["example"].as_bool().unwrap_or(true)),
                    Some("string") => json!(prop["example"].as_str().unwrap_or("example")),
                    Some("integer") => json!(prop["example"].as_i64().unwrap_or(1)),
                    _ => continue,
                };
                let choice = format!("{id}.{field}");
                let description = prop["description"]
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| {
                        format!(
                            "{} — {field}",
                            op["summary"]
                                .as_str()
                                .or(op["responses"]["200"]["description"].as_str())
                                .unwrap_or(title)
                        )
                    });
                let description = description.trim();
                if description.is_empty()
                    || description.len() > 512
                    || description.contains(['\n', '\r'])
                    || reads
                        .iter()
                        .any(|r: &Read| r.choice == choice || r.description == description)
                    || reads.len() >= 24
                {
                    return Err("invalid or ambiguous operation, description or field count");
                }
                reads.push(Read {
                    choice,
                    title: title.into(),
                    service: service.into(),
                    path: path.clone(),
                    description: description.into(),
                    field: field.clone(),
                    authentication,
                    sample,
                    evidence: evidence.into(),
                });
            }
        }
        if start == reads.len() {
            return Err("no concrete GET with supported authentication and a scalar JSON field");
        }
    }
    reads.sort_by_key(|r| r.choice != "getInstance.status");
    Ok(reads)
}

pub fn select(reads: &[Read], goal: &str, planner: Option<&Path>) -> Check<Read> {
    if goal.trim().is_empty() || goal.len() > 512 {
        return Err("Enter a goal of up to 512 bytes.");
    }
    let choice = if let Some(program) = planner {
        let options: Vec<_> = reads
            .iter()
            .map(|r| {
                json!({
                    "choice":r.choice, "description":r.description, "service":r.title
                })
            })
            .collect();
        let data = json!({"goal":goal,"options":options}).to_string();
        if data.len() > 8192 {
            return Err("Planner input too large.");
        }
        let mut child = Command::new(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| "Could not start the local planner.")?;
        let start = Instant::now();
        if child
            .stdin
            .take()
            .unwrap()
            .write_all(data.as_bytes())
            .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Could not send planner input.");
        }
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if start.elapsed() < Duration::from_secs(30) => {
                    std::thread::sleep(Duration::from_millis(40))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Local planning timed out.");
                }
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|_| "Planner did not respond.")?;
        if !out.status.success() {
            return Err("Local model unavailable. Select an example to continue.");
        }
        let result: Value =
            serde_json::from_slice(&out.stdout).map_err(|_| "Invalid planner output.")?;
        result["choice"]
            .as_str()
            .ok_or("Invalid selection.")?
            .to_owned()
    } else {
        return reads
            .iter()
            .find(|r| r.description == goal)
            .cloned()
            .ok_or("Choose a sample or enable the on-device planner for a custom goal.");
    };
    reads
        .iter()
        .find(|r| r.choice == choice)
        .cloned()
        .ok_or("No single documented read satisfies this goal. Try another goal.")
}
