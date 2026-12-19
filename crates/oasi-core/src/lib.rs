//! Parse draft-01 integration proposals and correlate access decisions.
//! Use [`parse_packet`] for both access messages and optional [`preparation`] frames.
//!
//! The host supplies trust, profile semantics and the local handle resolver.
//! Parsing an untrusted message never confers access.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use url::{SyntaxViolation, Url};

mod flow;
pub mod preparation;
mod provisioning;
pub mod trust;
mod wire;
pub use flow::DecisionChain;
pub use provisioning::{Enforcement, Enforcer, PROVISIONING_PLAN};
pub use wire::{parse, parse_json, parse_packet};

type Object = Map<String, Value>;
type Extensions = BTreeMap<String, Value>;
type Check<T = ()> = Result<T, &'static str>;
const MAX_SAFE: u64 = 9_007_199_254_740_991;

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Version {
    #[serde(rename = "draft-01")]
    Draft01,
}

/// Preparation has its own state machine and never carries an access decision.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Packet {
    Access(Message),
    Preparation(preparation::Frame),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Message {
    Service(Service),
    Request(Request),
    Decision(Decision),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub version: Version,
    pub service: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub access_endpoint: Option<String>,
    pub capabilities: Vec<Capability>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: Extensions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub id: String,
    pub description: String,
    pub methods: Vec<Method>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Method {
    pub profile: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub authentication: Option<Authentication>,
    pub parameters: Object,
    pub requires: Vec<Permission>,
}

/// The selected provider mechanism. Credentials never appear on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", deny_unknown_fields)]
pub enum Authentication {
    #[serde(rename = "http.api_key")]
    HttpApiKey { header: ApiKeyHeader },
    // Empty structs ensure serde rejects extra fields on these tagged variants.
    #[serde(rename = "http.bearer")]
    HttpBearer {},
    #[serde(rename = "http.basic")]
    HttpBasic {},
    #[serde(rename = "ssh.public_key")]
    SshPublicKey {},
    #[serde(rename = "tls.client_certificate")]
    TlsClientCertificate {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApiKeyHeader {
    #[serde(rename = "X-Auth-Token")]
    XAuthToken,
    #[serde(rename = "X-API-Key")]
    XApiKey,
    #[serde(rename = "Api-Key")]
    ApiKey,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    pub resource: String,
    pub action: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub constraints: Option<Object>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Build,
    Use,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Native,
    Inferred,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Integration {
    pub source: Source,
    pub capability: String,
    pub method: Method,
    pub evidence: Vec<String>,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: Version,
    pub id: String,
    pub revision: u64,
    pub service: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject: Option<String>,
    pub goal: String,
    pub phase: Phase,
    pub integration: Integration,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: Extensions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Offered,
    Denied,
    Approved,
    Provisioning,
    Verified,
    Granted,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub version: Version,
    pub id: String,
    pub revision: u64,
    pub service: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject: Option<String>,
    pub authority: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provisioner: Option<String>,
    pub status: Status,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub grant: Option<Grant>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub offer: Option<Vec<Permission>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: Extensions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub handle: String,
    pub permissions: Vec<Permission>,
    pub expires_at: u64,
}

fn nonblank(s: &str) -> Check {
    if s.trim().is_empty() {
        return Err("expected nonblank text");
    }
    Ok(())
}

fn uri(s: &str) -> Check<Url> {
    // The URL parser normally recovers from malformed input. Reject those
    // repairs on the wire and keep the original string for equality checks.
    let malformed = Cell::new(false);
    let parsed = Url::options()
        .syntax_violation_callback(Some(&|issue| {
            if !matches!(
                issue,
                SyntaxViolation::EmbeddedCredentials | SyntaxViolation::ExpectedFileDoubleSlash
            ) {
                malformed.set(true);
            }
        }))
        .parse(s)
        .map_err(|_| "expected an absolute URI")?;
    if malformed.get() || !s.is_ascii() {
        return Err("invalid URI syntax");
    }
    Ok(parsed)
}

fn check_endpoint(s: &str) -> Check {
    let endpoint = uri(s)?;
    // Empty credentials and ports disappear during normalization.
    let authority = s
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .ok_or("expected an HTTPS endpoint")?;
    if authority.is_empty()
        || authority.contains('@')
        || authority.ends_with(':')
        || endpoint.host().is_none()
        || endpoint.fragment().is_some()
    {
        return Err("expected HTTPS endpoint without user info or fragment");
    }
    Ok(())
}

fn check_extensions(extensions: &Extensions, critical: &[String]) -> Check {
    for name in extensions.keys() {
        uri(name)?;
    }
    // This implementation defines no critical extensions.
    if !critical.is_empty() {
        return Err("unsupported critical extension");
    }
    Ok(())
}

fn check_permissions(permissions: &[Permission]) -> Check {
    let mut seen = HashSet::new();
    for p in permissions {
        uri(&p.resource)?;
        nonblank(&p.action)?;
        if !seen.insert(serde_json::to_string(p).map_err(|_| "invalid permission")?) {
            return Err("duplicate permission");
        }
    }
    Ok(())
}

fn nested_authentication(parameters: &Object) -> bool {
    fn contains(value: &Value) -> bool {
        match value {
            Value::Object(object) => nested_authentication(object),
            Value::Array(values) => values.iter().any(contains),
            _ => false,
        }
    }
    parameters.contains_key("authentication") || parameters.values().any(contains)
}

fn check_authentication(m: &Method) -> Check {
    if nested_authentication(&m.parameters) {
        return Err("declare authentication only at method level");
    }
    let mode = m.parameters.get("auth");
    match m.profile.as_str() {
        "urn:oasi:trial:once:v1" => match mode {
            None => (),
            Some(value) if value == "public" => (),
            Some(value) if value == "token" => {
                return match m.authentication {
                    Some(Authentication::HttpBearer {} | Authentication::HttpApiKey { .. }) => {
                        Ok(())
                    }
                    _ => Err("token reads require http.bearer or http.api_key"),
                };
            }
            _ => return Err("unsupported trial authentication mode"),
        },
        "urn:oasi:trial:recurring:v1" | "urn:oasi:example:local-scalar:v1" => {
            if mode.is_some() {
                return Err("unexpected local authentication mode");
            }
        }
        _ => {
            return m
                .authentication
                .map(|_| ())
                .ok_or("missing method authentication");
        }
    }
    if m.authentication.is_some() {
        return Err("omit authentication for local or public access");
    }
    Ok(())
}

fn check_method(m: &Method, request: Option<(&str, Phase)>) -> Check {
    uri(&m.profile)?;
    check_authentication(m)?;
    check_permissions(&m.requires)?;
    if m.profile == PROVISIONING_PLAN {
        provisioning::validate(m, request)?;
    }
    Ok(())
}

fn check_ref(id: &str, revision: u64, service: &str) -> Check {
    nonblank(id)?;
    if !(1..=MAX_SAFE).contains(&revision) {
        return Err("invalid revision");
    }
    uri(service).map(|_| ())
}

fn check_strings(values: &[String]) -> Check {
    let mut seen = HashSet::new();
    for v in values {
        nonblank(v)?;
        if !seen.insert(v) {
            return Err("duplicate string");
        }
    }
    Ok(())
}

impl Service {
    pub fn validate(&self) -> Check {
        uri(&self.service)?;
        trust::advertised(self)?;
        if let Some(s) = &self.access_endpoint {
            check_endpoint(s)?;
        }
        let mut ids = HashSet::new();
        if self.capabilities.is_empty() {
            return Err("no capabilities");
        }
        for c in &self.capabilities {
            nonblank(&c.id)?;
            nonblank(&c.description)?;
            if !ids.insert(&c.id) {
                return Err("duplicate capability");
            }
            if c.methods.is_empty() {
                return Err("no methods");
            }
            for m in &c.methods {
                check_method(m, None)?;
            }
        }
        Ok(())
    }

    /// Check a native proposal against the exact advertisement accepted by the host.
    pub fn matches_native(&self, request: &Request) -> Check {
        self.validate()?;
        request.validate()?;
        let i = &request.integration;
        if i.source != Source::Native
            || self.service != request.service
            || !self
                .capabilities
                .iter()
                .any(|c| c.id == i.capability && c.methods.contains(&i.method))
        {
            return Err("no matching native method");
        }
        Ok(())
    }
}

impl Request {
    pub fn validate(&self) -> Check {
        check_ref(&self.id, self.revision, &self.service)?;
        check_extensions(&self.extensions, &self.critical)?;
        nonblank(&self.goal)?;
        let i = &self.integration;
        if let Some(subject) = &self.subject {
            uri(subject)?;
        } else if i.method.profile == PROVISIONING_PLAN {
            return Err("provisioning requires a subject");
        }
        nonblank(&i.capability)?;
        check_method(&i.method, Some((&i.capability, self.phase)))?;
        if i.evidence.is_empty() {
            return Err("missing evidence");
        }
        check_strings(&i.evidence)?;
        check_strings(&i.files)?;
        for path in &i.files {
            if path.split('/').any(|s| {
                matches!(s, "" | "." | "..")
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            }) {
                return Err("invalid relative artifact path");
            }
        }
        Ok(())
    }
}

impl Decision {
    pub fn validate(&self) -> Check {
        check_ref(&self.id, self.revision, &self.service)?;
        check_extensions(&self.extensions, &self.critical)?;
        uri(&self.authority)?;
        if let Some(subject) = &self.subject {
            uri(subject)?;
        }
        if let Some(provisioner) = &self.provisioner {
            uri(provisioner)?;
        }
        if let Some(reason) = &self.reason {
            nonblank(reason)?;
        }
        if self.status.requires_provisioner() != self.provisioner.is_some()
            || (self.status == Status::Failed && self.reason.is_none())
            || (self.status == Status::Granted) != self.grant.is_some()
            || (self.status == Status::Offered) != self.offer.is_some()
        {
            return Err("status does not match payload");
        }
        if let Some(offer) = &self.offer {
            check_permissions(offer)?;
        }
        if let Some(grant) = &self.grant {
            nonblank(&grant.handle)?;
            check_permissions(&grant.permissions)?;
            if !(1..=MAX_SAFE).contains(&grant.expires_at) {
                return Err("invalid expiry");
            }
        }
        Ok(())
    }
}
