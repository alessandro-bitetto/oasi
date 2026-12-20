#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use url::{Host, Url};

/// The version on the wire. The Cargo package version is available separately.
pub const VERSION: &str = "0.0.1-draft";

/// A failed structural check. The error never echoes field values.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRequest(&'static str);

impl fmt::Display for InvalidRequest {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.0)
    }
}

impl std::error::Error for InvalidRequest {}

/// The coordinates of the Subject's public P-256 encryption key.
#[derive(Clone, Debug)]
pub struct SubjectKey {
    x: String,
    y: String,
}

impl SubjectKey {
    /// Check canonical unpadded base64url and validate the point using RustCrypto.
    pub fn from_coordinates(x: &str, y: &str) -> Result<Self, InvalidRequest> {
        let invalid = InvalidRequest("invalid public P-256 coordinates");
        if x.len() != 43 || y.len() != 43 {
            return Err(invalid);
        }
        let mut point = [0u8; 65];
        point[0] = 4;
        for (encoded, slot) in [(x, 1..33), (y, 33..65)] {
            if URL_SAFE_NO_PAD.decode_slice(encoded, &mut point[slot]).ok() != Some(32) {
                return Err(invalid);
            }
        }
        if p256::PublicKey::from_sec1_bytes(&point).is_err() {
            return Err(invalid);
        }
        Ok(Self {
            x: x.into(),
            y: y.into(),
        })
    }
}

/// A permission and its resource selectors. Parameter order has no significance.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Permission {
    pub id: String,
    pub parameters: BTreeMap<String, String>,
}

/// Inputs for one unsigned request. Supply the exact addresses from trusted metadata.
#[derive(Clone, Debug)]
pub struct Request {
    /// Generate a new identifier with at least 128 bits of randomness for each new request.
    pub id: String,
    /// Unix time in seconds.
    pub time: u64,
    pub authority: String,
    pub service: String,
    pub subject: String,
    pub key: SubjectKey,
    pub permissions: Vec<Permission>,
    pub purpose: String,
    /// Requested lifetime in seconds starting at grant time.
    pub ttl: u64,
    pub client: Option<String>,
}

fn valid_authority(text: &str) -> bool {
    let Ok(url) = Url::parse(text) else {
        return false;
    };
    if text.ends_with('/')
        || text.contains('\\')
        || text.chars().any(|c| c.is_whitespace() || c.is_control())
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || !text.starts_with(&format!("{}://", url.scheme()))
    {
        return false;
    }
    let loopback = match url.host() {
        Some(Host::Domain(name)) => name == "localhost" || name.ends_with(".localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => return false,
    };
    url.scheme() == "https" || (url.scheme() == "http" && loopback)
}

impl Request {
    /// Check request fields independently of a service description.
    pub fn validate(&self) -> Result<(), InvalidRequest> {
        if !(16..=128).contains(&self.id.len())
            || !self
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return Err(InvalidRequest("invalid message id"));
        }
        if !valid_authority(&self.authority) {
            return Err(InvalidRequest("invalid Authority URL"));
        }
        if self
            .service
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
            || Url::parse(&self.service).is_err()
        {
            return Err(InvalidRequest("invalid service URI"));
        }
        if self.subject.trim().is_empty() || self.subject.chars().count() > 200 {
            return Err(InvalidRequest("invalid subject name"));
        }
        if self
            .client
            .as_ref()
            .is_some_and(|s| s.chars().count() > 200)
        {
            return Err(InvalidRequest("invalid client name"));
        }
        if self.purpose.trim().is_empty() || self.purpose.chars().count() > 2000 {
            return Err(InvalidRequest("invalid purpose"));
        }
        if self.ttl == 0 {
            return Err(InvalidRequest("ttl must be positive"));
        }
        // Keep integer values exact when a JavaScript Authority parses the request.
        if self.time >= 1 << 53 || self.ttl >= 1 << 53 {
            return Err(InvalidRequest("time or ttl exceeds the safe integer range"));
        }
        if self.permissions.is_empty() {
            return Err(InvalidRequest("at least one permission is required"));
        }
        let mut seen = BTreeSet::new();
        for p in &self.permissions {
            if p.id.is_empty() || !seen.insert(p) {
                return Err(InvalidRequest("empty or duplicate permission"));
            }
            if p.parameters
                .values()
                .any(|value| value.bytes().any(|b| b.is_ascii_control()))
            {
                return Err(InvalidRequest("control character in a parameter value"));
            }
        }
        Ok(())
    }

    /// Validate and build the JSON payload. Use it to construct the JWS signing input (section 2.1).
    pub fn payload(&self) -> Result<Value, InvalidRequest> {
        self.validate()?;
        let permissions: Vec<Value> = self
            .permissions
            .iter()
            .map(|p| {
                let mut item = json!({"id": p.id});
                if !p.parameters.is_empty() {
                    item["parameters"] = json!(p.parameters);
                }
                item
            })
            .collect();
        let mut payload = json!({
            "oasi": VERSION, "type": "request", "id": self.id, "time": self.time,
            "authority": self.authority, "service": self.service,
            "subject": {"name": self.subject, "key": {
                "kty": "EC", "crv": "P-256", "x": self.key.x, "y": self.key.y
            }},
            "permissions": permissions, "purpose": self.purpose, "ttl": self.ttl,
        });
        if let Some(name) = &self.client {
            payload["client"] = json!({"name": name});
        }
        Ok(payload)
    }
}
