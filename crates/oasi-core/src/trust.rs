//! Companion records for discovery and preflight, outside the decision sequence.
//! Parsing checks structure only. The host must authenticate the parties,
//! verify their mandates and check live revocation and expiry separately.
use crate::{
    Check, Enforcement, Enforcer, MAX_SAFE, Permission, Phase, Service, Version, check_extensions,
    check_permissions, uri, wire,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Optional service advertisement of candidate Authorities.
pub const AUTHORITIES: &str = "urn:oasi:authorities:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Manual,
    Delegated,
}

/// A guarantee that a provisioning plan can leave to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Guarantee {
    Expiry,
    Verification,
    Removal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Record {
    Authority(Authority),
    Mandate(Mandate),
    Admission(Admission),
}

/// Minimal discovery metadata. A candidate has no power to admit or approve
/// by virtue of this advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub version: Version,
    pub authority: String,
    pub service: String,
    pub account: String,
    pub phase: Phase,
    pub approval: Mode,
    pub provisioning: Mode,
}

/// One owner's ceiling for a specific Authority and Provisioner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mandate {
    pub version: Version,
    pub id: String,
    pub owner: String,
    pub authority: String,
    pub provisioner: String,
    pub service: String,
    pub account: String,
    pub phase: Phase,
    pub approval: Mode,
    pub provisioning: Mode,
    pub permissions: Vec<Permission>,
    /// Guarantees the owner lets a delegated Authority accept from the host
    /// in place of the service. Absent accepts none.
    #[serde(
        default,
        deserialize_with = "crate::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_enforced: Option<Vec<Guarantee>>,
    pub expires_at: u64,
}

/// The Authority agrees to evaluate proposals from one actor for one subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub version: Version,
    pub id: String,
    pub mandate: String,
    pub authority: String,
    pub issuer: String,
    pub namespace: String,
    pub actor: String,
    pub subject: String,
    pub expires_at: u64,
}

fn target(authority: &str, service: &str, account: &str) -> Check {
    uri(authority)?;
    uri(service)?;
    if account.is_empty()
        || account.trim() != account
        || account.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err("expected a printable account without surrounding whitespace");
    }
    Ok(())
}

fn expiry(expires_at: u64) -> Check {
    if !(1..=MAX_SAFE).contains(&expires_at) {
        return Err("invalid trust expiry");
    }
    Ok(())
}

impl Authority {
    pub fn validate(&self) -> Check {
        target(&self.authority, &self.service, &self.account)
    }
}

impl Mandate {
    pub fn validate(&self) -> Check {
        target(&self.authority, &self.service, &self.account)?;
        uri(&self.id)?;
        uri(&self.owner)?;
        uri(&self.provisioner)?;
        expiry(self.expires_at)?;
        if self.permissions.is_empty() {
            return Err("expected at least one mandated permission");
        }
        if let Some(accepted) = &self.host_enforced {
            let distinct: HashSet<_> = accepted.iter().collect();
            if accepted.is_empty() || distinct.len() != accepted.len() {
                return Err("expected distinct guarantees accepted from the host");
            }
        }
        check_permissions(&self.permissions)
    }

    /// Whether this mandate lets its Authority approve a plan that leaves
    /// these guarantees to the host. An operator who decides each request
    /// directly sees the declaration. A delegate needs the owner's listing.
    pub fn accepts(&self, placed: Enforcement) -> bool {
        let listed = |guarantee| {
            self.host_enforced
                .as_ref()
                .is_some_and(|accepted| accepted.contains(&guarantee))
        };
        self.approval == Mode::Manual
            || [
                (placed.expiry, Guarantee::Expiry),
                (placed.verification, Guarantee::Verification),
                (placed.removal, Guarantee::Removal),
            ]
            .into_iter()
            .all(|(party, guarantee)| party == Enforcer::Service || listed(guarantee))
    }
}

impl Admission {
    pub fn validate(&self) -> Check {
        uri(&self.id)?;
        uri(&self.mandate)?;
        uri(&self.authority)?;
        uri(&self.issuer)?;
        uri(&self.namespace)?;
        uri(&self.actor)?;
        uri(&self.subject)?;
        if self.actor == self.subject {
            return Err("actor and subject must be distinct");
        }
        expiry(self.expires_at)
    }
}

impl Record {
    pub fn validate(&self) -> Check {
        match self {
            Self::Authority(v) => v.validate(),
            Self::Mandate(v) => v.validate(),
            Self::Admission(v) => v.validate(),
        }
    }
}

/// Decode exactly one companion record using the same limits as OASI messages.
pub fn parse(input: &[u8]) -> Result<Record, String> {
    let record: Record = wire::decode(input)?;
    record.validate()?;
    Ok(record)
}

/// Extract untrusted hints in publication order. The host must independently
/// verify a candidate's mandate before contacting it or disclosing a plan.
pub fn advertised(service: &Service) -> Check<Vec<Authority>> {
    check_extensions(&service.extensions, &service.critical)?;
    let Some(value) = service.extensions.get(AUTHORITIES) else {
        return Ok(vec![]);
    };
    let records = value
        .as_array()
        .filter(|items| !items.is_empty())
        .ok_or("expected a nonempty array of Authority records")?;
    let mut hints = Vec::with_capacity(records.len());
    let mut seen = HashSet::new();
    for item in records {
        let bytes = serde_json::to_vec(item).map_err(|_| "invalid Authority record")?;
        let Record::Authority(hint) = parse(&bytes).map_err(|_| "invalid Authority record")? else {
            return Err("only Authority records belong in service discovery");
        };
        if hint.service != service.service {
            return Err("Authority advertises a different service");
        }
        if !seen.insert(item) {
            return Err("duplicate Authority record");
        }
        hints.push(hint);
    }
    Ok(hints)
}
