//! Admission and mandate checks around a decision session.
//!
//! The host authenticates the resource owner, Authority, Provisioner, issuer
//! and workload independently. It pins the target account, validates native
//! semantics and verifies each party's mandate and provider capabilities
//! before enrollment. Public discovery records and request fields cannot
//! establish those facts. Only a trusted host may mutate this store.
//!
//! Use one store across attempts in a trust domain. Persist the bindings,
//! denials, revocations and handle history in a durable deployment. Pass a
//! trusted, nondecreasing Unix timestamp on every operation. Error strings are for
//! the host and may disclose private routing information.
//!
//! If a binding expires or a party loses its mandate during an exchange,
//! even a failure decision attributed to that party would lack a valid
//! binding. Abort locally, block use, undo partial installations and retain
//! cleanup evidence. Resume only under a new request or revision with fresh
//! checks. While the binding remains valid, report installation errors with
//! [`Outcome::Failed`].

use crate::{Outcome, Session};
use oasi_core::trust::{Admission, Authority, Mandate};
use oasi_core::{Decision, Enforcement, PROVISIONING_PLAN, Permission, Phase, Request, Status};
use std::collections::{BTreeMap, HashMap, HashSet};

type Check<T = ()> = Result<T, &'static str>;

/// Authenticated by the host, including permission to present this immutable
/// release. The issuer must attest to the namespace and both identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub namespace: String,
    pub actor: String,
    pub subject: String,
    pub release: String,
}

impl Identity {
    fn represents(&self, request: &Request) -> bool {
        request.subject.as_ref() == Some(&self.subject)
            && self.actor != self.subject
            && !self.release.trim().is_empty()
    }

    fn matches(&self, a: &Admission) -> bool {
        a.issuer == self.issuer
            && a.namespace == self.namespace
            && a.actor == self.actor
            && a.subject == self.subject
    }
}

struct Binding {
    identity: Identity,
    admission: String,
    expires_at: u64,
}

struct Refusal {
    subject: String,
    service: String,
    account: String,
    phase: Phase,
    permissions: Vec<Permission>,
}

impl Refusal {
    // Conservative local policy. Changing the goal, conditions, principal,
    // revision or route cannot reopen a refused resource and action.
    fn blocks(&self, request: &Request, account: &str) -> bool {
        request.subject.as_ref() == Some(&self.subject)
            && request.service == self.service
            && request.phase == self.phase
            && self.account == account
            && request.integration.method.requires.iter().any(|right| {
                self.permissions
                    .iter()
                    .any(|old| old.resource == right.resource && old.action == right.action)
            })
    }
}

/// In-memory, fail-closed routing for a host's independently trusted records.
#[derive(Default)]
pub struct TrustSession {
    session: Session,
    mandates: BTreeMap<String, Mandate>,
    admissions: HashMap<String, Admission>,
    revoked: HashSet<String>,
    bindings: HashMap<String, Binding>,
    handles: HashSet<String>,
    refused: Vec<Refusal>,
}

impl TrustSession {
    fn known(&self, id: &str) -> bool {
        self.mandates.contains_key(id) || self.admissions.contains_key(id)
    }

    /// Enroll an authenticated owner mandate. Register a replacement under
    /// a fresh ID after revoking its predecessor.
    pub fn register(&mut self, mandate: Mandate) -> Check {
        mandate.validate()?;
        if self.known(&mandate.id) {
            return Err("trust record ID already used");
        }
        self.mandates.insert(mandate.id.clone(), mandate);
        Ok(())
    }

    /// List candidate projections visible to this host. Apply the caller's
    /// visibility policy before exposing any of them to an actor.
    pub fn discover(&self, service: &str, account: &str, phase: Phase, now: u64) -> Vec<Authority> {
        let mut candidates = Vec::new();
        for m in self.active(service, account, phase, now) {
            let item = Authority {
                version: m.version,
                authority: m.authority.clone(),
                service: m.service.clone(),
                account: m.account.clone(),
                phase: m.phase,
                approval: m.approval,
                provisioning: m.provisioning,
            };
            if !candidates.contains(&item) {
                candidates.push(item);
            }
        }
        candidates
    }

    fn active<'a>(
        &'a self,
        service: &str,
        account: &str,
        phase: Phase,
        now: u64,
    ) -> impl Iterator<Item = &'a Mandate> {
        self.mandates.values().filter(move |m| {
            m.service == service
                && m.account == account
                && m.phase == phase
                && m.expires_at > now
                && !self.revoked.contains(&m.id)
        })
    }

    /// Record an admission authenticated as coming from the bound Authority.
    /// The host checks issuer trust and the right to sponsor this subject.
    pub fn admit(&mut self, admission: Admission) -> Check {
        admission.validate()?;
        if self.known(&admission.id) {
            return Err("trust record ID already used");
        }
        if self.revoked.contains(&admission.mandate)
            || self
                .mandates
                .get(&admission.mandate)
                .is_none_or(|m| m.authority != admission.authority)
        {
            return Err("admission requires its own Authority's mandate");
        }
        self.admissions.insert(admission.id.clone(), admission);
        Ok(())
    }

    /// Invalidate a mandate or admission, including all dependent access.
    /// The host must also revoke native rights and clean up installations.
    pub fn revoke(&mut self, id: &str) -> Check {
        if !self.known(id) {
            return Err("unknown trust record");
        }
        self.revoked.insert(id.into());
        Ok(())
    }

    /// Preflight only. Select exactly one route for the whole request.
    pub fn resolve(
        &self,
        request: &Request,
        identity: &Identity,
        account: &str,
        now: u64,
    ) -> Check<&Mandate> {
        self.route(request, identity, account, now).map(|(m, _)| m)
    }

    fn route(
        &self,
        r: &Request,
        who: &Identity,
        account: &str,
        now: u64,
    ) -> Check<(&Mandate, &Admission)> {
        r.validate()?;
        if !who.represents(r) {
            return Err("missing or mismatched subject binding");
        }
        let method = &r.integration.method;
        if method.profile == PROVISIONING_PLAN
            && method.parameters["account"].as_str() != Some(account)
        {
            return Err("account differs from the trusted target");
        }
        let eligible: HashMap<_, _> = self
            .active(&r.service, account, r.phase, now)
            .filter(|m| {
                !method.requires.is_empty()
                    && method.requires.iter().all(|p| m.permissions.contains(p))
                    && m.accepts(Enforcement::of(method))
            })
            .map(|m| (&m.id, m))
            .collect();
        if eligible.is_empty() {
            return Err("no live mandate covers this request");
        }
        let mut matches = self
            .admissions
            .values()
            .filter(|a| a.expires_at > now && !self.revoked.contains(&a.id) && who.matches(a))
            .filter_map(|a| eligible.get(&a.mandate).map(|&m| (m, a)));
        let (m, a) = matches.next().ok_or("admission required")?;
        if matches.next().is_some() {
            return Err("ambiguous admission or mandate");
        }
        if let Some(chain) = self.session.latest.get(&r.id) {
            let pin = &self.bindings[&r.id];
            if chain.request().revision > r.revision {
                return Err("stale revision");
            }
            if &pin.identity != who {
                return Err("identity or release changed, use a fresh request ID");
            }
            if chain.request().revision == r.revision {
                if pin.admission != a.id || !chain.is_bound_to(r, &m.authority, &m.provisioner) {
                    return Err("revision bound to another request or trust relationship");
                }
                if now >= pin.expires_at {
                    return Err("binding expired");
                }
                if chain.latest().is_some_and(|d| d.status == Status::Denied) {
                    return Ok((m, a)); // Exact replay returns the cached refusal.
                }
            }
        }
        if self.refused.iter().any(|f| f.blocks(r, account)) {
            return Err("previously denied access");
        }
        Ok((m, a))
    }

    /// Record one trusted observation for the selected parties. Aggregate
    /// required consents before Approved. Perform side effects separately,
    /// only under the approved plan, and recheck before release.
    pub fn decide(
        &mut self,
        request: &Request,
        identity: &Identity,
        account: &str,
        now: u64,
        observe: impl FnOnce(&Request, &Mandate) -> Outcome,
    ) -> Check<Decision> {
        let (m, a) = self.route(request, identity, account, now)?;
        let mandate = m.clone();
        let same_revision = self
            .session
            .latest
            .get(&request.id)
            .is_some_and(|chain| chain.request().revision == request.revision);
        if !same_revision {
            self.bindings.insert(
                request.id.clone(),
                Binding {
                    identity: identity.clone(),
                    admission: a.id.clone(),
                    expires_at: mandate.expires_at.min(a.expires_at),
                },
            );
        }
        let pin = self.bindings.get_mut(&request.id).unwrap();
        let mut replay = true;
        let result =
            self.session
                .try_decide(request, &mandate.authority, &mandate.provisioner, |r| {
                    replay = false;
                    let outcome = observe(r, &mandate);
                    if let Outcome::Grant(g) = &outcome {
                        if g.expires_at <= now || g.expires_at > pin.expires_at {
                            return Err("grant outside authorized lifetime");
                        }
                        if self.handles.contains(&g.handle) {
                            return Err("grant handle already used");
                        }
                    }
                    Ok(outcome)
                })?;
        if !replay {
            if result.status == Status::Denied {
                self.refused.push(Refusal {
                    subject: identity.subject.clone(),
                    service: request.service.clone(),
                    account: account.into(),
                    phase: request.phase,
                    permissions: request.integration.method.requires.clone(),
                });
            }
            let method = &request.integration.method;
            if result.status == Status::Approved && method.profile == PROVISIONING_PLAN {
                let ttl = method.parameters["ttl_seconds"].as_u64().unwrap();
                pin.expires_at = pin.expires_at.min(now.saturating_add(ttl));
            }
            if let Some(g) = &result.grant {
                self.handles.insert(g.handle.clone());
                pin.expires_at = g.expires_at;
            }
        }
        Ok(result)
    }

    /// Return the latest permitted native expiry while an approval is live.
    /// The original plan deadline, mandate and admission all cap this time.
    /// A shorter grant cannot compensate for a longer native assignment.
    pub fn approval_deadline(
        &self,
        request: &Request,
        identity: &Identity,
        account: &str,
        now: u64,
    ) -> Check<u64> {
        self.resolve(request, identity, account, now)?;
        let approved = self.session.latest(&request.id).is_some_and(|decision| {
            decision.revision == request.revision
                && matches!(
                    decision.status,
                    Status::Approved | Status::Provisioning | Status::Verified
                )
        });
        if !approved {
            return Err("no current approval");
        }
        Ok(self.bindings[&request.id].expires_at)
    }

    /// Check the authenticated consumer immediately before each resolution.
    /// Enforce current native permissions, usage limits and data flow at the
    /// operation boundary. A build consumer is the actor's discovery channel.
    pub fn check_use(
        &self,
        request: &Request,
        identity: &Identity,
        account: &str,
        now: u64,
        recipient: &str,
        handle: &str,
    ) -> Check {
        self.resolve(request, identity, account, now)?;
        let expected = match request.phase {
            Phase::Build => &identity.actor,
            Phase::Use => &identity.subject,
        };
        let grant = self
            .session
            .latest(&request.id)
            .filter(|d| d.revision == request.revision)
            .and_then(|d| d.grant.as_ref())
            .ok_or("no current grant")?;
        if recipient != expected || handle != grant.handle || now >= grant.expires_at {
            return Err("invalid or expired grant binding");
        }
        Ok(())
    }
}

/// A current, authenticated approval of an exact effect and destination.
/// The host supplies only live decisions and changes the release when inputs,
/// artifacts, field projections or other reviewed behavior change.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub authority: &'a str,
    pub request: &'a Request,
    pub identity: &'a Identity,
    pub destination: &'a str,
    pub expires_at: u64,
}

/// Require every independent owner's approval and return the earliest cutoff.
/// The host sets the required parties, stops on any refusal and rechecks at use.
pub fn require_approvals(
    request: &Request,
    identity: &Identity,
    destination: &str,
    required: &[&str],
    approvals: &[Approval<'_>],
    now: u64,
) -> Check<u64> {
    request.validate()?;
    if !identity.represents(request) || destination.trim().is_empty() || required.is_empty() {
        return Err("missing effect, identity or required parties");
    }
    let mut ceiling = u64::MAX;
    let mut seen = HashSet::new();
    for &party in required {
        if party.trim().is_empty() || !seen.insert(party) {
            return Err("expected distinct required parties");
        }
        let mut records = approvals.iter().filter(|a| a.authority == party);
        let a = records.next().ok_or("missing required approval")?;
        if records.next().is_some()
            || a.request != request
            || a.identity != identity
            || a.destination != destination
            || a.expires_at <= now
        {
            return Err("ambiguous, mismatched or expired approval");
        }
        ceiling = ceiling.min(a.expires_at);
    }
    Ok(ceiling)
}
