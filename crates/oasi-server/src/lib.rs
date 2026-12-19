//! Build decisions for an authenticated request. The host authenticates both
//! parties, checks delegation and supplies observations from a trusted verifier.
//! See [`trust`] for admission and mandate enforcement around [`Session`].

use oasi_core::{
    Decision, DecisionChain, Enforcement, Enforcer, Grant, Permission, Request, Status,
};
use std::collections::{HashMap, hash_map::Entry};

pub mod trust;

/// Host observations for one step. The scope supplied to Verified comes from
/// independently checking effective access, never from the agent's proposal.
pub enum Outcome {
    Pending(String),
    Denied(String),
    Offer {
        permissions: Vec<Permission>,
        reason: String,
    },
    Approved,
    Provisioning,
    Verified(Vec<Permission>),
    /// The service offers no view of effective access, so the host used the
    /// access through the integration instead. Only a plan approved with
    /// verification resting on the host accepts this. Rights beyond the
    /// probes stay unknown. The flag says whether every probe passed.
    Tested(bool),
    Failed(String),
    Grant(Grant),
}

/// One short-lived session per authenticated actor and represented subject.
/// Production hosts need durable state for delayed approvals and restarts.
#[derive(Default)]
pub struct Session {
    latest: HashMap<String, DecisionChain>,
}

impl Session {
    /// Last accepted step, for hosts driving a multi-step exchange.
    pub fn latest(&self, id: &str) -> Option<&Decision> {
        self.latest.get(id)?.latest()
    }

    /// Reject revision reuse and stale updates before evaluating policy.
    /// Retries of terminal requests return the original decision, including
    /// its original expiry. The host must recheck validity before use.
    /// `observe` may run on every nonterminal poll. Read existing state there
    /// and keep installation effects idempotent and outside this callback.
    pub fn decide(
        &mut self,
        request: &Request,
        authority: &str,
        provisioner: &str,
        observe: impl FnOnce(&Request) -> Outcome,
    ) -> Result<Decision, &'static str> {
        self.try_decide(request, authority, provisioner, |r| Ok(observe(r)))
    }

    fn try_decide(
        &mut self,
        request: &Request,
        authority: &str,
        provisioner: &str,
        observe: impl FnOnce(&Request) -> Result<Outcome, &'static str>,
    ) -> Result<Decision, &'static str> {
        // Bind a valid request before taking any observation. A bad observation
        // must never allow rebinding the revision or reviving an older one.
        let fresh = || DecisionChain::new(request.clone(), authority.into(), provisioner.into());
        let chain = match self.latest.entry(request.id.clone()) {
            Entry::Vacant(slot) => slot.insert(fresh()?),
            Entry::Occupied(mut slot) => {
                let old = slot.get();
                if old.request().revision > request.revision {
                    return Err("stale revision");
                }
                if old.request().subject != request.subject {
                    return Err("a different subject requires a new request ID");
                }
                if old.request().revision < request.revision {
                    slot.insert(fresh()?);
                } else if !old.is_bound_to(request, authority, provisioner) {
                    return Err("revision bound to a different request or party");
                }
                slot.into_mut()
            }
        };
        if let Some(last) = chain.latest()
            && last.status.is_terminal()
        {
            return Ok(last.clone());
        }

        let mut reason = None;
        let mut grant = None;
        let mut offer = None;
        let status = match observe(request)? {
            Outcome::Pending(r) => {
                reason = Some(r);
                Status::Pending
            }
            Outcome::Denied(r) => {
                reason = Some(r);
                Status::Denied
            }
            Outcome::Offer {
                permissions,
                reason: r,
            } => {
                reason = Some(r);
                offer = Some(permissions);
                Status::Offered
            }
            Outcome::Approved => Status::Approved,
            Outcome::Provisioning => Status::Provisioning,
            Outcome::Verified(actual) => {
                if chain
                    .latest()
                    .is_none_or(|d| !matches!(d.status, Status::Provisioning | Status::Verified))
                {
                    return Err("verification requires provisioning");
                }
                if actual == request.integration.method.requires {
                    Status::Verified
                } else {
                    reason = Some("Effective permissions differ from the approved scope.".into());
                    Status::Failed
                }
            }
            Outcome::Tested(passed) => {
                if chain
                    .latest()
                    .is_none_or(|d| !matches!(d.status, Status::Provisioning | Status::Verified))
                {
                    return Err("verification requires provisioning");
                }
                let declared = Enforcement::of(&request.integration.method);
                if declared.verification != Enforcer::Host {
                    reason = Some(
                        "The approved plan requires an observation of effective access.".into(),
                    );
                    Status::Failed
                } else if passed {
                    Status::Verified
                } else {
                    reason = Some("A verification probe did not pass.".into());
                    Status::Failed
                }
            }
            Outcome::Failed(r) => {
                reason = Some(r);
                Status::Failed
            }
            Outcome::Grant(g) => {
                grant = Some(g);
                Status::Granted
            }
        };
        let decision = Decision {
            version: request.version,
            id: request.id.clone(),
            revision: request.revision,
            service: request.service.clone(),
            subject: request.subject.clone(),
            authority: authority.to_owned(),
            provisioner: status.requires_provisioner().then(|| provisioner.into()),
            status,
            reason,
            grant,
            offer,
            extensions: Default::default(),
            critical: vec![],
        };
        chain.record(&decision)?;
        Ok(decision)
    }
}
