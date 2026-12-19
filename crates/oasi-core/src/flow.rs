use crate::{Check, Decision, Request, Status, uri};

impl Status {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Granted | Self::Failed | Self::Offered | Self::Denied
        )
    }

    pub fn requires_provisioner(self) -> bool {
        matches!(
            self,
            Self::Approved | Self::Provisioning | Self::Verified | Self::Granted | Self::Failed
        )
    }
}

/// Keep the immutable request and host-chosen identities together for a single
/// revision. Both participants enforce the same order, even over loopback.
pub struct DecisionChain {
    request: Request,
    authority: String,
    provisioner: String,
    latest: Option<Decision>,
}

impl DecisionChain {
    pub fn new(request: Request, authority: String, provisioner: String) -> Check<Self> {
        request.validate()?;
        uri(&authority)?;
        uri(&provisioner)?;
        Ok(Self {
            request,
            authority,
            provisioner,
            latest: None,
        })
    }

    pub fn request(&self) -> &Request {
        &self.request
    }

    pub fn is_bound_to(&self, request: &Request, authority: &str, provisioner: &str) -> bool {
        self.request == *request && self.authority == authority && self.provisioner == provisioner
    }

    pub fn latest(&self) -> Option<&Decision> {
        self.latest.as_ref()
    }

    /// Check the chain of authenticated observations. Hosts still enforce
    /// identity, independent verification, expiry, revocation and handle binding.
    pub fn record(&mut self, decision: &Decision) -> Check {
        decision.validate()?;
        if decision.authority != self.authority
            || decision
                .provisioner
                .as_ref()
                .is_some_and(|p| p != &self.provisioner)
            || decision.service != self.request.service
            || decision.subject != self.request.subject
            || decision.id != self.request.id
            || decision.revision != self.request.revision
        {
            return Err("decision does not match the exchange");
        }
        if let Some(last) = self.latest() {
            if last.status.is_terminal() {
                return Err("revision closed");
            }
            if last == decision {
                return Ok(());
            }
            if last.status == Status::Pending
                && decision.status == Status::Pending
                && (last.extensions != decision.extensions || last.critical != decision.critical)
            {
                return Err("only a pending reason may change");
            }
        }
        use Status::*;
        match (self.latest().map(|d| d.status), decision.status) {
            (None | Some(Pending), Pending | Denied | Offered | Approved)
            | (Some(Approved), Provisioning | Failed)
            | (Some(Provisioning), Verified | Failed)
            | (Some(Verified), Granted | Failed) => {}
            _ => return Err("invalid decision transition"),
        }
        if let Some(grant) = &decision.grant
            && grant.permissions != self.request.integration.method.requires
        {
            return Err("permission mismatch");
        }
        self.latest = Some(decision.clone());
        Ok(())
    }
}
