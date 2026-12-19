//! Transport-independent request preparation and decision handling.
//! The host authenticates the parties and establishes their remit out of band.

use oasi_core::{
    Decision, DecisionChain, Grant, Integration, Method, PROVISIONING_PLAN, Phase, Request,
    Service, Source, Status, Version,
};

/// Metadata for one immutable revision of an agent's proposal.
pub struct Intent {
    pub id: String,
    pub revision: u64,
    pub goal: String,
    pub phase: Phase,
    pub capability: String,
}

/// Carries the represented subject into validation of the complete request.
pub struct RequestBuilder {
    intent: Intent,
    subject: Option<String>,
}

impl Intent {
    fn builder(self, subject: Option<String>) -> RequestBuilder {
        RequestBuilder {
            intent: self,
            subject,
        }
    }

    /// Bind an absolute subject URI before selecting a native or inferred method.
    /// Provisioning plans require this binding.
    pub fn with_subject(self, subject: impl Into<String>) -> RequestBuilder {
        self.builder(Some(subject.into()))
    }

    /// Build a native request for a profile that permits an implicit subject.
    pub fn native(
        self,
        service: &Service,
        method: Method,
        evidence: Vec<String>,
        files: Vec<String>,
    ) -> Result<Request, &'static str> {
        self.builder(None).native(service, method, evidence, files)
    }

    /// Build an inferred request for a profile that permits an implicit subject.
    pub fn inferred(
        self,
        service: String,
        method: Method,
        evidence: Vec<String>,
        files: Vec<String>,
    ) -> Result<Request, &'static str> {
        self.builder(None)
            .inferred(service, method, evidence, files)
    }
}

impl RequestBuilder {
    /// Select one complete advertised method. Alternatives are never combined.
    pub fn native(
        self,
        service: &Service,
        method: Method,
        evidence: Vec<String>,
        files: Vec<String>,
    ) -> Result<Request, &'static str> {
        let request = self.prepare(
            service.service.clone(),
            Source::Native,
            method,
            evidence,
            files,
        )?;
        service.matches_native(&request)?;
        Ok(request)
    }

    /// The host must verify this proposal against its own trusted evidence.
    pub fn inferred(
        self,
        service: String,
        method: Method,
        evidence: Vec<String>,
        files: Vec<String>,
    ) -> Result<Request, &'static str> {
        self.prepare(service, Source::Inferred, method, evidence, files)
    }

    fn prepare(
        self,
        service: String,
        source: Source,
        method: Method,
        evidence: Vec<String>,
        files: Vec<String>,
    ) -> Result<Request, &'static str> {
        let request = Request {
            version: Version::Draft01,
            id: self.intent.id,
            revision: self.intent.revision,
            service,
            subject: self.subject,
            goal: self.intent.goal,
            phase: self.intent.phase,
            integration: Integration {
                source,
                capability: self.intent.capability,
                method,
                evidence,
                files,
            },
            extensions: Default::default(),
            critical: vec![],
        };
        request.validate()?;
        Ok(request)
    }
}

/// A single request revision, with both trusted roles selected by the host.
pub struct Exchange {
    chain: DecisionChain,
    plan_deadline: Option<u64>,
}

impl Exchange {
    pub fn new(
        request: Request,
        authority: String,
        provisioner: String,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            chain: DecisionChain::new(request, authority, provisioner)?,
            plan_deadline: None,
        })
    }

    pub fn request(&self) -> &Request {
        self.chain.request()
    }

    /// Returns a candidate handle only for an exact, unexpired grant after
    /// approval, provisioning and verification. The host still resolves it
    /// against the current actor, artifacts, delegation and live policy.
    /// Supply trusted Unix seconds. First receipt of approval gives only an
    /// upper bound. Hosts must enforce the original deadline across delays
    /// and recover it independently when replaying an exchange.
    pub fn receive<'a>(
        &mut self,
        decision: &'a Decision,
        now: u64,
    ) -> Result<Option<&'a Grant>, &'static str> {
        // Even an unusable terminal grant closes this revision.
        self.chain.record(decision)?;
        if decision.status == Status::Approved && self.plan_deadline.is_none() {
            let method = &self.chain.request().integration.method;
            if method.profile == PROVISIONING_PLAN {
                let ttl = method.parameters["ttl_seconds"]
                    .as_u64()
                    .expect("validated plan");
                self.plan_deadline = Some(now.saturating_add(ttl));
            }
        }
        if let Some(grant) = &decision.grant {
            if grant.expires_at <= now {
                return Err("expired grant");
            }
            if self.plan_deadline.is_some_and(|end| grant.expires_at > end) {
                return Err("grant exceeds the provisioning plan lifetime");
            }
        }
        Ok(decision.grant.as_ref())
    }
}
