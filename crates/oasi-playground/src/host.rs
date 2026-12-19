//! An in-memory deployment of draft-01. The "provider" is a private copy
//! of the fixture. The browser has no endpoint for configuring real IAM.
use crate::{Check, planner::Read};
use oasi_client::Exchange;
pub use oasi_core::trust::Mode;
use oasi_core::trust::{Admission, Authority, Mandate, Record};
use oasi_core::{Decision, Grant, Message, Permission, Phase, Status, Version};
use oasi_server::Outcome;
use oasi_server::trust::{Identity, TrustSession};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const ACCOUNT: &str = "playground";

#[derive(Clone, Copy)]
pub struct Modes {
    pub approval: Mode,
    pub provisioning: Mode,
}

#[derive(Deserialize, Clone, Copy, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Approve,
    Deny,
    Apply,
    Verify,
    Issue,
    Read,
    Revoke,
    Withdraw,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TestCase {
    Exact,
    Broader,
    Failure,
    Unadmitted,
}

pub struct Run {
    read: Read,
    exchange: Exchange,
    server: TrustSession,
    identity: Identity,
    candidate: Authority,
    mandate: Mandate,
    admission: Option<Admission>,
    withdrawn: bool,
    test: TestCase,
    log: Vec<Decision>,
    // What the host actually installed, independent of any proposed grant.
    installed: Vec<Permission>,
    revoked: bool,
    result: Option<Value>,
}

impl Modes {
    pub fn from_input(
        approval: Option<&str>,
        provisioning: Option<&str>,
        legacy: Option<&str>,
    ) -> Check<Self> {
        fn mode(value: &str) -> Check<Mode> {
            match value {
                "manual" => Ok(Mode::Manual),
                "delegated" => Ok(Mode::Delegated),
                _ => Err("Choose manual or delegated for each role."),
            }
        }
        let (approval, provisioning) = match (approval, provisioning, legacy) {
            (Some(a), Some(p), None) => (mode(a)?, mode(p)?),
            (None, None, Some("manual")) => (Mode::Manual, Mode::Manual),
            (None, None, Some("delegated")) => (Mode::Manual, Mode::Delegated),
            (None, None, Some("policy")) => (Mode::Delegated, Mode::Delegated),
            _ => return Err("Supply both approval and provisioning, or a single legacy mode."),
        };
        Ok(Self {
            approval,
            provisioning,
        })
    }

    fn legacy(self) -> Option<&'static str> {
        match (self.approval, self.provisioning) {
            (Mode::Manual, Mode::Manual) => Some("manual"),
            (Mode::Manual, Mode::Delegated) => Some("delegated"),
            (Mode::Delegated, Mode::Delegated) => Some("policy"),
            (Mode::Delegated, Mode::Manual) => None,
        }
    }

    fn authority(self) -> &'static str {
        match self.approval {
            Mode::Delegated => "urn:example:policy:database-health",
            Mode::Manual => "urn:example:person:owner",
        }
    }

    fn provisioner(self) -> &'static str {
        match self.provisioning {
            Mode::Manual => "urn:example:person:operator",
            Mode::Delegated => "urn:example:service:installer",
        }
    }

    // The operator's local inventory sets the maximum scope. A model can
    // select one read, never supply a policy, principal or installation.
    fn mandate(self, inventory: &[Read], service: &str, id: &str, now: u64) -> Mandate {
        let mut permissions = Vec::new();
        for read in inventory.iter().filter(|r| r.service == service) {
            let permission = read.permission();
            if !permissions.contains(&permission) {
                permissions.push(permission);
            }
        }
        Mandate {
            version: Version::Draft01,
            id: format!("urn:example:mandate:{id}"),
            owner: "urn:example:person:owner".into(),
            authority: self.authority().into(),
            provisioner: self.provisioner().into(),
            service: service.into(),
            account: ACCOUNT.into(),
            phase: Phase::Use,
            approval: self.approval,
            provisioning: self.provisioning,
            permissions,
            host_enforced: None,
            expires_at: now + 3600,
        }
    }
}

impl Run {
    pub fn start(
        inventory: &[Read],
        read: Read,
        id: String,
        goal: String,
        modes: Modes,
        test: TestCase,
        now: u64,
    ) -> Check<Self> {
        let mut server = TrustSession::default();
        let mandate = modes.mandate(inventory, &read.service, &id, now);
        server.register(mandate.clone())?;
        let candidates = server.discover(&read.service, ACCOUNT, Phase::Use, now);
        let [candidate] = candidates.as_slice() else {
            return Err("Expected one Authority for this fixture.");
        };
        // The host simulates an authenticated identity. Only the Authority
        // can admit the integration represented by that identity.
        let mut identity = Identity {
            issuer: "urn:example:host:playground".into(),
            namespace: "urn:example:team:engineering".into(),
            actor: "urn:example:actor:planner".into(),
            subject: format!("urn:example:subject:{id}"),
            release: format!("urn:example:release:{id}"),
        };
        let admission = Admission {
            version: Version::Draft01,
            id: format!("urn:example:admission:{id}"),
            mandate: mandate.id.clone(),
            authority: candidate.authority.clone(),
            issuer: identity.issuer.clone(),
            namespace: identity.namespace.clone(),
            actor: identity.actor.clone(),
            subject: identity.subject.clone(),
            expires_at: mandate.expires_at,
        };
        server.admit(admission.clone())?;
        if test == TestCase::Unadmitted {
            // Same actor, namespace and code. Only the Subject changes.
            identity.subject = format!("urn:example:subject:copy-{id}");
        }
        let request = read.request(id, goal, &identity.subject)?;
        let admitted = match server.resolve(&request, &identity, ACCOUNT, now) {
            Ok(_) if test == TestCase::Unadmitted => {
                return Err("Unexpected admission of the copy.");
            }
            Ok(_) => Some(admission),
            Err(_) if test == TestCase::Unadmitted => None,
            Err(msg) => return Err(msg),
        };
        let exchange = Exchange::new(
            request,
            candidate.authority.clone(),
            mandate.provisioner.clone(),
        )?;
        let mut run = Self {
            read,
            exchange,
            server,
            identity,
            candidate: candidate.clone(),
            mandate,
            admission: admitted,
            withdrawn: false,
            test,
            log: Vec::new(),
            installed: vec![],
            revoked: false,
            result: None,
        };
        if run.admission.is_none() {
            return Ok(run);
        }
        run.step(Outcome::Pending("Waiting for the Authority.".into()), now)?;
        if modes.approval == Mode::Delegated {
            // Within the mandate, the policy approves only this bundled read.
            if run.read.evidence == "scaleway.openapi.json"
                && run.read.choice == "getInstance.status"
            {
                run.act(Action::Approve, now)?;
            } else {
                run.step(
                    Outcome::Denied("The policy covers only the Atlas database status.".into()),
                    now,
                )?;
            }
        }
        Ok(run)
    }

    pub fn id(&self) -> &str {
        &self.exchange.request().id
    }

    fn status(&self) -> Check<Status> {
        self.log
            .last()
            .map(|d| d.status)
            .ok_or("Subject not admitted.")
    }

    fn step(&mut self, outcome: Outcome, now: u64) -> Check<()> {
        let d = self.server.decide(
            self.exchange.request(),
            &self.identity,
            ACCOUNT,
            now,
            |_, _| outcome,
        )?;
        self.exchange.receive(&d, now)?;
        if d.status == Status::Failed {
            self.installed.clear();
        }
        self.log.push(d);
        Ok(())
    }

    fn live(&self, now: u64) -> bool {
        !self.revoked
            && self
                .log
                .last()
                .and_then(|d| d.grant.as_ref())
                .is_some_and(|g| {
                    g.permissions == self.installed
                        && self.installed == [self.read.permission()]
                        && self
                            .server
                            .check_use(
                                self.exchange.request(),
                                &self.identity,
                                ACCOUNT,
                                now,
                                &self.identity.subject,
                                &g.handle,
                            )
                            .is_ok()
                })
    }

    pub fn act(&mut self, action: Action, now: u64) -> Check<()> {
        use Action::*;
        let stage = self.status()?;
        match (stage, action) {
            (_, Withdraw)
                if !self.withdrawn
                    && !self.revoked
                    && (!stage.is_terminal() || stage == Status::Granted) =>
            {
                let admission = self.admission.as_ref().ok_or("Subject not admitted.")?;
                self.server.revoke(&admission.id)?;
                self.withdrawn = true;
                self.installed.clear();
                self.result = None;
            }
            (Status::Pending, Approve) => {
                self.step(Outcome::Approved, now)?;
                if self.mandate.provisioning == Mode::Delegated {
                    self.act(Apply, now)?;
                    if self.status()? == Status::Provisioning {
                        self.act(Verify, now)?;
                    }
                    if self.status()? == Status::Verified {
                        self.act(Issue, now)?;
                    }
                }
            }
            (Status::Pending, Deny) => self.step(
                Outcome::Denied("The owner declined this request.".into()),
                now,
            )?,
            (Status::Approved, Apply) => {
                self.step(Outcome::Provisioning, now)?;
                match self.test {
                    TestCase::Exact => self.installed.push(self.read.permission()),
                    TestCase::Unadmitted => return Err("Subject not admitted."),
                    TestCase::Broader => {
                        // Model an accidentally exposed response instead of a
                        // projection of the one field that was approved.
                        let mut scope = self.read.permission();
                        scope.constraints = None;
                        self.installed.push(scope);
                    }
                    TestCase::Failure => self.step(
                        Outcome::Failed("The installer has no IAM delegation.".into()),
                        now,
                    )?,
                }
            }
            (Status::Provisioning, Verify) => {
                self.step(Outcome::Verified(self.installed.clone()), now)?
            }
            (Status::Verified, Issue) => {
                if self.installed != self.exchange.request().integration.method.requires {
                    self.step(
                        Outcome::Failed("Scope changed after verification.".into()),
                        now,
                    )?;
                } else {
                    self.step(
                        Outcome::Grant(Grant {
                            handle: format!("fixture-{}", self.id()),
                            permissions: self.installed.clone(),
                            expires_at: (now + 300).min(self.mandate.expires_at),
                        }),
                        now,
                    )?;
                }
            }
            (Status::Granted, Read) if self.live(now) => {
                self.result = Some(json!({(self.read.field.clone()): self.read.sample}));
            }
            (Status::Granted, Revoke) if !self.revoked && !self.withdrawn => {
                self.revoked = true;
                self.installed.clear();
                self.result = None;
            }
            _ => {
                return Err(
                    "That action is unavailable for this request. Check the stage and grant expiry.",
                );
            }
        }
        Ok(())
    }

    pub fn view(&self, now: u64) -> Value {
        let r = self.exchange.request();
        let log: Vec<_> = self.log.iter().cloned().map(Message::Decision).collect();
        let state = if self.admission.is_none() {
            "refused"
        } else if self.withdrawn {
            "withdrawn"
        } else if now >= self.mandate.expires_at {
            "expired"
        } else {
            "admitted"
        };
        let modes = Modes {
            approval: self.mandate.approval,
            provisioning: self.mandate.provisioning,
        };
        let live = self.live(now);
        let mut view = json!({
            "request": Message::Request(r.clone()), "decisions": log,
            "read": self.read, "test": self.test,
            "approval":modes.approval, "provisioning":modes.provisioning,
            "installed":self.installed, "live":live, "revoked":self.revoked,
            "result": self.result.as_ref().filter(|_| live), "artifact": r.integration.method,
            "authority":self.candidate.authority,
            "provisioner":self.admission.as_ref().map(|_| &self.mandate.provisioner),
            "trust": {
                "status": state,
                "candidate": Record::Authority(self.candidate.clone()),
                "mandate": self.admission.as_ref().map(|_| Record::Mandate(self.mandate.clone())),
                "admission": self.admission.clone().map(Record::Admission),
            },
        });
        if let Some(mode) = modes.legacy() {
            view["mode"] = json!(mode);
        }
        view
    }
}
