//! Optional preparation before access. A completed preparation carries no right.
//! Use one exchange per authenticated route and immutable local draft. The
//! host must persist replay history across restarts and enforce disclosure policy.

use crate::{Check, MAX_SAFE, Version, check_strings, present, uri};
use serde::{Deserialize, Serialize};

pub const INPUT: &str = "urn:oasi:input:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Activity {
    AuthoritySetup,
    Designer,
    Authority,
    Provisioner,
    Verifier,
    Subject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Answer,
    Decline,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub version: Version,
    #[serde(flatten)]
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    Participant {
        participant: String,
        activity: Activity,
        profile: String,
        features: Vec<String>,
        expires_at: u64,
    },
    Prepare {
        id: String,
        revision: u64,
        participant: String,
        activity: Activity,
        profile: String,
        features: Vec<String>,
    },
    InputRequired {
        id: String,
        revision: u64,
        step: u64,
        field: String,
        reason: String,
        choices: Vec<String>,
    },
    InputResponse {
        id: String,
        revision: u64,
        step: u64,
        field: String,
        action: Action,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        value: Option<String>,
    },
    Prepared {
        id: String,
        revision: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Host,
    Participant,
}

fn positive(n: u64) -> Check {
    if !(1..=MAX_SAFE).contains(&n) {
        return Err("expected positive safe integer");
    }
    Ok(())
}

// Treat the four ASCII information separators as whitespace in preparation
// text too. Some schema engines already do so when evaluating \S.
fn nonblank(s: &str) -> Check {
    if s.chars()
        .all(|c| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
    {
        return Err("expected nonblank preparation text");
    }
    Ok(())
}

impl Frame {
    pub fn kind(&self) -> &'static str {
        match self.body {
            Body::Participant { .. } => "participant",
            Body::Prepare { .. } => "prepare",
            Body::InputRequired { .. } => "input_required",
            Body::InputResponse { .. } => "input_response",
            Body::Prepared { .. } => "prepared",
        }
    }

    /// The required direction. The caller authenticates the actual sender.
    pub fn sender(&self) -> Sender {
        match self.body {
            Body::Prepare { .. } | Body::InputResponse { .. } => Sender::Host,
            _ => Sender::Participant,
        }
    }

    fn binding(&self) -> Option<(&str, u64)> {
        match &self.body {
            Body::Participant { .. } => None,
            Body::Prepare { id, revision, .. }
            | Body::InputRequired { id, revision, .. }
            | Body::InputResponse { id, revision, .. }
            | Body::Prepared { id, revision } => Some((id, *revision)),
        }
    }

    pub fn validate(&self) -> Check {
        if let Some((id, revision)) = self.binding() {
            nonblank(id)?;
            positive(revision)?;
        }
        if let Body::Participant { expires_at, .. } = self.body {
            positive(expires_at)?;
        }
        match &self.body {
            Body::Participant {
                participant,
                profile,
                features,
                ..
            }
            | Body::Prepare {
                participant,
                profile,
                features,
                ..
            } => {
                uri(participant)?;
                uri(profile)?;
                check_strings(features)?;
                for feature in features {
                    uri(feature)?;
                }
            }
            Body::InputRequired {
                step,
                field,
                reason,
                choices,
                ..
            } => {
                positive(*step)?;
                nonblank(field)?;
                nonblank(reason)?;
                if choices.is_empty() {
                    return Err("no input choices");
                }
                check_strings(choices)?;
                for choice in choices {
                    nonblank(choice)?;
                }
            }
            Body::InputResponse {
                step,
                field,
                action,
                value,
                ..
            } => {
                positive(*step)?;
                nonblank(field)?;
                match (action, value) {
                    (Action::Answer, Some(v)) => nonblank(v)?,
                    (Action::Decline | Action::Cancel, None) => (),
                    _ => return Err("only answers require a value"),
                }
            }
            Body::Prepared { .. } => (),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Advertised,
    Open,
    Waiting,
    Prepared,
    Declined,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Accepted,
    Replay,
}

/// A local transcript verifier. Never use a state as an admission or approval.
pub struct Preparation {
    expires_at: u64,
    last_time: u64,
    last: Frame,
    state: State,
    allow_input: bool,
    next_step: u64,
}

impl Preparation {
    /// The expected identity comes from the authenticated route, independently
    /// of the advertisement. The host decides whether to support input.
    pub fn new(advertisement: &Frame, expected: &str, allow_input: bool, now: u64) -> Check<Self> {
        advertisement.validate()?;
        let Body::Participant {
            participant,
            expires_at,
            ..
        } = &advertisement.body
        else {
            return Err("expected participant advertisement");
        };
        if participant != expected || now >= *expires_at {
            return Err("unexpected or expired participant");
        }
        Ok(Self {
            expires_at: *expires_at,
            last_time: now,
            last: advertisement.clone(),
            state: State::Advertised,
            allow_input,
            next_step: 1,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The host supplies the authenticated sender and a trusted clock.
    /// On a replay do not prompt, apply an answer or start new work again.
    pub fn record(&mut self, from: Sender, frame: &Frame, now: u64) -> Check<Delivery> {
        self.last_time = self.last_time.max(now);
        if now < self.last_time || now >= self.expires_at {
            return Err("expired advertisement or clock rollback");
        }
        frame.validate()?;
        if from != frame.sender() {
            return Err("unexpected preparation sender");
        }
        if self.last == *frame {
            return Ok(Delivery::Replay);
        }
        if self.state != State::Advertised && self.last.binding() != frame.binding() {
            return Err("different preparation ID or revision");
        }
        let next = match (self.state, &frame.body) {
            (
                State::Advertised,
                Body::Prepare {
                    participant,
                    activity,
                    profile,
                    features,
                    ..
                },
            ) => {
                let Body::Participant {
                    participant: peer,
                    activity: task,
                    profile: method,
                    features: available,
                    ..
                } = &self.last.body
                else {
                    return Err("missing advertisement");
                };
                if participant != peer || activity != task || profile != method {
                    return Err("different participant, activity or profile");
                }
                if features
                    .iter()
                    .any(|f| f != INPUT || !self.allow_input || !available.contains(f))
                {
                    return Err("unavailable preparation feature");
                }
                self.allow_input = !features.is_empty();
                State::Open
            }
            (State::Open, Body::InputRequired { step, .. }) => {
                if !self.allow_input || *step != self.next_step {
                    return Err("input not selected or step out of order");
                }
                State::Waiting
            }
            (
                State::Waiting,
                Body::InputResponse {
                    step,
                    field,
                    action,
                    value,
                    ..
                },
            ) => {
                let Body::InputRequired {
                    field: wanted,
                    choices,
                    ..
                } = &self.last.body
                else {
                    return Err("missing input request");
                };
                if field != wanted || *step != self.next_step {
                    return Err("input response does not match question");
                }
                match action {
                    Action::Answer => {
                        if !value.as_ref().is_some_and(|v| choices.contains(v)) {
                            return Err("answer outside choices");
                        }
                        self.next_step += 1;
                        State::Open
                    }
                    Action::Decline => State::Declined,
                    Action::Cancel => State::Cancelled,
                }
            }
            (State::Open, Body::Prepared { .. }) => State::Prepared,
            _ => return Err("invalid preparation transition"),
        };
        self.last = frame.clone();
        self.state = next;
        Ok(Delivery::Accepted)
    }
}
