//! Structural validation only. The host decides whether it understands a
//! proposed operation and can verify the resulting scope.
use crate::{Check, MAX_SAFE, Method, Object, Phase, Value, nonblank};

pub const PROVISIONING_PLAN: &str = "urn:oasi:provisioning-plan:v1";
const MAX_COMMAND: usize = 2048;
const MAX_PLACEHOLDER: usize = 64;

/// The party a guarantee rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcer {
    /// The service ends, shows or removes the access itself.
    Service,
    /// The service cannot. The host stands in while it alone holds the credential.
    Host,
}

/// Where the approved plan places each guarantee. A plan without the
/// `enforcement` member leaves all three with the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enforcement {
    pub expiry: Enforcer,
    pub verification: Enforcer,
    pub removal: Enforcer,
}

impl Enforcement {
    pub const SERVICE: Self = Self {
        expiry: Enforcer::Service,
        verification: Enforcer::Service,
        removal: Enforcer::Service,
    };

    /// Read the declaration of an already validated method. Other profiles
    /// and plans without a declaration keep every guarantee at the service.
    pub fn of(method: &Method) -> Self {
        if method.profile != PROVISIONING_PLAN {
            return Self::SERVICE;
        }
        method
            .parameters
            .get("enforcement")
            .and_then(|value| enforcement(value).ok())
            .unwrap_or(Self::SERVICE)
    }
}

fn enforcement(value: &Value) -> Check<Enforcement> {
    let fields = value
        .as_object()
        .filter(|fields| fields.len() == 3)
        .ok_or("expected expiry, verification and removal in enforcement")?;
    let read = |name| match fields.get(name).and_then(Value::as_str) {
        Some("service") => Ok(Enforcer::Service),
        Some("host") => Ok(Enforcer::Host),
        _ => Err("expected service or host for each guarantee"),
    };
    let declared = Enforcement {
        expiry: read("expiry")?,
        verification: read("verification")?,
        removal: read("removal")?,
    };
    // One encoding per meaning. Presence always marks a weaker guarantee.
    if declared == Enforcement::SERVICE {
        return Err("omit enforcement when the service enforces every guarantee");
    }
    Ok(declared)
}

fn text(object: &Object, field: &str) -> Check {
    nonblank(
        object
            .get(field)
            .and_then(Value::as_str)
            .ok_or("expected a plan string")?,
    )
}

/// One program invocation that an operator can review at a glance. Characters
/// that chain, substitute or redirect in common shells are refused anywhere,
/// quoted or not. `<NAME>` marks a value known only during the procedure and
/// stops an unedited command in those shells. Returns the placeholder names.
fn placeholders(command: &str) -> Check<Vec<&str>> {
    const INVALID: &str = "expected a single-invocation command with <NAME> placeholders";
    if command.is_empty() || command.len() > MAX_COMMAND || command.trim() != command {
        return Err(INVALID);
    }
    let mut names = vec![];
    let mut rest = command;
    while let Some(c) = rest.chars().next() {
        if c == '<' {
            let end = rest.find('>').ok_or(INVALID)?;
            let name = &rest[1..end];
            let mut chars = name.chars();
            if name.len() > MAX_PLACEHOLDER
                || !chars.next().is_some_and(|c| c.is_ascii_uppercase())
                || !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                return Err(INVALID);
            }
            names.push(name);
            rest = &rest[end + 1..];
        } else if matches!(c, ' '..='~') && !";&|`$\\!>".contains(c) {
            rest = &rest[1..];
        } else {
            return Err(INVALID);
        }
    }
    Ok(names)
}

fn step(value: &Value) -> Check {
    let step = value.as_object().ok_or("expected a plan step")?;
    let parameters = step.get("parameters");
    let command = step.get("command");
    if step.len() != 3 + usize::from(parameters.is_some()) + usize::from(command.is_some()) {
        return Err("expected operation, reference, manual and optional parameters and command");
    }
    if parameters.is_some_and(|p| !p.is_object()) {
        return Err("expected an object for step parameters");
    }
    text(step, "operation")?;
    text(step, "reference")?;
    let manual = step
        .get("manual")
        .and_then(Value::as_object)
        .filter(|fields| fields.len() == 3)
        .ok_or("expected manual where, instruction and expected fields")?;
    for field in ["where", "instruction", "expected"] {
        text(manual, field)?;
    }
    if let Some(command) = command {
        let command = command.as_str().ok_or("expected a command string")?;
        let instruction = manual["instruction"].as_str().unwrap_or_default();
        for name in placeholders(command)? {
            if !instruction.contains(&format!("<{name}>")) {
                return Err("the instruction must say where each command placeholder comes from");
            }
        }
    }
    Ok(())
}

fn steps(value: &Value) -> Check {
    let items = value
        .as_array()
        .filter(|items| !items.is_empty())
        .ok_or("expected a nonempty array of plan steps")?;
    for item in items {
        step(item)?;
    }
    Ok(())
}

pub(super) fn validate(method: &Method, request: Option<(&str, Phase)>) -> Check {
    let params = &method.parameters;
    let declared = params.get("enforcement");
    if method.requires.is_empty() || params.len() != 4 + usize::from(declared.is_some()) {
        return Err("expected permissions, four provisioning parameters and optional enforcement");
    }
    text(params, "account")?;
    text(params, "principal")?;
    if !matches!(
        params.get("ttl_seconds").and_then(Value::as_u64),
        Some(1..=MAX_SAFE)
    ) {
        return Err("expected a positive, safe integer ttl_seconds");
    }
    if let Some(value) = declared {
        enforcement(value)?;
    }
    let plan = params
        .get("plan")
        .and_then(Value::as_object)
        .ok_or("expected a provisioning plan")?;
    for action in ["review", "apply", "verify", "revoke"] {
        steps(
            plan.get(action)
                .ok_or("expected review, apply, verify and revoke")?,
        )?;
    }
    let inspect = plan.get("inspect");
    if plan.len() != 4 + usize::from(inspect.is_some()) {
        return Err("unexpected provisioning plan field");
    }
    if let Some(item) = inspect {
        step(item)?;
    }
    // Advertisements have no phase. A request must select one matching shape.
    if let Some((capability, phase)) = request {
        if capability != "access" {
            return Err("expected the access capability");
        }
        if inspect.is_some() != (phase == Phase::Build) {
            return Err("inspect is required for build and forbidden for use");
        }
    }
    Ok(())
}
