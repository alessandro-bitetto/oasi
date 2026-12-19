use crate::{Message, Packet, preparation::Frame};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;

// Reject ambiguous objects before serde can collapse duplicate fields,
// including members inside profile-specific parameters and constraints.
struct Unique(Value);
struct Json;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Json)
    }
}

impl<'de> Visitor<'de> for Json {
    type Value = Unique;
    fn expecting(&self, out: &mut fmt::Formatter) -> fmt::Result {
        out.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
        let mut items = Vec::new();
        while let Some(Unique(v)) = a.next_element()? {
            items.push(v);
        }
        Ok(Unique(Value::Array(items)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
        let mut obj = serde_json::Map::new();
        while let Some((key, Unique(v))) = a.next_entry::<String, Unique>()? {
            if obj.insert(key, v).is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(Unique(Value::Object(obj)))
    }
}

// Compare base-ten values without expanding exponents. Input is a valid
// JSON number and the message size bounds both lengths well below i64::MAX.
fn decimal(token: &str) -> Option<(bool, String, i64)> {
    let (base, exponent) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    let negative = base.starts_with('-');
    let base = base.trim_start_matches('-');
    let (whole, fraction) = base.split_once('.').unwrap_or((base, ""));
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Some((false, String::new(), 0));
    }
    let coefficient = significant.trim_end_matches('0');
    let shift = (significant.len() - coefficient.len()) as i64 - fraction.len() as i64;
    let power = exponent.parse::<i64>().ok()?.checked_add(shift)?;
    Some((negative, coefficient.into(), power))
}

// Serde has already checked the grammar and duplicate keys. Inspect the
// original tokens because converting to Value alone can erase a difference
// between an approved limit and an independently observed permission.
fn check_numbers(input: &[u8]) -> Result<(), String> {
    let mut quoted = false;
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'\\' if quoted => i += 2,
            b'"' => {
                quoted = !quoted;
                i += 1;
            }
            b'-' | b'0'..=b'9' if !quoted => {
                let start = i;
                while matches!(
                    input.get(i),
                    Some(b'0'..=b'9' | b'.' | b'-' | b'+' | b'e' | b'E')
                ) {
                    i += 1;
                }
                let token = std::str::from_utf8(&input[start..i]).expect("ASCII number");
                let number = token
                    .parse::<serde_json::Number>()
                    .map_err(|e| e.to_string())?;
                if number.is_f64() && decimal(token) != decimal(&number.to_string()) {
                    return Err("JSON number cannot be preserved exactly".into());
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Decode JSON with the same size, duplicate-key and numeric checks as the
/// wire parser. Hosts must still validate the structure of their observations.
pub fn parse_json(input: &[u8]) -> Result<Value, String> {
    if input.len() > 262_144 {
        return Err("message exceeds 256 KiB".into());
    }
    let Unique(value) = serde_json::from_slice(input).map_err(|e| e.to_string())?;
    check_numbers(input)?;
    Ok(value)
}

pub(super) fn decode<T: de::DeserializeOwned + serde::Serialize>(
    input: &[u8],
) -> Result<T, String> {
    decode_value(parse_json(input)?)
}

pub(super) fn decode_value<T: de::DeserializeOwned + serde::Serialize>(
    mut value: Value,
) -> Result<T, String> {
    let message = T::deserialize(&value).map_err(|e| e.to_string())?;
    // Serde also accepts positional arrays for records and tagged objects for
    // unit variants. Require the wire representation, allowing the two empty
    // top-level collections that serialization omits.
    if matches!(
        value["kind"].as_str(),
        Some("service" | "request" | "decision")
    ) && let Some(fields) = value.as_object_mut()
    {
        fields.retain(|name, item| match (name.as_str(), item) {
            ("extensions", Value::Object(map)) => !map.is_empty(),
            ("critical", Value::Array(list)) => !list.is_empty(),
            _ => true,
        });
    }
    if serde_json::to_value(&message).map_err(|e| e.to_string())? != value {
        return Err("message differs from the required JSON representation".into());
    }
    Ok(message)
}

/// Decode an access message for an access-only endpoint.
pub fn parse(input: &[u8]) -> Result<Message, String> {
    match parse_packet(input)? {
        Packet::Access(message) => Ok(message),
        Packet::Preparation(_) => Err("expected an access message".into()),
    }
}

/// Validate a draft-01 envelope. Transcript state and profile semantics are separate.
pub fn parse_packet(input: &[u8]) -> Result<Packet, String> {
    let value = parse_json(input)?;
    if !matches!(
        value["kind"].as_str(),
        Some("service" | "request" | "decision")
    ) {
        let frame: Frame = decode_value(value)?;
        frame.validate()?;
        return Ok(Packet::Preparation(frame));
    }
    let message = decode_value(value)?;
    match &message {
        Message::Service(v) => v.validate()?,
        Message::Request(v) => v.validate()?,
        Message::Decision(v) => v.validate()?,
    }
    Ok(Packet::Access(message))
}
