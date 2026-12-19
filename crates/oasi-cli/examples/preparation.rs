//! Offline test driver. Each line contains a fresh, synthetic JSON transcript.
//! The fixture assigns each message to its prescribed sender and fixes time.
//! A deployment must authenticate both sides independently of the payload.
use oasi_core::preparation::{Body, Frame, Preparation, State};
use oasi_core::{Packet, parse_packet};
use serde_json::Value;
use std::io::{self, BufRead};

fn frame(value: &Value) -> Option<Frame> {
    let Packet::Preparation(frame) = parse_packet(&serde_json::to_vec(value).ok()?).ok()? else {
        return None;
    };
    Some(frame)
}

fn evaluate(bytes: &[u8]) -> Option<State> {
    let transcript = oasi_core::parse_json(bytes).ok()?;
    let (first, rest) = transcript.as_array()?.split_first()?;
    let ad = frame(first)?;
    let Body::Participant { participant, .. } = &ad.body else {
        return None;
    };
    let mut exchange = Preparation::new(&ad, participant, true, 100).ok()?;
    for value in rest {
        let message = frame(value)?;
        exchange.record(message.sender(), &message, 100).ok()?;
    }
    Some(exchange.state())
}

fn main() -> io::Result<()> {
    for line in io::stdin().lock().split(b'\n') {
        match evaluate(&line?) {
            Some(state) => println!("{}", serde_json::to_string(&state)?),
            None => println!("\"invalid\""),
        }
    }
    Ok(())
}
