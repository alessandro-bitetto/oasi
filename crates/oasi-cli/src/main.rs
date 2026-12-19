mod demo;
mod transport;

use oasi_core::preparation::Preparation;
use oasi_core::{Message, Packet, parse_packet, trust};
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const HELP: &str = "OASI · Open Agent-Service Integration · draft-01

oasi demo                    Discover a calendar over loopback HTTP
oasi demo denied             Run the same exchange with a refusal
oasi demo inferred [DIR]     Adapt a local OpenAPI example, optionally writing a new workspace
oasi check FILE...           Validate draft-01 message envelopes offline
oasi check-trust FILE...     Validate companion trust records offline
oasi check-preparation NOW PARTICIPANT FILE...
                             Replay an ordered preparation transcript offline";

fn read(path: &str) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(262_145)
        .read_to_end(&mut data)?;
    Ok(data)
}

fn access_kind(message: Message) -> &'static str {
    match message {
        Message::Service(_) => "service",
        Message::Request(_) => "request",
        Message::Decision(_) => "decision",
    }
}

fn check(path: &str, command: &str) -> Result<()> {
    let data = read(path)?;
    let kind = if command == "check-trust" {
        match trust::parse(&data).map_err(|e| format!("{path} — {e}"))? {
            trust::Record::Authority(_) => "authority",
            trust::Record::Mandate(_) => "mandate",
            trust::Record::Admission(_) => "admission",
        }
    } else {
        match parse_packet(&data).map_err(|e| format!("{path} — {e}"))? {
            Packet::Access(message) => access_kind(message),
            Packet::Preparation(frame) => frame.kind(),
        }
    };
    println!("{path}  OK  {kind}");
    Ok(())
}

// This offline check assumes prescribed directions. It authenticates no party.
fn transcript(now: u64, expected: &str, paths: &[&str]) -> Result<()> {
    let mut exchange: Option<Preparation> = None;
    for path in paths {
        let Packet::Preparation(frame) = parse_packet(&read(path)?)? else {
            return Err(format!("{path} — expected a preparation message").into());
        };
        if let Some(session) = &mut exchange {
            session.record(frame.sender(), &frame, now)?;
        } else {
            exchange = Some(Preparation::new(&frame, expected, true, now)?);
        }
    }
    let state = exchange.ok_or("empty transcript")?.state();
    println!(
        "Preparation {} · no access decision",
        serde_json::to_string(&state)?
    );
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["-h" | "--help"] => println!("{HELP}"),
        [command @ ("check" | "check-trust"), paths @ ..] if !paths.is_empty() => {
            for path in paths {
                check(path, command)?;
            }
        }
        ["check-preparation", now, participant, paths @ ..] if !paths.is_empty() => {
            transcript(now.parse()?, participant, paths)?;
        }
        ["demo"] | ["demo", "native"] => demo::native(false)?,
        ["demo", "denied"] => demo::native(true)?,
        ["demo", "inferred"] => demo::inferred(None)?,
        ["demo", "inferred", dir] => demo::inferred(Some(Path::new(dir)))?,
        _ => return Err(HELP.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
